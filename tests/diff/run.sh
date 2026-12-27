#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail

usage() {
    cat >&2 <<EOF
usage: $0 [--bisect] [--commands K] [--undo-last] {ebpf-lsm|fanotify-perm|degraded} {hook|preload|static} {off|on} SEED PROFILE OPS OUTPUT [ONLY]

  --commands K   split the plan into K captured commands
  --undo-last    undo only the last command, not all of them

Environment:
  SHIT_DIFF_BIN_DIR        binaries under test
  SHIT_DIFF_TOOLS_DIR      mutator and shit-tree, when they come from another build
  SHIT_DIFF_CASEFOLD_ROOT  directory on a filesystem that supports case folding
EOF
    exit 2
}

bisect=0 commands='' undo_last=0
while [[ "${1:-}" == --* ]]; do
    case "$1" in
        --bisect) bisect=1 ;;
        --commands)
            [[ "${2:-}" =~ ^[1-9][0-9]*$ ]] || usage
            commands=$2
            shift
            ;;
        --undo-last) undo_last=1 ;;
        *) usage ;;
    esac
    shift
done
[[ $# == 7 || $# == 8 ]] || usage
tier=$1 config=$2 strict=$3 seed=$4 profile=$5 ops=$6 output=$7 only=${8:-}
case "$tier" in ebpf-lsm|fanotify-perm|degraded) ;; *) usage ;; esac
case "$config" in hook|preload|static) ;; *) usage ;; esac
case "$strict" in off|on) ;; *) usage ;; esac
[[ -z "$only" || "$bisect" == 0 ]] || usage

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export SHIT_REPO_ROOT="$(cd -- "$script_dir/../.." && pwd -P)"
target_dir="${CARGO_TARGET_DIR:-$SHIT_REPO_ROOT/target}"
bin="${SHIT_DIFF_BIN_DIR:-$target_dir/release}"
bin="$(cd -- "$bin" && pwd -P)"
tools="${SHIT_DIFF_TOOLS_DIR:-$bin}"
tools="$(cd -- "$tools" && pwd -P)"
export SHIT_SMOKE_BIN_DIR="$bin"
export SHIT_FORCE_TIER="$tier"
# No kernel capture: a helper without capabilities, and the preload library.
[[ "$tier" != degraded ]] || unset SHIT_FORCE_TIER
export SHIT_STRICT_CAPTURE=0
[[ "$strict" == off ]] || export SHIT_STRICT_CAPTURE=1
export SHIT_HELPER_BIN="$bin/shit-helper"
export SHIT_SMOKE_RUST_LOG="${SHIT_DIFF_RUST_LOG:-info}"
unset LD_PRELOAD
umask 022

shim="$bin/libshit_preload_shim.so"
mutator="$tools/shit-mutator"
if [[ "$config" == static ]]; then
    mutator="$tools/shit-mutator-static"
fi

[[ "$(uname -s)" == Linux ]] || { echo "Linux capture harness requires Linux" >&2; exit 2; }
for file in "$mutator" "$bin/shit" "$bin/shitd" "$tools/shit-tree" "$SHIT_HELPER_BIN" "$shim"; do
    [[ -f "$file" ]] || { echo "missing $file" >&2; exit 2; }
done
headers="$(LC_ALL=C readelf -lW "$mutator")"
dynamic="$(LC_ALL=C readelf -dW "$mutator")"
case "$config" in
    static)
        if [[ "$headers" == *INTERP* || "$dynamic" == *NEEDED* ]]; then
            echo "static mutator has a dynamic loader or dependency" >&2
            exit 2
        fi
        ;;
    hook|preload)
        if [[ "$headers" != *INTERP* ]]; then
            echo "dynamic mutator has no dynamic loader" >&2
            exit 2
        fi
        ;;
esac

plan=(--seed "$seed" --profile "$profile" --ops "$ops")
[[ -z "$commands" ]] || plan+=(--commands "$commands")
shape="$("$mutator" "${plan[@]}" --shape)"
commands="$(jq '.commands | length' <<< "$shape")"
casefold="$(jq -r .casefold <<< "$shape")"
snapshot_tool="$tools/shit-tree"
if [[ "$(jq -r .restricted <<< "$shape")" == true ]]; then
    snapshot_tool="$tools/shit-tree-dac"
    [[ -x "$snapshot_tool" ]] || { echo "missing $snapshot_tool" >&2; exit 2; }
fi
if [[ "$undo_last" == 1 && "$commands" == 1 ]]; then
    echo "--undo-last needs more than one command" >&2
    exit 2
fi
if [[ "$bisect" == 1 || -n "$only" ]]; then
    if [[ "$commands" != 1 ]] || jq -e .dependent <<< "$shape" >/dev/null; then
        echo "the operations of $profile cannot run one at a time" >&2
        exit 2
    fi
fi

mkdir -- "$output"
output="$(cd -- "$output" && pwd -P)"
jq -n --arg tier "$tier" --arg config "$config" --arg strict "$strict" --arg seed "$seed" \
    --arg profile "$profile" --arg ops "$ops" --arg only "$only" \
    --argjson commands "$commands" --argjson undo_last "$undo_last" \
    '$ARGS.named' > "$output/case.json"

run_case() (
    # Reuse the smoke startup and per-PID shutdown with isolated XDG paths.
    source "$SHIT_REPO_ROOT/tests/smoke/lib.sh"
    smoke_sweep_helpers() { :; }
    scratch="$SHIT_SMOKE_TMP/tree"
    finish() {
        local rc=$?
        cd "$script_dir"
        smoke_stop_shitd > "$output/shutdown.log" 2>&1 || rc=1
        if [[ -f "$SHIT_SMOKE_TMP/shitd.log" ]]; then
            cp -- "$SHIT_SMOKE_TMP/shitd.log" "$output/daemon.log"
        fi
        # A command may have left directories its owner cannot enter.
        [[ ! -d "$scratch" ]] || chmod -R u+rwX -- "$scratch"
        rm -rf -- "$scratch" "$scratch.shit-diff-root" "$SHIT_SMOKE_TMP"
        exit "$rc"
    }
    trap finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if [[ "$casefold" == true ]]; then
        if [[ -n "${SHIT_DIFF_CASEFOLD_ROOT:-}" ]]; then
            scratch="$(mktemp -d "$SHIT_DIFF_CASEFOLD_ROOT/tree.XXXXXX")"
        else
            mkdir -- "$scratch"
        fi
        chattr +F "$scratch" 2>/dev/null || true
        # One probe for both kinds of folding: upper case and decomposed.
        probe=$'caf\xc3\xa9' folded=$'CAFE\xcc\x81'
        mkdir -- "$scratch/$probe"
        if [[ ! -d "$scratch/$folded" ]]; then
            jq -n '{outcome: "unsupported", reason: "the root does not fold case and normalization"}' \
                > "$output/report.json"
            exit 0
        fi
        rmdir -- "$scratch/$probe"
    fi
    common=(--root "$scratch" "${plan[@]}")
    "$mutator" "${common[@]}" --prepare
    # The privileged reader reads only a directory that this marker names.
    stat -c '%d:%i' -- "$scratch" > "$scratch.shit-diff-root"
    snapshot() {
        "$snapshot_tool" snapshot "$scratch" > "$output/$1.json"
        if [[ "$snapshot_tool" == *-dac ]] && jq -e 'any(.[]; has("unreadable"))' "$output/$1.json" >/dev/null; then
            smoke_fail "$snapshot_tool needs cap_dac_read_search to compare restricted entries"
        fi
    }
    snapshot before

    smoke_start_shitd
    exec {mutation_log}>"$output/mutations.jsonl"
    cd -- "$scratch"
    session="$(python3 -c 'import uuid; print(uuid.uuid4())')"
    hook=("$bin/shit" hook-send)
    "${hook[@]}" session-open --session "$session" --pid "$BASHPID" --shell bash \
        --tty /dev/null --sock "$SHIT_HOOK_SOCK"

    # Require an active helper on the requested tier even if strict capture
    # reports a problem watching this particular fixture.
    wait_for_tier() {
        local ready='ebpf-lsm readers spawned:'
        case "$tier" in
            fanotify-perm) ready='kernel capture tier active' ;;
            degraded) ready='no kernel capture' ;;
        esac
        for _ in {1..100}; do
            if grep -Fq "$ready" "$SHIT_SMOKE_TMP/shitd.log"; then
                return 0
            fi
            sleep 0.05
        done
        smoke_fail "helper did not activate $tier"
    }

    extra=()
    [[ -z "$only" ]] || extra=(--only "$only")
    export _SHIT_SESSION="$session"
    export SHIT_DIFF_SHIM="$shim"
    run_command() {
        local command=$1 prefix
        local argv=("$mutator" "${common[@]}" --command "$command" "${extra[@]}")
        "${hook[@]}" pre-exec --session "$session" --seq "$command" --pid "$BASHPID" --cwd "$scratch" \
            --shell bash --cmdline "shit-mutator ${plan[*]} --command $command" \
            --sock "$SHIT_HOOK_SOCK" 2>> "$output/pre-exec.log"
        if [[ "$command" == 1 ]]; then
            wait_for_tier
        fi
        export _SHIT_SEQ="$command"
        case "$config" in
            hook)
                prefix=$("$bin/shit" auto-inject-install-env --shell prefix -- "${argv[@]}")
                if [[ -n "$prefix" ]]; then
                    eval "$prefix command \"\${argv[@]}\"" >&"$mutation_log"
                else
                    SHIT_DIFF_EXPECT_SHIM=absent "${argv[@]}" >&"$mutation_log"
                fi
                ;;
            preload)
                LD_PRELOAD="$shim" SHIT_DIFF_EXPECT_SHIM=present "${argv[@]}" >&"$mutation_log"
                ;;
            static)
                SHIT_DIFF_EXPECT_SHIM=absent "${argv[@]}" >&"$mutation_log"
                ;;
        esac
        "${hook[@]}" post-exec --session "$session" --seq "$command" --exit-code 0 --sock "$SHIT_HOOK_SOCK"
    }

    # Between commands this does what a shell does, the hooks and nothing
    # else, so a command can start while the previous one is still draining.
    for ((command = 1; command <= commands; command++)); do
        if [[ "$undo_last" == 1 && "$command" == "$commands" ]]; then
            snapshot before
        fi
        run_command "$command"
    done
    exec {mutation_log}>&-
    if ! jq -es --argjson shape "$shape" --arg only "$only" '
        map(.index) == (if $only == "" then [range($shape.commands[-1][1])] else [($only | tonumber)] end)
        and all(.[]; .errno == 0 and (has("skipped") | not))
    ' "$output/mutations.jsonl" >/dev/null; then
        cat "$output/mutations.jsonl" >&2
        smoke_fail "mutations missing, failed, or skipped (see $output/mutations.jsonl)"
    fi

    # PostExec finalization drains the helper before publishing the command's exit code.
    for ((command = 1; command <= commands; command++)); do
        for _ in {1..100}; do
            if completion=$("$bin/shit" show "$session:$command" --events-limit 0 --json) \
                && jq -e '.data.exit_code == 0' <<< "$completion" >/dev/null; then
                break
            fi
            sleep 0.05
        done
        jq -e '.data.exit_code == 0' <<< "$completion" >/dev/null || smoke_fail "PostExec did not finish"
        capture=capture.json
        [[ "$commands" == 1 ]] || capture="capture-$command.json"
        "$bin/shit" show "$session:$command" --events-limit 1000 --json > "$output/$capture"
    done
    "${hook[@]}" session-close --session "$session" --sock "$SHIT_HOOK_SOCK"

    snapshot post
    undone=$commands
    [[ "$undo_last" == 0 ]] || undone=1
    undo_status=0
    "$bin/shit" undo "$undone" --yes > "$output/undo.log" 2>&1 || undo_status=$?
    if (( undo_status >= 126 )) || grep -qE 'daemon call failed|unexpected ctl response' "$output/undo.log"; then
        cat "$output/undo.log" >&2
        smoke_fail "undo did not return a command result (status $undo_status)"
    fi
    snapshot after
    "$tools/shit-tree" classify "$output/before.json" "$output/post.json" "$output/after.json" \
        --commands "$undone" --status "$undo_status" --undo-log "$output/undo.log" > "$output/report.json"
)

run_case
if [[ "$bisect" == 1 && "$ops" -gt 1 ]] && jq -e '.outcome == "wrong"' "$output/report.json" >/dev/null; then
    mkdir -- "$output/bisect"
    while IFS=$'\t' read -r index operation; do
        case_dir="$output/bisect/$index"
        "$script_dir/run.sh" "$tier" "$config" "$strict" "$seed" "$profile" "$ops" "$case_dir" "$index" >/dev/null
        jq -c --arg operation "$operation" --argjson index "$index" \
            '{index: $index, operation: $operation, outcome, before_to_after, post_to_after}' "$case_dir/report.json"
    done < <(jq -r '[.index, .operation] | @tsv' "$output/mutations.jsonl") > "$output/bisect.jsonl"
fi
jq -r '.outcome' "$output/report.json"
