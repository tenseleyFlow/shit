#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail

usage() {
    echo "usage: $0 [--bisect] {ebpf-lsm|fanotify-perm} {hook|preload|static} {off|on} SEED PROFILE OPS OUTPUT [ONLY]" >&2
    exit 2
}

bisect=0
if [[ "${1:-}" == --bisect ]]; then
    bisect=1
    shift
fi
[[ $# == 7 || $# == 8 ]] || usage
tier=$1 config=$2 strict=$3 seed=$4 profile=$5 ops=$6 output=$7 only=${8:-}
case "$tier" in ebpf-lsm|fanotify-perm) ;; *) usage ;; esac
case "$config" in hook|preload|static) ;; *) usage ;; esac
case "$strict" in off|on) ;; *) usage ;; esac
[[ -z "$only" || "$bisect" == 0 ]] || usage

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
export SHIT_REPO_ROOT="$(cd -- "$script_dir/../.." && pwd -P)"
target_dir="${CARGO_TARGET_DIR:-$SHIT_REPO_ROOT/target}"
bin="${SHIT_DIFF_BIN_DIR:-$target_dir/release}"
bin="$(cd -- "$bin" && pwd -P)"
export SHIT_SMOKE_BIN_DIR="$bin"
export SHIT_FORCE_TIER="$tier"
export SHIT_STRICT_CAPTURE=0
[[ "$strict" == off ]] || export SHIT_STRICT_CAPTURE=1
export SHIT_HELPER_BIN="$bin/shit-helper"
export SHIT_SMOKE_RUST_LOG="${SHIT_DIFF_RUST_LOG:-info}"
unset LD_PRELOAD
umask 022

shim="$bin/libshit_preload_shim.so"
mutator="$bin/shit-mutator"
if [[ "$config" == static ]]; then
    mutator="$bin/shit-mutator-static"
fi

[[ "$(uname -s)" == Linux ]] || { echo "Linux capture harness requires Linux" >&2; exit 2; }
for file in "$mutator" "$bin/shit" "$bin/shitd" "$bin/shit-tree" "$SHIT_HELPER_BIN" "$shim"; do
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

mkdir -- "$output"
output="$(cd -- "$output" && pwd -P)"
jq -n --arg tier "$tier" --arg config "$config" --arg strict "$strict" --arg seed "$seed" \
    --arg profile "$profile" --arg ops "$ops" --arg only "$only" \
    '$ARGS.named' > "$output/case.json"

run_case() (
    # Reuse the smoke startup and per-PID shutdown with isolated XDG paths.
    source "$SHIT_REPO_ROOT/tests/smoke/lib.sh"
    smoke_sweep_helpers() { :; }
    finish() {
        local rc=$?
        cd "$script_dir"
        smoke_stop_shitd > "$output/shutdown.log" 2>&1 || rc=1
        if [[ -f "$SHIT_SMOKE_TMP/shitd.log" ]]; then
            cp -- "$SHIT_SMOKE_TMP/shitd.log" "$output/daemon.log"
        fi
        rm -rf -- "$SHIT_SMOKE_TMP"
        exit "$rc"
    }
    trap finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    scratch="$SHIT_SMOKE_TMP/tree"
    common=(--root "$scratch" --seed "$seed" --profile "$profile" --ops "$ops")
    "$mutator" "${common[@]}" --prepare
    "$bin/shit-tree" snapshot "$scratch" > "$output/before.json"

    smoke_start_shitd
    exec {mutation_log}>"$output/mutations.jsonl"
    cd -- "$scratch"
    session="$(python3 -c 'import uuid; print(uuid.uuid4())')"
    hook=("$bin/shit" hook-send)
    "${hook[@]}" session-open --session "$session" --pid "$BASHPID" --shell bash \
        --tty /dev/null --sock "$SHIT_HOOK_SOCK"
    "${hook[@]}" pre-exec --session "$session" --seq 1 --pid "$BASHPID" --cwd "$scratch" \
        --shell bash --cmdline "shit-mutator --seed $seed --profile $profile --ops $ops" \
        --sock "$SHIT_HOOK_SOCK" 2> "$output/pre-exec.log"

    # Require an active helper on the requested tier even if strict capture
    # reports a problem watching this particular fixture.
    ready='ebpf-lsm readers spawned:'
    [[ "$tier" == ebpf-lsm ]] || ready='kernel capture tier active'
    for _ in {1..100}; do
        if grep -Fq "$ready" "$SHIT_SMOKE_TMP/shitd.log"; then
            break
        fi
        sleep 0.05
    done
    grep -Fq "$ready" "$SHIT_SMOKE_TMP/shitd.log" || smoke_fail "helper did not activate $tier"

    extra=()
    [[ -z "$only" ]] || extra=(--only "$only")
    export _SHIT_SESSION="$session" _SHIT_SEQ=1
    export SHIT_DIFF_SHIM="$shim"
    case "$config" in
        hook)
            prefix=$("$bin/shit" auto-inject-install-env --shell prefix -- "$mutator" "${common[@]}" "${extra[@]}")
            if [[ -n "$prefix" ]]; then
                eval "$prefix command \"\$mutator\" \"\${common[@]}\" \"\${extra[@]}\"" >&"$mutation_log"
            else
                SHIT_DIFF_EXPECT_SHIM=absent "$mutator" "${common[@]}" "${extra[@]}" >&"$mutation_log"
            fi
            ;;
        preload)
            LD_PRELOAD="$shim" SHIT_DIFF_EXPECT_SHIM=present "$mutator" "${common[@]}" "${extra[@]}" >&"$mutation_log"
            ;;
        static)
            SHIT_DIFF_EXPECT_SHIM=absent "$mutator" "${common[@]}" "${extra[@]}" >&"$mutation_log"
            ;;
    esac
    exec {mutation_log}>&-
    if ! jq -es --argjson ops "$ops" --arg only "$only" '
        map(.index) == (if $only == "" then [range($ops)] else [($only | tonumber)] end)
        and all(.[]; .errno == 0 and (has("skipped") | not))
    ' "$output/mutations.jsonl" >/dev/null; then
        cat "$output/mutations.jsonl" >&2
        smoke_fail "mutations missing, failed, or skipped (see $output/mutations.jsonl)"
    fi
    "${hook[@]}" post-exec --session "$session" --seq 1 --exit-code 0 --sock "$SHIT_HOOK_SOCK"

    # PostExec finalization drains the helper before publishing the command's exit code.
    for _ in {1..100}; do
        if completion=$("$bin/shit" show "$session:1" --events-limit 0 --json) \
            && jq -e '.data.exit_code == 0' <<< "$completion" >/dev/null; then
            break
        fi
        sleep 0.05
    done
    jq -e '.data.exit_code == 0' <<< "$completion" >/dev/null || smoke_fail "PostExec did not finish"
    "$bin/shit" show "$session:1" --events-limit 1000 --json > "$output/capture.json"
    "${hook[@]}" session-close --session "$session" --sock "$SHIT_HOOK_SOCK"

    "$bin/shit-tree" snapshot "$scratch" > "$output/post.json"
    undo_status=0
    "$bin/shit" undo --yes > "$output/undo.log" 2>&1 || undo_status=$?
    if (( undo_status >= 126 )) || grep -qE 'daemon call failed|unexpected ctl response' "$output/undo.log"; then
        cat "$output/undo.log" >&2
        smoke_fail "undo did not return a command result (status $undo_status)"
    fi
    "$bin/shit-tree" snapshot "$scratch" > "$output/after.json"
    "$bin/shit-tree" classify "$output/before.json" "$output/post.json" "$output/after.json" \
        --status "$undo_status" --undo-log "$output/undo.log" > "$output/report.json"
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
