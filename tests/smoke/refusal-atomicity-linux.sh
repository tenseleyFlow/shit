#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SMOKE_NAME: refusal-atomicity-linux
# SMOKE_PLATFORM: linux
# SMOKE_TIER_REQUIRED: any
# SMOKE_RUNNER_HINT: ubuntu-24.04
# SMOKE_TIMEOUT_SEC: 90
# EXCLUDED_BY:
# EXCLUDED_REASON:

# A shim-only command appends to an existing file above the 32 MiB capture
# limit and creates a small file. Both real and dry-run undo must refuse
# before removing the new file. A newer command's inverse is blocked too.
SHIT_REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
export SHIT_REPO_ROOT
source "${SHIT_REPO_ROOT}/tests/smoke/lib.sh"

if [ "$(uname -s)" != Linux ]; then
    smoke_log "SKIP: refusal-atomicity-linux is Linux-only"
    exit 0
fi

SHIT_BIN="${SHIT_SMOKE_BIN_DIR}/shit"
SHIM_LIB="${SHIT_SMOKE_BIN_DIR}/libshit_preload_shim.so"
[ -x "${SHIT_BIN}" ] || smoke_fail "missing CLI at ${SHIT_BIN}"
[ -f "${SHIM_LIB}" ] || smoke_fail "missing shim at ${SHIM_LIB}"

WORK="${SHIT_SMOKE_TMP}/work"
EXPECTED="${SHIT_SMOKE_TMP}/expected"
mkdir "${WORK}" "${EXPECTED}"
truncate -s 33554433 "${WORK}/old"
printf 'surviving file\n' > "${WORK}/keep"
cd "${WORK}"

SHIT_HELPER_DISABLED=1 SHIT_STRICT_CAPTURE=0 smoke_start_shitd
SESSION="$(python3 -c 'import uuid; print(uuid.uuid4())')"
"${SHIT_BIN}" hook-send session-open --session "${SESSION}" --pid "$$" \
    --shell bash --tty /dev/null --sock "${SHIT_HOOK_SOCK}"

wait_for_command() {
    local predicate="$1" i count
    for i in $(seq 1 100); do
        count="$(smoke_journal_query "SELECT COUNT(*) FROM commands WHERE ${predicate};" || true)"
        if [ "${count}" = 1 ]; then
            return
        fi
        sleep 0.1
    done
    smoke_fail "no command row matching ${predicate}"
}

pre_exec() {
    "${SHIT_BIN}" hook-send pre-exec --session "${SESSION}" --seq "$1" --pid "$$" \
        --shell bash --cwd "${WORK}" --cmdline "$2" --sock "${SHIT_HOOK_SOCK}"
    wait_for_command "seq = $1"
}

post_exec() {
    "${SHIT_BIN}" hook-send post-exec --session "${SESSION}" --seq "$1" \
        --exit-code 0 --sock "${SHIT_HOOK_SOCK}"
    wait_for_command "seq = $1 AND ended_wall_nanos IS NOT NULL"
}

assert_refused() {
    local count="$1" dry="$2" output
    shift 2
    if output="$("${SHIT_BIN}" undo "${count}" "$@" 2>&1)"; then
        smoke_fail "undo ${count} (dry_run=${dry}) exited zero: ${output}"
    fi
    smoke_log "${output}"
    grep -qE "^undo report: commands=${count} applied=0 skipped=[0-9]+ refused=1 failed=0 conflicts=0 dry_run=${dry}$" \
        <<< "${output}" || smoke_fail "unexpected undo summary"
    grep -Fq "refused (capture-gap): capture incomplete for ${WORK}/old:" \
        <<< "${output}" || smoke_fail "missing refusal class and path"
    grep -Fq 'over the shim' <<< "${output}" || smoke_fail "missing refusal reason"
    diff -r "${EXPECTED}" "${WORK}" || smoke_fail "undo changed the post-command tree"
}

pre_exec 1 'append to old and create new'
_SHIT_SESSION="${SESSION}" _SHIT_SEQ=1 LD_PRELOAD="${SHIM_LIB}" python3 - <<'PY'
with open('old', 'ab') as f:
    f.write(b'new suffix\n')
with open('new', 'xb') as f:
    f.write(b'new file\n')
PY
smoke_wait_for_event "discriminant = 'CaptureRefused' AND path = '${WORK}/old'" 1 10
smoke_wait_for_event "discriminant = 'TreeOpCreate' AND path = '${WORK}/new'" 1 10
post_exec 1
cp -p "${WORK}/"* "${EXPECTED}/"
assert_refused 1 true --dry-run
assert_refused 1 false

pre_exec 2 'create newer'
_SHIT_SESSION="${SESSION}" _SHIT_SEQ=2 LD_PRELOAD="${SHIM_LIB}" \
    python3 -c "open('newer', 'xb').write(b'newer file\n')"
smoke_wait_for_event "discriminant = 'TreeOpCreate' AND path = '${WORK}/newer'" 1 10
post_exec 2
cp -p "${WORK}/newer" "${EXPECTED}/"
assert_refused 2 true --dry-run
assert_refused 2 false

"${SHIT_BIN}" hook-send session-close --session "${SESSION}" --sock "${SHIT_HOOK_SOCK}"
smoke_log 'PASS: mixed undo refused in both modes with the post-command tree byte-identical'
