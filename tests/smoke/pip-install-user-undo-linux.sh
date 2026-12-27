#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SMOKE_NAME: pip-install-user-undo-linux
# SMOKE_PLATFORM: linux
# SMOKE_TIER_REQUIRED: any
# SMOKE_RUNNER_HINT: ubuntu-24.04
# SMOKE_TIMEOUT_SEC: 300
# EXCLUDED_BY: 
# EXCLUDED_REASON: 
#
# AR05.3 smoke — `pip install --user` OVERWRITES a module file
# under ~/.local/lib/pythonX.Y/site-packages. The LD_PRELOAD shim
# catches the overwrite and captures the OLD module's content as
# a pre-image. `shit undo` restores the v1 module so re-running
# the installed entry-point prints the v1 marker.
#
# Same shim path as AR05.2 (cargo install --force) but exercising
# a different runtime (pip's wheel-install path uses Python's
# shutil.move + os.chmod sequence, which lands at libc-level as
# rename + chmod — the rename interposer catches it).
#
# Note: we sha and restore the MODULE file, not the entry-point
# wrapper script under ~/.local/bin. pip auto-generates the
# wrapper from the same template (interpreter + import + main())
# for any version of the same package, so its content is byte-
# identical between v1 and v2 — sha'ing the wrapper would always
# claim "unchanged" and miss real edits.
#
# Ubuntu 24.04 PEP 668: system Python is "externally managed".
# pip install --user is blocked unless --break-system-packages
# is passed. We use --break-system-packages in this isolated CI
# smoke; production users running on PEP-668-compliant systems
# typically use venvs. The shim path is identical either way.
#
# Per-run isolation: unique package name + $HOME pointed at the
# smoke tmpdir so ~/.local is per-run.

# shellcheck disable=SC2154
SHIT_REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
export SHIT_REPO_ROOT
# shellcheck source=lib.sh
source "${SHIT_REPO_ROOT}/tests/smoke/lib.sh"

if [ "$(uname -s)" != "Linux" ]; then
    smoke_log "SKIP: pip-install-user-undo-linux is Linux-only (uname=$(uname -s))"
    exit 0
fi

if ! command -v pip3 >/dev/null 2>&1 && ! command -v pip >/dev/null 2>&1; then
    smoke_log "SKIP: pip / pip3 not on PATH"
    exit 0
fi
PIP_BIN="$(command -v pip3 2>/dev/null || command -v pip)"
smoke_log "pip: ${PIP_BIN} ($(${PIP_BIN} --version 2>&1 | head -1))"

if ! command -v python3 >/dev/null 2>&1; then
    smoke_log "SKIP: python3 not on PATH"
    exit 0
fi

HELPER_BIN="${SHIT_SMOKE_BIN_DIR}/shit-helper"
SHIT_BIN="${SHIT_SMOKE_BIN_DIR}/shit"
SHIM_LIB="${SHIT_SMOKE_BIN_DIR}/libshit_preload_shim.so"
[ -x "${HELPER_BIN}" ] || smoke_fail "shit-helper binary missing at ${HELPER_BIN}"
[ -x "${SHIT_BIN}" ]   || smoke_fail "shit binary missing at ${SHIT_BIN}"
[ -f "${SHIM_LIB}" ]   || smoke_fail "shim library missing at ${SHIM_LIB}"
export SHIT_HELPER_BIN="${HELPER_BIN}"

# pip runs `rustc --version` for its user agent. With HOME pinned below, a
# rustup proxy would look for toolchains in the scratch home and can start
# an install there; pip kills it after 0.5 s and the leftover files, written
# by a process capture does not see, make undo refuse. Keep rustup on the
# real home.
export RUSTUP_HOME="${RUSTUP_HOME:-${HOME}/.rustup}"

# Pin HOME inside the smoke tmpdir so ~/.local is per-run.
SMOKE_HOME="${SHIT_SMOKE_TMP}/home"
mkdir -p "${SMOKE_HOME}/.local/bin"
export HOME="${SMOKE_HOME}"

PKG_NAME="hellopkg_shit_$$"
MOD_NAME="hello_shit_$$"
PKG_DIR="${SHIT_SMOKE_TMP}/${PKG_NAME}"
INSTALLED_BIN="${HOME}/.local/bin/hello-shit-${$}"

mkdir -p "${PKG_DIR}"

cat > "${PKG_DIR}/setup.py" <<EOF
from setuptools import setup
setup(
    name='${PKG_NAME}',
    version='1.0',
    py_modules=['${MOD_NAME}'],
    entry_points={'console_scripts': ['hello-shit-${$}=${MOD_NAME}:main']},
)
EOF

cat > "${PKG_DIR}/${MOD_NAME}.py" <<'EOF'
def main():
    print("hello pip v1")
EOF

PIP_FLAGS="--user --no-build-isolation --quiet"
# PEP 668 (Ubuntu 24.04): system Python is externally managed; pip
# refuses --user without an opt-in. CI smoke uses the opt-in flag.
PIP_HELP="$("${PIP_BIN}" install --help 2>&1 || true)"
if [[ "${PIP_HELP}" == *--break-system-packages* ]]; then
    PIP_FLAGS="${PIP_FLAGS} --break-system-packages"
fi

# Pre-state: install v1 (NOT through hooks).
smoke_log "pre-state: pip install ${PIP_FLAGS} (v1)"
( cd "${PKG_DIR}" && "${PIP_BIN}" install ${PIP_FLAGS} . ) \
    >"${SHIT_SMOKE_TMP}/pip-v1.log" 2>&1 \
    || {
        sed 's/^/    /' "${SHIT_SMOKE_TMP}/pip-v1.log" >&2
        smoke_fail "pre-state pip install (v1) failed"
    }

if [ ! -x "${INSTALLED_BIN}" ]; then
    smoke_log "pip-v1.log:"
    sed 's/^/    /' "${SHIT_SMOKE_TMP}/pip-v1.log" >&2
    smoke_fail "v1 script not created at ${INSTALLED_BIN}"
fi

V1_OUTPUT="$("${INSTALLED_BIN}")"
if [ "${V1_OUTPUT}" != "hello pip v1" ]; then
    smoke_fail "pre-state script doesn't print v1 marker: '${V1_OUTPUT}'"
fi
# Locate the installed MODULE file (where the print statement actually
# lives). pip's entry-point wrapper script is auto-generated and byte-
# identical between v1 and v2 (same import + main() call), so we have
# to sha the module, not the wrapper.
PY_USER_SITE="$("${PIP_BIN}" show "${PKG_NAME}" 2>/dev/null | awk '/^Location:/ {print $2}')"
[ -n "${PY_USER_SITE}" ] || smoke_fail "could not resolve user-site location via pip show"
INSTALLED_MOD="${PY_USER_SITE}/${MOD_NAME}.py"
[ -f "${INSTALLED_MOD}" ] || smoke_fail "module file not found at ${INSTALLED_MOD}"
V1_SHA="$(sha256sum "${INSTALLED_MOD}" | awk '{print $1}')"
smoke_log "pre-state: v1 module at ${INSTALLED_MOD}, sha=${V1_SHA:0:16}..."

# L5: the whole ~/.local tree (names, kinds, modes, bytes), so Outcome A
# can also require that nothing of v2 is left beside v1.
tree_snapshot() {
    ( cd "${HOME}/.local" \
        && find . -print0 | sort -z | xargs -0 stat -c '%a %F %n' \
        && find . -type f -print0 | sort -z | xargs -0 sha256sum )
}
tree_snapshot > "${SHIT_SMOKE_TMP}/tree-before.txt"

# v2 source + version bump.
cat > "${PKG_DIR}/${MOD_NAME}.py" <<'EOF'
def main():
    print("hello pip v2")
EOF
sed -i "s/version='1.0'/version='2.0'/" "${PKG_DIR}/setup.py"

smoke_start_shitd

SESSION="$(python3 -c 'import uuid; print(uuid.uuid4())')"
PID="$$"

smoke_log "SessionOpen session=${SESSION} pid=${PID}"
"${SHIT_BIN}" hook-send session-open \
    --session "${SESSION}" --pid "${PID}" --shell bash \
    --tty "$(tty 2>/dev/null || echo /dev/null)" \
    --sock "${SHIT_HOOK_SOCK}"

smoke_log "PreExec seq=1 pid=${PID} cwd=${PKG_DIR}"
"${SHIT_BIN}" hook-send pre-exec \
    --session "${SESSION}" --seq 1 --pid "${PID}" \
    --cwd "${PKG_DIR}" --shell bash --sock "${SHIT_HOOK_SOCK}"
sleep 0.7

# THE workload. LD_PRELOAD the shim. pip install --force-reinstall
# overwrites the v1 script + module at ~/.local. --force-reinstall
# (not just --upgrade) because pip's wheel-cache hashing on local
# path installs can short-circuit even when source content changed
# (the cache key depends on path + version, not content hash).
smoke_log "LD_PRELOAD=${SHIM_LIB} pip install ${PIP_FLAGS} --force-reinstall --no-cache-dir (v2)"
( cd "${PKG_DIR}" && LD_PRELOAD="${SHIM_LIB}" "${PIP_BIN}" install ${PIP_FLAGS} --force-reinstall --no-cache-dir . ) \
    >"${SHIT_SMOKE_TMP}/pip-v2.log" 2>&1
PIP_RC=$?
if [ "${PIP_RC}" -ne 0 ]; then
    smoke_log "pip-v2.log:"
    sed 's/^/    /' "${SHIT_SMOKE_TMP}/pip-v2.log" >&2
    smoke_fail "pip install --force-reinstall (v2) exited rc=${PIP_RC}"
fi

# No bytecode writes from the check itself: they are outside the
# command and would sit in ~/.local beside what undo restores.
V2_OUTPUT="$(PYTHONDONTWRITEBYTECODE=1 SHIT_DURING_UNDO=1 "${INSTALLED_BIN}")"
if [ "${V2_OUTPUT}" != "hello pip v2" ]; then
    smoke_log "pip-v2.log (last 50 lines):"
    tail -50 "${SHIT_SMOKE_TMP}/pip-v2.log" | sed 's/^/    /' >&2
    smoke_log "installed module content:"
    sed 's/^/    /' "${INSTALLED_MOD}" >&2
    smoke_fail "post-install module doesn't print v2 marker: '${V2_OUTPUT}'"
fi
V2_SHA="$(sha256sum "${INSTALLED_MOD}" | awk '{print $1}')"
if [ "${V2_SHA}" = "${V1_SHA}" ]; then
    smoke_log "pip-v2.log (last 50 lines):"
    tail -50 "${SHIT_SMOKE_TMP}/pip-v2.log" | sed 's/^/    /' >&2
    smoke_fail "v2 install didn't actually change the module (sha unchanged)"
fi
smoke_log "post-install: v2 module at ${INSTALLED_MOD}, sha=${V2_SHA:0:16}... (overwrote v1)"

sleep 0.5

"${SHIT_BIN}" hook-send post-exec \
    --session "${SESSION}" --seq 1 --exit-code 0 --sock "${SHIT_HOOK_SOCK}"
smoke_log "PostExec seq=1 exit=0"

sleep 1.0

SHIM_HITS="$(grep -hc 'shim pre-mutation' "${SHIT_SMOKE_TMP}"/state/shit/log/daemon.jsonl.* 2>/dev/null || echo 0)"
SHIM_HITS="$(printf '%s\n' ${SHIM_HITS} | awk '{s+=$1} END{print s+0}')"
smoke_log "shim notifications observed by daemon: ${SHIM_HITS}"

N_EVENTS="$(smoke_journal_count "1=1" 2>/dev/null || echo 0)"
smoke_log "journal events: ${N_EVENTS}"

smoke_log "running: shit undo --yes"
set +e
"${SHIT_BIN}" undo --yes > "${SHIT_SMOKE_TMP}/undo.log" 2>&1
UNDO_RC=$?
set -e
smoke_log "shit undo --yes exit=${UNDO_RC}"
sed 's/^/    /' "${SHIT_SMOKE_TMP}/undo.log" >&2

if [ ! -x "${INSTALLED_BIN}" ]; then
    smoke_log "undo log:"
    sed 's/^/    /' "${SHIT_SMOKE_TMP}/undo.log" >&2
    smoke_fail "${INSTALLED_BIN} missing post-undo — undo unlinked instead of restoring"
fi
if [ ! -f "${INSTALLED_MOD}" ]; then
    smoke_log "undo log:"
    sed 's/^/    /' "${SHIT_SMOKE_TMP}/undo.log" >&2
    smoke_fail "${INSTALLED_MOD} missing post-undo — undo unlinked instead of restoring"
fi

# Snapshot before running the script: running it could write
# __pycache__ entries undo never saw.
tree_snapshot > "${SHIT_SMOKE_TMP}/tree-after.txt"
POST_OUTPUT="$(PYTHONDONTWRITEBYTECODE=1 SHIT_DURING_UNDO=1 "${INSTALLED_BIN}")"
POST_SHA="$(sha256sum "${INSTALLED_MOD}" | awk '{print $1}')"

"${SHIT_BIN}" hook-send session-close --session "${SESSION}" --sock "${SHIT_HOOK_SOCK}"

TREE_SAME=1
if ! diff "${SHIT_SMOKE_TMP}/tree-before.txt" "${SHIT_SMOKE_TMP}/tree-after.txt" > "${SHIT_SMOKE_TMP}/tree.diff"; then
    TREE_SAME=0
    smoke_log "~/.local differs from the pre-state after undo:"
    sed 's/^/    /' "${SHIT_SMOKE_TMP}/tree.diff" >&2
fi
if [ "${SHIT_REQUIRE_OUTCOME_A:-}" = "1" ] && [ "${TREE_SAME}" != "1" ]; then
    smoke_fail "SHIT_REQUIRE_OUTCOME_A=1: ~/.local does not match the pre-state"
fi

# Outcome A — full undo (v1 module restored byte-identical)
if [ "${POST_SHA}" = "${V1_SHA}" ] && [ "${POST_OUTPUT}" = "hello pip v1" ]; then
    smoke_log "OUTCOME A — full undo (module restored to v1 byte-identical, output='${POST_OUTPUT}', shim hits=${SHIM_HITS})"
    smoke_log "PASS: pip-install-user-undo-linux (Outcome A)"
    exit 0
fi

# SHIT_REQUIRE_OUTCOME_A=1 makes Outcome A the only pass. Without it the
# smoke still accepts Outcome B (loud refusal) on hosts where the shim
# cannot see pip's writes.
if [ "${SHIT_REQUIRE_OUTCOME_A:-}" = "1" ]; then
    smoke_log "SHIT_REQUIRE_OUTCOME_A=1: Outcome B not accepted"
    smoke_log "  undo exit:    ${UNDO_RC}"
    smoke_log "  output now:   '${POST_OUTPUT}' (expected 'hello pip v1')"
    smoke_log "  sha now:      ${POST_SHA:0:16}..."
    smoke_log "  sha v1:       ${V1_SHA:0:16}..."
    smoke_log "  sha v2:       ${V2_SHA:0:16}..."
    smoke_log "  shim hits:    ${SHIM_HITS}"
    smoke_log "  journal evts: ${N_EVENTS}"
    smoke_fail "pip install --user overwrite undo didn't restore v1 (DR-CR-54.B regression)"
fi

# Outcome B — loud refusal acceptable. pip's wheel installer does
# a transactional rename of site-packages itself
# (site-packages -> ~ite-packages -> back), which arrives at the
# shim as a rename without a pre-image (the directory's content
# hash isn't recursively captured). The planner then can't fully
# reverse that op and surfaces a `conflicted` report row. That's
# the right signal — non-zero exit + named-conflict count — and
# satisfies the "loud about what I can't do" contract.
if [ "${UNDO_RC}" -ne 0 ] \
    && grep -qE "out-of-scope|outside|refus|conflict|${PKG_NAME}" "${SHIT_SMOKE_TMP}/undo.log"; then
    smoke_log "OUTCOME B — loud refusal (undo non-zero, log named conflict/out-of-scope)"
    smoke_log "PASS: pip-install-user-undo-linux (Outcome B)"
    exit 0
fi

# Outcome C — partial / wrong restore
smoke_log "OUTCOME C — partial / wrong restore"
smoke_log "  undo exit:    ${UNDO_RC}"
smoke_log "  output now:   '${POST_OUTPUT}' (expected 'hello pip v1')"
smoke_log "  sha now:      ${POST_SHA:0:16}..."
smoke_log "  sha v1:       ${V1_SHA:0:16}..."
smoke_log "  sha v2:       ${V2_SHA:0:16}..."
smoke_log "  shim hits:    ${SHIM_HITS}"
smoke_log "  journal evts: ${N_EVENTS}"
smoke_fail "pip install --user overwrite undo didn't restore v1 (outcome C)"
