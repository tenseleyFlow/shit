#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Run an ES smoke from the Tart host, or run one or more smokes directly
# in the guest with --guest. The guest always uses its release target.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

IN_GUEST=0
if [ "${1:-}" = "--guest" ]; then
    IN_GUEST=1
    shift
fi
AS_USER=0
if [ "${1:-}" = "--user" ]; then
    AS_USER=1
    shift
fi
if [ "$#" -eq 0 ]; then
    set -- tests/smoke/es-unlink-undo-macos.sh
fi
for smoke in "$@"; do
    if [ ! -f "${REPO_ROOT}/${smoke}" ]; then
        echo "smoke script not found: ${REPO_ROOT}/${smoke}" >&2
        exit 2
    fi
done

if [ "${IN_GUEST}" -eq 0 ]; then
    "${SCRIPT_DIR}/sync.sh"
    args=(--guest)
    if [ "${AS_USER}" -eq 1 ]; then
        args+=(--user)
    fi
    printf -v remote '%q ' "SHIT_ES_ALLOW_SKIP=${SHIT_ES_ALLOW_SKIP:-0}" \
        tools/macos-tart-vm/run-es-smoke.sh "${args[@]}" "$@"
    exec "${SCRIPT_DIR}/ssh.sh" "cd shit && ${remote}"
fi

cd "${REPO_ROOT}"
export PATH="${HOME}/.cargo/bin:/opt/homebrew/bin:${PATH}"
export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="${REPO_ROOT}/target"
export SHIT_SMOKE_BIN_DIR="${CARGO_TARGET_DIR}/release"
# In this guest, injecting the shim aborts arm64e platform binaries (#274).
unset DYLD_INSERT_LIBRARIES

cargo build --release --locked -p shit -p shitd -p shit-helper
helper="${SHIT_SMOKE_BIN_DIR}/shit-helper"
codesign --force --options runtime \
    --entitlements packaging/codesign/macos-entitlements.plist --sign - "${helper}"
if ! codesign -d --entitlements - "${helper}" 2>&1 \
    | grep 'com.apple.developer.endpoint-security.client' >/dev/null; then
    echo 'helper missing ES entitlement' >&2
    exit 1
fi

run_smoke() (
    smoke="$1"
    log="$(mktemp -t run-es-smoke)" || exit 1
    trap 'rm -f "${log}"' EXIT
    runner=()
    if [ "${AS_USER}" -eq 0 ] && [ "${smoke##*/}" != fsevents-fallback-macos.sh ]; then
        runner=(sudo -n "SHIT_SMOKE_BIN_DIR=${SHIT_SMOKE_BIN_DIR}")
    fi
    if "${runner[@]+"${runner[@]}"}" "${smoke}" 2>&1 | tee "${log}"; then
        if grep -q '\] SKIP:' "${log}" && [ "${SHIT_ES_ALLOW_SKIP:-0}" != "1" ]; then
            echo "[run-es-smoke] ${smoke} skipped on the ES guest; treating as failure" >&2
            exit 1
        fi
    else
        exit "$?"
    fi
)

status=0
for smoke in "$@"; do
    echo "[run-es-smoke] running ${smoke}"
    if run_smoke "${smoke}"; then
        echo "[run-es-smoke] PASS ${smoke}"
    else
        echo "[run-es-smoke] FAIL ${smoke}" >&2
        status=1
    fi
done
exit "${status}"
