#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SMOKE_NAME: preload-inode-reuse-undo-linux
# SMOKE_PLATFORM: linux
# SMOKE_TIER_REQUIRED: any
# SMOKE_RUNNER_HINT: ubuntu-24.04
# SMOKE_TIMEOUT_SEC: 60
# EXCLUDED_BY:
# EXCLUDED_REASON:

# Exercise both exclusive creation and rename into an empty slot after
# an uninstrumented unlink. The original snapshot must survive either way.
SHIT_REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
export SHIT_REPO_ROOT
# shellcheck source=lib.sh
source "${SHIT_REPO_ROOT}/tests/smoke/lib.sh"

bin="${SHIT_SMOKE_BIN_DIR}/shit"
shim="${SHIT_SMOKE_BIN_DIR}/libshit_preload_shim.so"
export SHIT_HELPER_DISABLED=1
smoke_start_shitd

for shape in direct rename; do
    work="${SHIT_SMOKE_TMP}/${shape}"
    mkdir "$work"
    cd "$work"
    session="$(python3 -c 'import uuid; print(uuid.uuid4())')"
    hook=("$bin" hook-send)
    "${hook[@]}" session-open --session "$session" --pid "$$" --shell bash --tty /dev/null --sock "$SHIT_HOOK_SOCK"
    printf 'PRECIOUS\n' > f
    chmod 640 f
    touch -t 202501020304.05 f
    before="$(stat -c '%a %y' f)"
    old="$(stat -c %i f)"
    "${hook[@]}" pre-exec --session "$session" --seq 1 --pid "$$" --cwd "$work" --shell bash --cmdline "preload inode reuse $shape" --sock "$SHIT_HOOK_SOCK"
    _SHIT_SESSION="$session" _SHIT_SEQ=1 LD_PRELOAD="$shim" python3 -c "open('f', 'w').write('overwritten')"
    rm f
    _SHIT_SESSION="$session" _SHIT_SEQ=1 LD_PRELOAD="$shim" python3 - "$shape" <<'PY'
import os, sys
path = 'f' if sys.argv[1] == 'direct' else 'temp'
with open(path, 'x') as file:
    file.write('different generation')
if path != 'f':
    os.rename(path, 'f')
PY
    current="$(stat -c %i f)"
    smoke_log "$shape original inode=$old incoming inode=$current"
    if [ "${SHIT_REQUIRE_INODE_REUSE:-0}" = 1 ] && [ "$old" != "$current" ]; then
        smoke_fail "$shape fixture did not reuse the inode"
    fi
    "${hook[@]}" post-exec --session "$session" --seq 1 --exit-code 0 --sock "$SHIT_HOOK_SOCK"
    "$bin" undo 1 --dry-run || smoke_fail "$shape dry run refused"
    [ "$(cat f)" = 'different generation' ] || smoke_fail "$shape dry run changed f"
    "$bin" undo 1 --yes || smoke_fail "$shape undo refused"
    cmp -s f <(printf 'PRECIOUS\n') || smoke_fail "$shape lost the original bytes"
    [ "$(stat -c '%a %y' f)" = "$before" ] || smoke_fail "$shape lost the original mode or mtime"
    [ "! -e temp" ] || smoke_fail "$shape left its temporary file"
    "${hook[@]}" session-close --session "$session" --sock "$SHIT_HOOK_SOCK"
done

smoke_log 'PASS: preload-inode-reuse-undo-linux (both original images restored)'
