#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

# Runs a command with SHIT_DIFF_CASEFOLD_ROOT on a small ext4 image that
# supports case folding. The mount lives in a private namespace and ends with
# the command. Where the image cannot be mounted, the command runs without it
# and the cases that need it report "unsupported".

set -euo pipefail

if [[ "${1:-}" == --inner ]]; then
    # As root in the new namespace: mount, then return to the caller's user.
    work=$2 uid=$3 gid=$4
    shift 4
    mount -o loop "$work/casefold.img" "$work/mnt"
    chown "$uid:$gid" "$work/mnt"
    # The caller's environment, minus what sudo changed.
    exec setpriv --reuid "$uid" --regid "$gid" --init-groups \
        env -i "$BASH" -c 'source "$1"; shift; exec "$@"' bash "$work/environment" "$@"
fi

[[ $# -ge 2 ]] || { echo "usage: $0 WORK_DIR COMMAND..." >&2; exit 2; }
work=$1
shift
mkdir -p -- "$work"
work="$(mktemp -d "$(cd -- "$work" && pwd -P)/casefold.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
mkdir -- "$work/mnt"
truncate -s 96M "$work/casefold.img"
self="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/$(basename -- "${BASH_SOURCE[0]}")"
namespace=(sudo -n unshare --mount --propagation private "$BASH")
if ! mkfs.ext4 -q -O casefold -E encoding=utf8 "$work/casefold.img" \
    || ! "${namespace[@]}" -c 'mount -o loop "$1/casefold.img" "$1/mnt"' bash "$work"; then
    echo "no case-insensitive root on this host" >&2
    "$@"
    exit
fi
export SHIT_DIFF_CASEFOLD_ROOT="$work/mnt"
export -p > "$work/environment"
"${namespace[@]}" "$self" --inner "$work" "$(id -u)" "$(id -g)" "$@"
