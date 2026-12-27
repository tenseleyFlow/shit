#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

# Removes the file capabilities of every file named. Each removal is tried
# whatever happened to the others, and errors are reported at the end.

set -uo pipefail

[[ $# -ge 1 ]] || { echo "usage: $0 FILE..." >&2; exit 2; }
problems=()
setcap="$(command -v setcap || echo setcap)"
for file in "$@"; do
    [[ -e "$file" ]] || continue
    if caps=$(getcap "$file") && [[ -z "$caps" ]]; then
        continue
    fi
    sudo -n "$setcap" -r "$file" || problems+=("cannot clear $file")
    if ! caps=$(getcap "$file"); then
        problems+=("cannot read the capabilities of $file")
    elif [[ -n "$caps" ]]; then
        problems+=("still set: $caps")
    fi
done
[[ ${#problems[@]} == 0 ]] && exit 0
printf '%s\n' "${problems[@]}" >&2
exit 1
