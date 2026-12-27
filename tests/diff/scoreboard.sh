#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail
exec python3 "$(dirname -- "${BASH_SOURCE[0]}")/scoreboard.py" "$@"
