#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Offline tests for the host scripts. Requires qemu-img and qemu-io.

set -euo pipefail

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
export FBSD_VM_ARCH=amd64 FBSD_VM_WORK_DIR="${tmp}/test vm"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export FBSD_VM_SSH_PORT=2235
# shellcheck source=common.sh
source "${script_dir}/common.sh"

if FBSD_VM_SSH_PORT=65536 bash -c 'source "$1"' _ "${script_dir}/common.sh"; then
  log "accepted an invalid SSH port"
  exit 1
fi

(
  ssh() {
    if [[ "$1" != -n ]]; then
      cat >/dev/null
    fi
  }
  wait_for_ssh 5
  read -r next_command
  [[ "${next_command}" == "next host command" ]]
) <<<"next host command"

printf '%s\n' "$$" >"${QEMU_PIDFILE}"
"${script_dir}/teardown.sh" --stop
[[ ! -f "${QEMU_PIDFILE}" ]]

qemu-img create -q -f qcow2 "${DISK_QCOW2}" 4M
qemu-img create -q -f qcow2 "${ZPOOL_QCOW2}" 4M
for disk in "${DISK_QCOW2}" "${ZPOOL_QCOW2}"; do
  qemu-io -f qcow2 -c 'write -P 0x12 0 512' "${disk}"
done
"${script_dir}/snapshot.sh" save
for disk in "${DISK_QCOW2}" "${ZPOOL_QCOW2}"; do
  qemu-io -f qcow2 -c 'write -P 0x34 0 512' "${disk}"
done
"${script_dir}/snapshot.sh" restore
for disk in "${DISK_QCOW2}" "${ZPOOL_QCOW2}"; do
  qemu-io -f qcow2 -c 'read -P 0x12 0 512' "${disk}"
done

qemu-img snapshot -d provisioned "${ZPOOL_QCOW2}"
qemu-io -f qcow2 -c 'write -P 0x56 0 512' "${DISK_QCOW2}"
if "${script_dir}/snapshot.sh" restore; then
  log "restored an incomplete snapshot"
  exit 1
fi
qemu-io -f qcow2 -c 'read -P 0x56 0 512' "${DISK_QCOW2}"
log "host tests passed"
