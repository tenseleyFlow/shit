#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later

set -euo pipefail

# shellcheck source=common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

case "${1:-}" in
  save) action=-c ;;
  restore) action=-a ;;
  *) log "usage: snapshot.sh save|restore"; exit 2 ;;
esac
if [[ "${FBSD_VM_ARCH}" != amd64 ]]; then
  log "provisioned snapshots are supported on amd64 only"
  exit 2
fi
if vm_running; then
  log "stop the VM before saving or restoring its disks"
  exit 2
fi
require qemu-img

snapshot=provisioned
disks=("${DISK_QCOW2}" "${ZPOOL_QCOW2}")
# Check both disks before changing either. qemu-img refuses a disk
# image locked by QEMU even if the PID file is missing.
for disk in "${disks[@]}"; do
  snapshots="$(qemu-img snapshot -l "${disk}")"
  if awk -v name="${snapshot}" '$2 == name { found = 1 } END { exit !found }' <<<"${snapshots}"; then
    if [[ "${action}" == -c ]]; then
      log "${disk} already has a ${snapshot} snapshot"
      exit 2
    fi
  elif [[ "${action}" == -a ]]; then
    log "${disk} has no ${snapshot} snapshot"
    exit 2
  fi
done

qemu-img snapshot "${action}" "${snapshot}" "${DISK_QCOW2}"
if ! qemu-img snapshot "${action}" "${snapshot}" "${ZPOOL_QCOW2}"; then
  if [[ "${action}" == -c ]]; then
    qemu-img snapshot -d "${snapshot}" "${DISK_QCOW2}"
  else
    log "root disk restored; resolve the pool disk error and retry before booting"
  fi
  exit 1
fi
log "${1} complete for both disks"
