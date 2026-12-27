# FreeBSD VM tooling for `shit` development

Scripts in this directory provision a FreeBSD 14 VM under qemu for
validating the BSD capture tier without touching the developer
workstation or a shared host. Two host/guest pairs work:

| Host | Guest | qemu | Root FS | Extra |
|------|-------|------|---------|-------|
| x86_64 Linux (KVM) | amd64 | `qemu-system-x86_64` | UFS (same as CI) | 8 GB second disk as zpool `shitzfs`, dataset `shitzfs/tmp` at `/tmp/zfs` |
| Apple Silicon macOS (HVF) | arm64 | `qemu-system-aarch64` | ZFS | none |

The guest arch follows `uname -m` on the host. Override with
`FBSD_VM_ARCH=amd64|aarch64`.

## Why a local VM and not just CI

CI (`cross-platform-actions/action` on FreeBSD) is the *gating* test
surface, but iteration cadence on it is slow (10-15 min per PR). A
local VM lets us reproduce CI behavior in seconds without burning
GitHub minutes. CI runs FreeBSD 14.2 on UFS; the amd64 VM runs 14.4
on UFS with a ZFS pool beside it, so a smoke can run on either FS.

## Why qemu and not UTM / VirtualBuddy

UTM, VirtualBuddy, and other GUI tools use qemu under the hood. We
go direct so the workflow is scriptable and reproducible. Every boot
is headless; the first one runs nuageinit (FreeBSD's cloud-init) from
the cidata ISO.

## Why FreeBSD only and not also NetBSD / OpenBSD / DragonFly

Per the S10 sprint plan, FreeBSD is the primary BSD; the others are
best-effort and validated only via compile-and-link CI. If a future
sprint promotes one of them to primary, we add another script here.

## Prereqs

x86_64 Linux:

- `qemu-system-x86_64` and `qemu-img`, writable `/dev/kvm`.
- `mkisofs`, `genisoimage` or `xorriso` for the cidata ISO.
- `curl`, `xz`, `rsync`, `ssh-keygen`, `sha512sum`.
- Space for sparse qcow2 disks and cargo artifacts. Use
  `FBSD_VM_WORK_DIR` to keep the images outside the checkout.

Apple Silicon macOS:

- `qemu` from Homebrew (`brew install qemu`), which ships the edk2
  aarch64 firmware.
- ~10 GB free disk.

## Scripts

| Script | Purpose |
|--------|---------|
| `provision.sh` | Download the FreeBSD image into `download/`, verify it against the release `CHECKSUM.SHA512`, build a cidata ISO with an SSH key, boot once. On amd64 it waits for ssh and runs `guest-setup.sh`. |
| `guest-setup.sh` | Runs in the guest: the B04 job's packages plus `bash`, `doas.conf`, rustup 1.88 (amd64), zpool on the second disk. Idempotent. |
| `boot.sh [--wait]` | Boot the provisioned VM headless with SSH forwarded to loopback on `FBSD_VM_SSH_PORT` (default 2225). |
| `ssh.sh` | Connect to the guest as `freebsd` using the work directory's key pair and known_hosts. |
| `sync.sh` | rsync the checkout into the VM under `~/shit/`. Excludes `target/`, `vendor/`, `.git`, `.docs/`, `.refs/`. |
| `run-smoke.sh <name>` | sync, release build, run one `tests/smoke/<name>`. `SMOKE_TMPDIR=/tmp/zfs` runs it on ZFS. |
| `run-fbsd-smokes.sh [name ...]` | sync, then the B04 job's loop: pf, doctor gate, the `freebsd-vm` bucket under `timeout 300`, per-smoke TSV copied to the work dir. Each run keeps every smoke's log, `shitd.log`, daemon JSON log and journal under `~/smoke-runs/<stamp>-<tag>-<pid>/` in the guest. A name given N times runs N times. |
| `doctor.sh` | Build `shit` in the VM and print `shit doctor`. |
| `teardown.sh [--stop]` | Power the guest off; without `--stop`, delete the disks. The downloaded image stays cached. |
| `snapshot.sh save\|restore` | On amd64, save or restore the `provisioned` snapshot of both qcow2 disks while the VM is stopped. |
| `test-host.sh` | Run offline host checks with `qemu-img` and `qemu-io`. |

## Shared amd64 VM on hasu

From the desired checkout on nomad, sync the sources to your assigned
checkout on hasu. B8a used `~/shit-lanes/b8a`:

```sh
ssh mfwolffe@hasu 'mkdir -p ~/shit-lanes/b8a'
rsync -a --delete --exclude target --exclude .git ./ mfwolffe@hasu:shit-lanes/b8a/
ssh mfwolffe@hasu
```

On hasu, enter Bash from the default fish login and set the VM
configuration. Use the same work directory and port for every command
against this VM. Coordinate with other lanes before starting, stopping,
restoring, or replacing the guest checkout.

```sh
bash
cd ~/shit-lanes/b8a
export FBSD_VM_WORK_DIR="$HOME/shit-lanes/freebsd-vm"
export FBSD_VM_SSH_PORT=2225
df -h /
```

Check the host's free space before provisioning and builds. Stop work
if it drops below 8 GiB. Measure allocated VM disk space in bytes with
`du -s -B1 "$FBSD_VM_WORK_DIR"`. The directory budget is 14 GB.

For a fresh VM, check the forwarding port with
`ss -lnt "( sport = :$FBSD_VM_SSH_PORT )"`. If it is taken, select a
free port for the new VM. hasu supplies QEMU and writable `/dev/kvm`.
Use Nix to supply the seed ISO tool and save the clean disks before
syncing and building. The stock image runs `freebsd-update` on first
boot, so SSH can take several minutes. Watch
`$FBSD_VM_WORK_DIR/vm.log` from another hasu session.

```sh
nix-shell -p xorriso --run 'tools/freebsd-vm/provision.sh'
tools/freebsd-vm/teardown.sh --stop
tools/freebsd-vm/snapshot.sh save
```

For an existing VM:

```sh
tools/freebsd-vm/boot.sh --wait
tools/freebsd-vm/ssh.sh
tools/freebsd-vm/sync.sh
tools/freebsd-vm/run-fbsd-smokes.sh
SMOKE_TMPDIR=/tmp/zfs tools/freebsd-vm/run-fbsd-smokes.sh
tools/freebsd-vm/teardown.sh --stop
```

Exit the guest SSH session before running another host script. To
automate the host commands from nomad, pipe them to
`ssh mfwolffe@hasu bash -s`. Redirect `ssh.sh` from `/dev/null` when
running a guest command that needs no input inside that batch. The
smoke runners sync the checkout automatically. Provisioning links
the guest workspace's `~/shit/target` to `~/target-lanes`. The build
cache survives source syncs and also serves manual cargo commands in `~/shit`.

To roll back after a wedged guest, stop it and restore the snapshot.
This discards all guest disk changes since the save, including source
syncs, build output, and smoke logs. Copy any evidence you need to
hasu before restoring.

```sh
tools/freebsd-vm/teardown.sh --stop
tools/freebsd-vm/snapshot.sh restore
tools/freebsd-vm/boot.sh --wait
```

`FBSD_VM_WORK_DIR` may contain spaces but not a single quote: rsync
parses its `-e` string itself, and the scripts single-quote each ssh
option for it.

The B04 CI job runs the bucket twice, with TMPDIR on the image's UFS
root and on a file-backed `shitzfs` pool at `/tmp/zfs`, so CI covers
the same two filesystems as this VM. The guest setup delegates ZFS
snapshot, destroy, and mount permissions on `shitzfs/tmp` to the
guest user. Both the amd64 VM and B04 use rustup 1.88.

To chase a flake, repeat the name and read the failing iteration's
directory afterwards; a later run never clears an earlier one:

```
SMOKE_TMPDIR=/tmp/zfs SMOKE_TAG=rsync-loop tools/freebsd-vm/run-fbsd-smokes.sh \
  rsync-incremental-undo-fbsd.sh rsync-incremental-undo-fbsd.sh ...
tools/freebsd-vm/ssh.sh 'ls ~/smoke-logs/'   # 001-..., 002-..., each with events.tsv
```

## Working state directory

Everything lives under `tools/freebsd-vm/work/` (gitignored) or
`$FBSD_VM_WORK_DIR`.

```
work/
  download/FreeBSD-*.qcow2.xz   # downloaded base image + CHECKSUM.SHA512
  download/*.sha512.verified    # hash that matched the release file; reused offline
  freebsd14-amd64.qcow2         # working root disk (arm64: freebsd14-arm64.qcow2)
  zpool-disk.qcow2              # amd64 only: second disk for shitzfs
  efivars.fd                    # arm64 only
  cidata.iso                    # cloud-init seed (regenerated each provision)
  id_ed25519, id_ed25519.pub    # local-only SSH key pair
  known_hosts                   # the VM's host key, kept out of ~/.ssh
  vm.log                        # serial console log
  vm.pid                        # running qemu PID when up
  smoke-results-<tag>.tsv       # last run-fbsd-smokes.sh results per SMOKE_TAG
```

## Standing rule (paired with `DEFERRED-RUNTIME.md` standing rule)

These scripts are the **only** sanctioned way to exercise BSD
runtime-tier code in this project. A future sprint that wants to add
a different mechanism (UTM-based dev loop, Vagrant box, Tart-based,
etc.) must:

1. Pass `shit doctor` runtime check on the existing qemu path first.
2. Add an audit-doc entry explaining the new mechanism's blast radius
   and how it complies with the "VM-first runtime" rule.
3. Get a written go-ahead. Don't add a path that ends in `sudo` on the
   workstation.
