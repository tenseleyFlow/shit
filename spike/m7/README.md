# M7 reproduction

Draft spike only. Read the [decision and limits](../../docs/design/macos-entitlement-free-preimages.md).
All commands start at the repository root unless a guest directory is specified.
Keep assertions enabled. The tests create and mutate their own fixtures. Use an
interactive login session for AppKit. None of these tests invokes undo.

## Apple Silicon host, SIP enabled

Requires the Apple command line tools, Rust, Go and Python 3. The PATH test
also needs installed Homebrew coreutils and GNU tar under `/opt/homebrew`.
Use a fresh shell without existing preload variables. Keep 12 GiB free.
Use the same shell for all host commands.

```sh
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="$HOME/.cache/shit-lanes/target" CARGO_BUILD_JOBS=6 CARGO_INCREMENTAL=0
export M="$HOME/.cache/shit-lanes/m7" GOCACHE="$HOME/.cache/shit-lanes/m7/go-cache"
mkdir -p "$M"
floor_m7() { df -h / && df -k / | awk 'NR==2 {exit ($4 < 12582912)}' || exit 1; }
floor_m7
spike/m7/build-mutators.sh "$M"
floor_m7
cargo build --locked --release -p shit-preload-shim -p shit-proto
floor_m7
rustc -O -C panic=abort --edition 2024 spike/m7/receiver.rs \
  --extern shit_proto="$CARGO_TARGET_DIR/release/libshit_proto.rlib" \
  -L dependency="$CARGO_TARGET_DIR/release/deps" -o "$M/receiver"
floor_m7
clang -Wall -Wextra -O2 spike/m7/edit.c -o "$M/sed"
floor_m7
clang -O2 -Wall -fblocks -framework CoreServices spike/m7/events.c -o "$M/events"
"$M/events"
python3 spike/m7/clones.py
python3 spike/m7/tools.py
spike/m7/host-check.sh --api
```

`tools.py` runs each ad hoc copy once with and once without injection.
Expect termination on the measured host. It never edits a system binary.
It then runs 200 pairs per row. Columns in [tools.txt](evidence/tools.txt)
are variant, fixture, exact old-byte hits, pairs, median and p99 added µs,
and counts by sequence of received calls. Signed rows give mode, process
return code, hit and diagnostic. The rejection row times `lipo -archs`.
The GUI row can be repeated alone with `python3 spike/m7/tools.py 200 gui`.
The tiny `edit.c` understands only this test's one edit. Never put it on a
real PATH. See [events.txt](evidence/events.txt) and [clones.txt](evidence/clones.txt)
for the other host runs.

Verify the Go linkage separately. The second build failed on the measured SDK.

```sh
otool -L "$M/rewrite"
floor_m7
CGO_ENABLED=1 go build -trimpath -ldflags='-linkmode=external -extldflags=-static' \
  -o "$M/static" spike/m7/rewrite.go
```

## Stock Mac, owner only

Inspect [host-check.sh](host-check.sh). Use an idle machine with no concurrent
Time Machine backup, no other snapshot creator and no other mounted data
volume. Do not attach any disks during the check. `tmutil` operates across
eligible APFS volumes and uses second-resolution names. The script rejects
additional mounted writable data volumes. Run once from a terminal whose
privacy grants you can identify. No settings need to be changed.

```sh
sudo spike/m7/host-check.sh --owner
```

The check tries a unique direct snapshot, falling back to a single
`tmutil localsnapshot` request on EPERM. It mounts once, checks a random
marker, unmounts and deletes only the new Data UUID. Save the output including
errors. If the OS changes its output or cleanup fails, inspect
`diskutil apfs listSnapshots /System/Volumes/Data` and `mount` first. Never
delete by volume or shared Time Machine date. The short transaction ignores
terminal interrupts. An unclean shutdown can leave a mount or snapshot behind.

## Disposable guest only

Use a dedicated, host-only Tart clone with no other jobs or backups.
The retained M7 guest is stopped. **Never boot the clone with Internet
access.** The copied runner LaunchAgent can start again on login. If preparing
a fresh clone, use `floor_m7` and `TART_NO_AUTO_PRUNE=1 tart clone shit-m03 shit-m07`
only when the destination does not exist. Never run these experiments on the source.

```sh
tart run --no-graphics --net-host shit-m07
```

In the prepared host shell, wait for login, then unload and verify the cloned
agent before any tests. Adapt the host key location to the existing Tart setup.

```sh
ip=$(tart ip --wait 90 shit-m07)
guest_m7() {
  ssh -i "$HOME/.shit-tart-vm/id_ed25519" -o BatchMode=yes \
    -o UserKnownHostsFile="$M/known_hosts" -o StrictHostKeyChecking=accept-new "admin@$ip" "$@"
}
guest_m7 'label=$(basename ~/Library/LaunchAgents/actions.runner.*.plist .plist)
  sudo -n launchctl bootout gui/$(id -u)/$label
  if launchctl print gui/$(id -u)/$label 2>/dev/null || pgrep -f "[R]unner.Listener"; then exit 1; fi
  sw_vers; csrutil status; fdesetup status; df -h /; mkdir -p /tmp/m7'
tar -C "$M" -cf - M7Save.app rewrite | guest_m7 'cd /tmp/m7 && tar -xf -'
guest_m7 'cd /tmp/m7 && cat >snapshots.py && python3 snapshots.py isolated-guest >results.csv' <spike/m7/snapshots.py
guest_m7 'cat /tmp/m7/results.csv' >"$M/guest.csv"
guest_m7 'cd /tmp/m7 && cat >host-check.sh && sudo -n sh host-check.sh --api && sudo -n sh host-check.sh --owner' <spike/m7/host-check.sh
```

Check that the SSH target is the clone. The benchmark verifies all six
mutations, performs a second overwrite on the copy target, then checks the
original bytes through a read-only mount and deletes by UUID each round.
It spaces starts by at least 1.05 seconds. Use this on the saved
[CSV](evidence/snapshots.csv) or substitute `"$M/guest.csv"`.

```sh
python3 - spike/m7/evidence/snapshots.csv <<'PY'
import csv, sys
header, *rows = csv.reader(open(sys.argv[1]))
assert len(rows) == 200 and all(r[-1] == "6" for r in rows)
for label, cols in [(header[i], [i]) for i in range(1,7)] + [("ready", [1,2]), ("all", range(1,7))]:
    s = sorted(sum(int(r[i]) for i in cols) for r in rows)
    print(label, s[99], s[197])
PY
```

### Short guest checks

Use `guest_m7` to open an interactive session in the clone. For each trial
record the Data UUID list before and after. Clean up each confirmed new
UUID with `sudo -n diskutil apfs deleteSnapshot /System/Volumes/Data -uuid "$uuid"`
after unmounting. Never reuse an old snapshot as a successful trial.

* In `/tmp/m7`, write A to `test`, run `tmutil localsnapshot` as admin and
  inspect `diskutil apfs listSnapshots /System/Volumes/Data`. Set `name` to
  the new full snapshot name. Write B, then run
  `mount_apfs -o rdonly,nobrowse,noexec,nosuid,nodev -s "$name" /System/Volumes/Data "$PWD/mnt"`,
  `cat mnt/private/tmp/m7/test`, and `umount "$PWD/mnt"` as admin.
* Repeat just after a second boundary, using `sudo -n tmutil localsnapshot`
  both after writing A and after writing B. List the UUID and XID after
  each request. Write C and read the second snapshot as above. If the
  calls cross a second boundary, clean up both and repeat.
* Check sudo's environment with `env DYLD_M7=active sudo -n /usr/bin/printenv DYLD_M7`.
  A missing marker is an environment check, not evidence of a shim callback.
* For the one-shot system job, create disposable images in `/tmp/m7`
  using fresh image names. Do not replace existing images. In the guest run

```sh
cd /tmp/m7
hdiutil create -size 256m -fs APFS -volname M7Extra -type SPARSE extra2
hdiutil attach extra2.sparseimage -nobrowse
hdiutil create -size 64m -fs HFS+ -volname M7HFS -type SPARSE hfs2
hdiutil attach hfs2.sparseimage -nobrowse
tmutil isexcluded /Volumes/M7Extra /Volumes/M7HFS
```

From the host, install only the temporary guest job.

```sh
guest_m7 'sudo -n tee /var/root/m7-once.plist >/dev/null && sudo -n launchctl bootstrap system /var/root/m7-once.plist' <spike/m7/job.plist
```

After the job exits, run in the guest

```sh
sudo -n cat /var/root/m7-once.out /var/root/m7-once.err
sudo -n launchctl bootout system/local.m7.once
for v in /System/Volumes/Data /Volumes/M7Extra /Volumes/M7HFS; do
  diskutil apfs listSnapshots "$v"
done
echo old >/Volumes/M7HFS/test
python3 -c 'import ctypes; c=ctypes.CDLL(None,use_errno=True); print(c.clonefile(b"/Volumes/M7HFS/test", b"/Volumes/M7HFS/new2",0),ctypes.get_errno())'
hdiutil detach /Volumes/M7Extra
hdiutil detach /Volumes/M7HFS
```

Delete the job's new snapshot by UUID as above, verify the original list
and no remaining test mount, then `sudo -n shutdown -h now` **in the clone**.
Verify `tart list` and `df -h /` on the host.
