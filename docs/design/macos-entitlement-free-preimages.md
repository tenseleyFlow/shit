# Earlier file content on stock macOS (M7)

Design spike, 2026-12-27. Draft for review only. Keep the
[prototypes and measurements](../../spike/m7/README.md) on this branch.

**No candidate supports arbitrary exact command undo on a stock Mac.**
For a small, explicitly selected folder, prototype a synchronous pre-exec
`clonefile` pass. It preserved bytes even for absolute platform commands.
Treat the result as a folder checkpoint until scope, attribution and
metadata can all be proved. Keep the current shim for cooperating programs.
Do not silently replace tools, depend on Time Machine or claim protection
when the shell did not establish a boundary.

## What was tested

* **Host** means nomad, Apple Silicon, macOS 26.4.1 (25E253), SIP enabled,
  FileVault on and Data unlocked. All experiments ran as the login user.
  No privacy grants changed. The release build was `shit-preload-shim`
  from `0b1de27f`. No Developer ID distribution was tested.
* **Guest** means an isolated Tart clone, macOS 15.7.7 (24G720), SIP off,
  AMFI relaxed and FileVault off. Its permissions cannot establish stock
  policy. The guest was stopped after cleanup.
* **Documentation** and design inferences are called out below. The
  EndpointSecurity entitlement was declined. No proposed field path
  depends on it.

A hit means exact prior **target** bytes, including the displaced destination
of a rename. It says nothing by itself about undoing the source move, ACLs,
links, other effects or who wrote the file. Files held short, distinct lines.
The GUI fixture is a background AppKit application launched through Launch
Services, doing an atomic Foundation save. It models a bracketed save. A
save in an independently running editor lacks that shell boundary.

| Source | /bin/rm | /bin/mv over | /bin/cp over | Apple sed -i | Go rewrite | AppKit |
|---|---|---|---|---|---|---|
| Fresh Data snapshot, guest | yes | yes | yes | yes | yes | yes |
| Direct snapshot API, unentitled | denied | denied | denied | denied | denied | denied |
| PATH substitution plus shim, host | no | no | no | no | see below | no |
| Local ad hoc copies, host | killed | killed | killed | killed | no effect | no effect |
| FSEvents with read access | no | no | no | no | no | no |
| File Provider or FSKit on existing APFS | no | no | no | no | no | no |
| Pre-exec clones, host, in scope | yes | yes | yes | yes | yes | yes |

For the signed row, the copies themselves failed. Absolute paths still run
the originals. For the PATH row, the first four columns ask about the
**originals**. Bare names have different results below. For FSEvents the
unlink and repeated edits were measured, the other cells follow from the
interface. Both extension rows are documentation findings.

**Go qualification.** Go 1.27.3 with `CGO_ENABLED=0` still imported
libSystem and libresolv per `otool -L`. The explicit external static link
failed with `library 'crt0.o' not found`. The tested Go process received
the shim and sent old bytes 200/200 times through `open`. A truly static
writer would have no dyld interposition. A prior snapshot or clone works
independently of linkage. That last result is inferred.

Times below are median / p99 in milliseconds, nearest ranks 100 and 198
of 200, unless marked otherwise. Runs shared the host. They measure added
work for the identified operation, excluding journal, durable storage,
planning and undo. An unavailable interface has no successful timing.

## APFS snapshots

**Guest measurements.** The admin user could request `tmutil localsnapshot`,
mount a snapshot at a user-owned directory and read the old marker. Root
also succeeded, including a one-shot system launchd job reporting UID 0.
No Time Machine destination was configured. The
[200 timed rounds](../../spike/m7/evidence/snapshots.csv) used
`sudo -n` for each system tool. Each round used a fresh snapshot before
six independent mutations on different files. All 1,200 comparisons passed.
Starts were spaced by at least 1.05 seconds.

| Operation | Median / p99 ms |
|---|---:|
| tmutil localsnapshot | 264.25 / 498.73 |
| Identify the snapshot with diskutil | 36.53 / 55.98 |
| Create through identification, paired sum | 299.69 / 542.09 |
| mount_apfs -s, read-only | 19.05 / 31.70 |
| Read and compare all six targets | 4.14 / 9.16 |
| Unmount | 16.91 / 29.37 |
| Delete the Data UUID | 559.06 / 581.35 |
| Sum of timed phases per snapshot | 897.49 / 1165.21 |

Charge a fresh snapshot to each command. The table excludes inventory
before creation, verification after deletion, pacing and the commands.
Readback used the physical Data-relative path under the mount, for example
`private/tmp/…`. The sealed System root is a different volume.

**Why sharing fails.** In every round, another write to the copy target
left the snapshot at the original version. In a separate trial we wrote A,
requested a snapshot, wrote B, requested another and wrote C. Both requests
reported success at `2026-12-27-144409` with identical UUID and XID 66535.
The second mount read A. Undo of the second overwrite needs B. A successful
exit, a date or an FSEvents history cannot recover it. Reuse requires
independent proof the file was unchanged, or every intervening version
already saved. The measured event stream provides neither.

**Who can call the API.** Direct `fs_snapshot_create` returned EPERM on all
200 attempts per environment. Rejection took 0.79 / 1.04 **µs** on the
host as user and 0.79 / 4.46 **µs** as guest root. Root
`fs_snapshot_mount` also returned EPERM against a real guest snapshot.
The [system call manual](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/fs_snapshot_create.2)
documents privilege and entitlement requirements. The
[XNU dispatcher](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/vfs/vfs_syscalls.c)
checks snapshot entitlements, including `com.apple.private.vfs.snapshot`
and, on current main, `com.apple.developer.vfs.snapshot`. A name in source
does not establish availability to an ordinary Developer ID build.
Running a daemon as root supplies no such entitlement. A privileged
broker would need admin installation and privileged service work on each
command, even if no password prompt recurs. Apple's tools are a separate
path whose authorization, privacy context, output and naming can change.

**Volumes and lifetime.** The guest marked Data snapshots purgeable.
A second APFS disk image and an HFS+ image were both excluded by
`tmutil isexcluded`. The system job produced only a Data snapshot. The APFS
image had none and diskutil rejected the HFS+ volume. No physical external
disk was tested. Per `tmutil(8)`, a request spans APFS volumes included in
backup. Require a positive identity for each affected volume, even when
unlocked. Never assume an external, excluded, locked or non-APFS volume
is covered. Apple's [local snapshot policy](https://support.apple.com/en-us/guide/mac-help/mh35933/mac)
describes hourly automatic snapshots, typically up to 24 hours and subject
to earlier space pressure. There is no measured minimum lifetime for a
manual request. Changed blocks consume space. Copy verified bytes promptly
into the store. Reject stale, purged, mismatched, unmounted or unreadable
dependencies before any inverse. Never revert a whole volume for one command.

**Owner check still required.** Run
`sudo spike/m7/host-check.sh --owner` once under the
[documented conditions](../../spike/m7/README.md#stock-mac-owner-only).
Only this can confirm here whether stock root gets the same direct API
denials, whether the command-line path creates a fresh Data snapshot in
that terminal's privacy context, whether the unlocked FileVault marker is
readable through a mount, and whether unmount and UUID deletion succeed.
The guest passed this check. A host pass would still leave standard-user
rights, a signed launch daemon's privacy grants, locked volumes, external
hardware and stock latency distributions open. No root experiment ran on
nomad beyond checking noninteractive sudo availability.

## Substitutes and locally signed tools

**Host measurements.** The [receiver](../../spike/m7/receiver.rs) decoded
the actual shim protocol, checked both primary and extra pre-images by path
and bytes and acknowledged notifications. A barrier after process exit
separated trials. Each [timing](../../spike/m7/evidence/tools.txt) subtracts
a plain system command from its paired variant, alternating order. It
includes lookup, differences between implementations, loader and IPC.
All nine absolute Apple tools sent **zero** notifications in 200 runs each.
The substitute counts below apply only to direct bare-name launches.

| Tool | Substitute old bytes | Added ms |
|---|---:|---:|
| rm | 200/200 | 5.78 / 7.80 |
| mv | 200/200 | 6.49 / 8.71 |
| cp | 200/200 | 6.74 / 14.70 |
| single-expression edit fixture | 200/200 | 4.53 / 7.34 |
| ln -f | 200/200 | 6.73 / 16.18 |
| chmod | 200/200 | 6.18 / 7.38 |
| touch | 200/200 | 5.74 / 7.38 |
| install | 200/200 | 5.49 / 6.79 |
| tar extract | 200/200 | 5.95 / 8.70 |

Homebrew coreutils 9.12 and GNU tar 1.35 supplied eight tools. GNU sed was
absent. The ninth is a local temp-file plus rename implementation of
`sed -i '' s/old/new/ b` only. No general sed compatibility is implied.
The chmod and touch checks verify a metadata change and old bytes, without
proving a metadata inverse.

| Other launch, same PATH and shim request | Old bytes | Added ms |
|---|---:|---:|
| /bin/sh -c with inherited PATH | 0/200 | 1.71 / 4.53 |
| /bin/sh resetting PATH | 0/200 | 0.02 / 1.07 |
| /usr/bin/xargs rm | 0/200 | 0.41 / 1.04 |
| /usr/bin/find -exec rm | 0/200 | 0.47 / 1.98 |
| Go, no substitution | 200/200 | 3.65 / 4.87 |
| open to AppKit atomic save | 0/200 | 0.08 / 14.68 |

The stock intermediate process can strip DYLD variables even when PATH
survives. Guest sudo dropped a DYLD marker before a successful removal.
Do not assume injection across a privilege boundary. A user would opt into
PATH changes and installation of alternate executables. No root is required
for user-local tools. GNU/BSD options and output differ. Updates may also
change which symbols a tool calls. Hardened builds must account for
[dyld environment and library validation](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.allow-dyld-environment-variables).
A missing notification is indistinguishable from an idle command without
independent evidence. Require positive coverage or refuse the request.

**Host copies.** All nine ad hoc copies passed `codesign --verify` and
then died by SIGKILL both alone and with injection (18 launches). No
successful execution time exists. A conservative `lipo -archs` rejection
check on copied rm took 10.41 / 14.35 ms over 200 runs. The originals
have arm64e and x86_64 slices and the shim is arm64.
[Issue #274](https://github.com/tenseleyFlow/shit/issues/274) records a
different failure with SIP off, dyld aborting on incompatible architectures.
These measurements do not identify the cause of SIGKILL. Local copying
and signing needed no root. Updating any OS tool would require repeating
compatibility checks. Reject a failed launch or unsupported slice before
relying on it. Ship no copied binaries.

## Other interfaces

**Host clones.** A synchronous pass enumerated a flat private directory,
checked each entry and called `clonefile` once per regular file into a
sibling directory. The [pre-exec cost](../../spike/m7/evidence/clones.txt)
was 0.34 / 1.30 ms for two files, 3.17 / 4.58 ms for 32, and
33.45 / 80.25 ms for 256. Padding files were 4 KiB. Each of the six
mutators ran 200 times against separately staged two-file fixtures and
all 1,200 old targets matched. The larger runs verified one overwrite
per pass. Timings exclude disposal and subsequent copy-on-write costs.
A symlink was rejected. Guest HFS+ returned ENOTSUP (45).

This requires opt-in to a readable folder and writable same-volume storage,
with no root. A pre-exec walk has no on-open interception and no atomic
multi-file boundary. Concurrent writers, hard links, nested mounts, escaping
paths and background saves defeat attribution. Per `clonefile(2)`, ownership,
set-ID bits and inherited ACLs can differ. Recheck capabilities and metadata
on each OS/filesystem version. Refuse unsupported entries, lost scope,
failed clones, cap overruns and unverified manifests. A missing clone alone
never establishes that a path was newly created.

**Host FSEvents.** A file-level stream at 10 ms latency reported 200/200
removals and recovered 0 prior contents, with zero drop flags. Two A→B→C
bursts yielded two modification callbacks in total and no B. The paired
`/bin/rm` cost was 0.08 / 1.40 ms in alternating 100-command blocks,
excluding the final drain. [Results](../../spike/m7/evidence/events.txt).
The directory was accessible without a new grant.
[Full Disk Access](https://support.apple.com/en-us/149699) expands read
permissions by user approval. It adds no pre-write barrier. No per-command
root is needed. Delivery and batching may change. Treat
[rescan and drop flags](https://developer.apple.com/documentation/coreservices/1455361-fseventstreameventflags/kfseventstreameventflagmustscansubdirs/)
as loss. Even a clean stream lacks intermediate bytes and command identity.

**Documentation only.** [File Provider](https://developer.apple.com/documentation/fileprovider)
syncs items in a provider domain. Users must adopt the app and domain,
and prior server versions can lag local edits. [FSKit](https://developer.apple.com/documentation/fskit/)
lets an enabled extension implement its own mounted filesystem. It could
version writes there if users moved their work to it. Neither adds a
callback for writes to existing APFS paths. No per-command approval or
root invocation extends either interface to those paths. Extension
activation, resource permissions and mount policy depend on OS version.
Outside the managed domain or mount, refuse coverage. There is no relevant
APFS timing for either interface.

## Follow-up proposal, ten engineering days

1. **Three days** for an explicit folder checkpoint prototype. Start with
   a flat, same-volume allowlist of single-link regular files. Bound files,
   bytes, retained space and readiness time. Record identity, bytes,
   metadata and explicit absence before acknowledging readiness.
2. **Four days** for refusal and lifetime handling. Borrow the readiness,
   identity, verified storage and cleanup rules from
   [the FreeBSD ZFS work](https://github.com/tenseleyFlow/shit/pull/275).
   Use descriptor-relative traversal, detect drift and verify every
   dependency before applying any inverse, including dry-run and multi-command
   plans. Without demonstrable isolation offer only explicit folder restore.
3. **Three days** for signed stock-Mac trials. Repeat all six workloads,
   include concurrent and escaping writers, TCC denial, links, low space,
   interrupted capture and a missing blob. Measure full readiness and cleanup
   at increasing tree sizes. Require exact bytes and metadata on accepted
   cases and zero mutations on every refusal. If isolation cannot be proved,
   keep arbitrary command undo unavailable.
