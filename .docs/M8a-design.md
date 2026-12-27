# M8a folder checkpoint design

## Capture boundary

The per-user daemon owns the checkpoint and its journal. The storage and
readiness decisions can run there on stock macOS without EndpointSecurity.
The proposed opt-in is `folder_checkpoint_dirs = ["/absolute/folder"]` in
the daemon config. An empty list disables the producer. Resolve roots
physically and bind the root in the hook message to its device and inode.
A command starting below an opted-in root gets a command-level
`checkpoint-subdirectory` gap.

After inserting the command row on PreExec, start the checkpoint and hold
the readiness rendezvous until the complete start manifest is validated.
Keep the checkpoint state separate from helper watch state so an early
helper reply cannot release the hook. A checkpoint-only daemon can answer
the same request. A completed pass whose readiness was never observed
cannot supply start evidence. A timeout or failed pass releases the hook
with a recorded gap. Capture the end manifest on the hook consumer at
PostExec, before processing the next PreExec. Use the hook sender's actual
cwd at PostExec to detect shell cwd changes, independently of shell-state
tracking. Check the original directory's identity again. A mismatch or
unavailable cwd is a `checkpoint-cwd` gap.

## Manifest and storage

Record every direct child's raw name, type, device, inode, link count,
size, mode, uid, gid, flags, stat timestamps and no-follow extended
attributes. Keep the original file metadata separately from its clone.
For APFS single-link regular files, use a no-follow, no-fallback
`clonefile` pass and recheck the source after cloning. Keep the clones in a
private command directory under the daemon's configured state directory,
giving those bytes the same lifetime as the command until ingestion.
Require APFS and the same device before cloning. Reject overlapping
storage and opt-in roots, including aliases, and exclude the staging path
from shim, kernel and FSEvents capture. Ingest changed images into the
existing blob store and release staging at command close. Crash cleanup
belongs to M8b.

Bound the entry count and the logical sum of the cloned sizes. Time the
pass from before enumeration with a monotonic clock. Select the production
defaults from the full readiness measurements. Record failures using the
existing pathless command capture-gap class with one of these details.

| Detail | Cause |
| --- | --- |
| `checkpoint-entries`, `checkpoint-bytes`, `checkpoint-deadline` | Entry count, total clone size or readiness time exceeded |
| `checkpoint-volume`, `checkpoint-clone` | Non-APFS or different device, or clone failure |
| `checkpoint-hard-link`, `checkpoint-subdirectory`, `checkpoint-entry-kind` | Unsupported entry affected |
| `checkpoint-cwd`, `checkpoint-manifest`, `checkpoint-journal` | Lost cwd or directory identity, incomplete or unstable observation, or failed record publication |

## Journal

For a changed or missing original name, store a pre-image with the original
metadata and add removal evidence if the name is now absent. For a new
name, publish Create with its observed identity and the complete start
absence and end presence facts. An overwrite-move between two old names
needs both images. The manifest says which original slots to restore,
even when the syscall sequence is unavailable. Use the existing file
inverses and include the checkpoint source in `shit show`.

After the producer drain, fold preload and FSEvents rows against the
complete diff for covered entries. A rename has two endpoints. Fold it
only if the diff accounts for both outcomes, and preserve any outside
effect or record a gap when it cannot be split safely. Keep whole-command
gaps. Publish a complete batch or a command gap before marking the command
ended. Mutations from other processes in the folder during the command
are attributed to that command.

## Guarantees a flat checkpoint cannot establish

An in-place write to `sub/f` can preserve every field in the direct-child
record for `sub`. A checkpoint that only enumerates direct children cannot
distinguish that command from one that leaves `sub` alone. A recursive
observation or a gap for every populated subtree is required. FSEvents is
asynchronous and the absence of an event is insufficient proof. A child
process can also leave the root and mutate another folder while the
parent shell's cwd remains the same at both hooks. A shell cwd report
detects a persistent shell cwd change only. An exact folder-scoped
contract can restrict the claim to the observed tree.

The current metadata restore carries mtime only. macOS can restore
access, modification and creation times with an executor extension, but
the filesystem assigns ctime when an inode changes. Even a restored
`/bin/rm` fixture cannot regain its original ctime with ordinary per-file
operations. The contract must treat ctime as observation evidence or
require a different restore mechanism.

The implementation is blocked on those scope and timestamp decisions.
