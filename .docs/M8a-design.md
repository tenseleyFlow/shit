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
PostExec, before processing the next PreExec. Use the cwd identity recorded by the hook sender at PostExec to detect shell cwd changes, independently of shell-state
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

The planner folds preload and FSEvents rows for covered entries against
the committed diff after the close barrier. It also sees late rows. Fold a
rename only when the diff accounts for both endpoints. Preserve outside
effects or record a gap when they cannot be split safely. Keep whole-command
gaps. Publish a complete batch or a command gap before marking the command
ended. Compare the end ctime and post hash when planning against a live
entry. Use the existing binding guards when executing the plan. Attribute
other processes' in-folder mutations during the command to that command.

## Observed limits on nomad

- Rewriting `sub/f` left all twelve direct-child stat fields for `sub`
  unchanged. Refuse populated direct-child directories at either boundary.
  Empty directories are covered and a populated tree requires M8b.
- A child `/bin/sh` changed its cwd and wrote in a sibling while the shell
  boundary and direct-child manifest stayed the same. State the direct-child
  scope and visibility limit in both `shit show` and `shit undo`.
- After `/bin/rm` and recreation, `utime` restored atime and mtime.
  `setattrlist(ATTR_CMN_CHGTIME)` returned success and left ctime unchanged.
  Keep ctime as observation evidence. The existing macOS executor restores
  mtime. The smoke checks mtime.
- APFS assigned `com.apple.provenance` to fresh scratch files. An attempt
  to remove it returned success while leaving the value in place. Record
  it in the manifest. Use the executor's shared filter for attributes
  that undo can restore, and compare those in the smoke.
