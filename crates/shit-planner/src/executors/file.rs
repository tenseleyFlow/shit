// SPDX-License-Identifier: AGPL-3.0-or-later

//! File-tier executor (S11 stage 1 skeleton).
//!
//! Handles every [`InverseTier::Files`](crate::inverse::InverseTier::Files)
//! variant: `RestoreContent`, `RestoreMetadata`, `RestoreFlags`, `Unlink`,
//! `RecreatePath`, `Rename`, `CreateSymlink`.
//!
//! ## Stage progression
//!
//! - **S11.2 (this file's initial state):** dispatch skeleton. Every
//!   variant returns `Failed { err: "S11.X: not yet implemented" }`
//!   except `WouldApply` for dry-runs. This validates the dispatch
//!   shape independent of any syscalls.
//! - **S11.3:** real `RestoreContent` via blob read + tmpfile + rename.
//! - **S11.4:** real `RestoreMetadata` (mode/uid/gid; xattrs deferred).
//! - **S11.5:** real `Unlink`, `RecreatePath`, `Rename`, `CreateSymlink`.
//!
//! ## Privileged ops
//!
//! When the captured `uid`/`gid` differs from the runtime uid the
//! executor would need `CAP_CHOWN`/`CAP_FOWNER` (or root) to apply.
//! Stage 1 returns `Failed { err: "needs helper-IPC privileged-op
//! routing (DR-15)" }` for those — no silent failure.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::executor::{
    BlobReader, ConflictPolicy, ExecutionOutcome, InverseOpExecutor, NoOpPrivilegedOpRouter,
    PrivilegedOpOutcome, PrivilegedOpRouter,
};
use crate::inode::{BlobHash, InodeRef};
use crate::inverse::{InverseOp, InverseTier};

/// File-tier executor. Cheap to construct; holds a reference to the
/// blob reader so per-op calls don't pass it through.
pub struct FileExecutor<'a, R: BlobReader, P: PrivilegedOpRouter = NoOpPrivilegedOpRouter> {
    blob_reader: &'a R,
    privileged_router: P,
}

/// The private parents created by this undo request. Open descriptors keep
/// their inode numbers from being reused while cleanup is still possible.
#[derive(Default)]
pub struct StagingDirectories {
    created: Mutex<BTreeMap<PathBuf, fs::File>>,
}

impl StagingDirectories {
    fn make_private(&self, dirs: &[PathBuf]) -> Result<(), String> {
        let mut created = self.created.lock().unwrap();
        for dir in dirs {
            match fs::DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(format!("mkdir {dir:?}: {err}")),
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|err| format!("chmod {dir:?} -> 700: {err}"))?;
            let fd = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(dir)
                .map_err(|err| format!("open staging directory {dir:?}: {err}"))?;
            created.insert(dir.clone(), fd);
        }
        Ok(())
    }

    fn moved(&self, from: &Path, to: &Path) {
        let mut created = self.created.lock().unwrap();
        let moved: Vec<_> = created
            .keys()
            .filter(|path| path.starts_with(from))
            .cloned()
            .collect();
        for old in moved {
            let suffix = old.strip_prefix(from).unwrap();
            let new = if suffix.as_os_str().is_empty() {
                to.to_owned()
            } else {
                to.join(suffix)
            };
            let fd = created.remove(&old).unwrap();
            created.insert(new, fd);
        }
    }

    fn keep(&self, path: &Path) {
        self.created.lock().unwrap().remove(path);
    }

    fn prune_below(&self, dir: Option<&Path>) -> Result<(), String> {
        let mut created = self.created.lock().unwrap();
        let mut children: Vec<_> = created
            .keys()
            .filter(|path| dir.is_none_or(|dir| path.as_path() != dir && path.starts_with(dir)))
            .cloned()
            .collect();
        children.sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
        for path in children {
            let held = created[&path].metadata().map_err(|err| err.to_string())?;
            let at_path = match fs::symlink_metadata(&path) {
                Ok(stat) => Some(stat),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(format!("inspect staging directory {path:?}: {err}")),
            };
            if at_path.is_some_and(|stat| {
                stat.is_dir() && stat.dev() == held.dev() && stat.ino() == held.ino()
            }) {
                match fs::remove_dir(&path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) if err.kind() == std::io::ErrorKind::DirectoryNotEmpty => continue,
                    Err(err) => return Err(format!("remove staging directory {path:?}: {err}")),
                }
            }
            created.remove(&path);
        }
        Ok(())
    }

    pub(crate) fn finish(&self) {
        if let Err(err) = self.prune_below(None) {
            tracing::warn!(%err, "staging directory cleanup failed");
        }
    }
}

impl<'a, R: BlobReader> FileExecutor<'a, R, NoOpPrivilegedOpRouter> {
    /// Construct without a helper-IPC route. EPERM on chown surfaces
    /// as `Failed { err }`; the executor never blocks waiting on a
    /// helper that doesn't exist.
    pub fn new(blob_reader: &'a R) -> Self {
        Self {
            blob_reader,
            privileged_router: NoOpPrivilegedOpRouter,
        }
    }
}

impl<'a, R: BlobReader, P: PrivilegedOpRouter> FileExecutor<'a, R, P> {
    /// Construct with a privileged-op router (DR-15). The daemon
    /// wires up a router that forwards to `shit-helper`.
    pub fn with_privileged_router(blob_reader: &'a R, privileged_router: P) -> Self {
        Self {
            blob_reader,
            privileged_router,
        }
    }
}

impl<R: BlobReader, P: PrivilegedOpRouter> InverseOpExecutor for FileExecutor<'_, R, P> {
    fn supports(&self, op: &InverseOp) -> bool {
        op.tier() == InverseTier::Files
    }

    fn verify_sources(&self, op: &InverseOp) -> Result<(), String> {
        if let InverseOp::RestoreContent { path, blob, .. } = op {
            self.blob_reader
                .verify(blob)
                .map_err(|e| format!("{}: cannot open restore blob {blob}: {e}", path.display()))?;
        }
        Ok(())
    }

    fn restore_blobs(&self) -> Option<&dyn BlobReader> {
        Some(self.blob_reader)
    }

    fn execute(&self, op: &InverseOp, dry_run: bool, policy: ConflictPolicy) -> ExecutionOutcome {
        self.execute_in_request(op, dry_run, policy, &StagingDirectories::default())
            .0
    }

    fn execute_in_request(
        &self,
        op: &InverseOp,
        dry_run: bool,
        _policy: ConflictPolicy,
        staging: &StagingDirectories,
    ) -> (ExecutionOutcome, Option<InodeRef>) {
        if !self.supports(op) {
            return (
                ExecutionOutcome::Failed {
                    err: format!("FileExecutor cannot execute op of tier {:?}", op.tier()),
                },
                None,
            );
        }
        // #214: a parent directory that is missing and whose mode no
        // journaled op restores is made 0700, which cannot widen access,
        // and the step says so. The umask default could turn a 0700
        // directory into 0755. Checked before the dry-run return so a
        // dry run shows the same note.
        let missing = match op {
            InverseOp::RestoreContent { path, .. }
            | InverseOp::RecreatePath { path, .. }
            | InverseOp::EnsureDir { path, .. } => path.parent().map(missing_ancestors),
            _ => None,
        }
        .unwrap_or_default();
        let note = missing.first().map(|top| {
            format!(
                "{} did not exist and its mode was not captured; recreated it 0700",
                top.display()
            )
        });
        if dry_run {
            // A dry run applies nothing, so an earlier step that would
            // recreate the parent has not run; say both.
            let outcome = match missing.first() {
                Some(top) => ExecutionOutcome::WouldApplyWithNote {
                    note: format!(
                        "{} is missing now; unless an earlier step recreates it, \
                         undo makes it 0700 because its mode was not captured",
                        top.display()
                    ),
                },
                None => ExecutionOutcome::WouldApply,
            };
            return (outcome, None);
        }
        if let Err(err) = staging.make_private(&missing) {
            return (ExecutionOutcome::Failed { err }, None);
        }
        if let InverseOp::Unlink { path } | InverseOp::RemoveBornDir { path } = op
            && let Err(err) = staging.prune_below(Some(path))
        {
            return (ExecutionOutcome::Failed { err }, None);
        }
        let (outcome, mut inode) = if let InverseOp::RestoreContent { path, blob, .. } = op {
            match self.restore_content_inner(path, blob) {
                Ok(inode) => (ExecutionOutcome::Applied, Some(inode)),
                Err(err) => (ExecutionOutcome::Failed { err }, None),
            }
        } else {
            (self.dispatch(op, staging), None)
        };
        if matches!(
            outcome,
            ExecutionOutcome::Applied | ExecutionOutcome::AppliedWithNote { .. }
        ) {
            match op {
                InverseOp::RecreatePath {
                    path,
                    kind: crate::FileKind::Directory,
                    ..
                } => {
                    inode = fs::symlink_metadata(path)
                        .ok()
                        .filter(fs::Metadata::is_dir)
                        .map(|metadata| InodeRef::new(metadata.dev(), metadata.ino()));
                    staging.keep(path);
                }
                InverseOp::EnsureDir { path, .. } | InverseOp::RecreatePath { path, .. } => {
                    staging.keep(path)
                }
                InverseOp::Rename { from, to } => staging.moved(from, to),
                _ => {}
            }
        }
        let outcome = match (note, outcome) {
            (Some(note), ExecutionOutcome::Applied) => ExecutionOutcome::AppliedWithNote { note },
            (Some(note), ExecutionOutcome::AppliedWithNote { note: more }) => {
                ExecutionOutcome::AppliedWithNote {
                    note: format!("{note}; {more}"),
                }
            }
            (_, outcome) => outcome,
        };
        (outcome, inode)
    }
}

impl<R: BlobReader, P: PrivilegedOpRouter> FileExecutor<'_, R, P> {
    fn dispatch(&self, op: &InverseOp, staging: &StagingDirectories) -> ExecutionOutcome {
        match op {
            InverseOp::RestoreMetadata { .. } => self.apply_restore_metadata(op),
            InverseOp::RestoreFlags { .. } => self.apply_restore_flags(op),
            InverseOp::Unlink { .. } => self.apply_unlink(op),
            InverseOp::RecreatePath { .. } => self.apply_recreate_path(op),
            InverseOp::Rename { .. } => self.apply_rename(op, staging),
            InverseOp::CreateSymlink { .. } => self.apply_create_symlink(op),
            InverseOp::CreateHardlink { .. } => self.apply_create_hardlink(op),
            InverseOp::FileExtend { .. } | InverseOp::FileExtendWithInode { .. } => {
                self.apply_file_extend(op)
            }
            InverseOp::EnsureDir { path, mode } => outcome(ensure_dir(path, *mode)),
            InverseOp::RemoveBornDir { path } => remove_born_dir(path),
            other => ExecutionOutcome::Failed {
                err: format!(
                    "FileExecutor: unexpected variant {other:?} after supports() said yes — bug?"
                ),
            },
        }
    }
}

impl<R: BlobReader, P: PrivilegedOpRouter> FileExecutor<'_, R, P> {
    /// Atomic write: read blob → tmpfile in same dir → fsync → rename.
    ///
    /// Not yet hardlink-aware: when the target has `nlink > 1` the
    /// rename breaks the hardlink relationship. Stage 1 documents that
    /// limitation; the hardlink path lands in stage 2 (gated on
    /// integration with the live state probe — S11.6/11.7).
    fn restore_content_inner(&self, path: &Path, blob: &BlobHash) -> Result<InodeRef, String> {
        let bytes = self
            .blob_reader
            .read(blob)
            .map_err(|e| format!("blob read for {path:?}: {e}"))?;

        let parent = path
            .parent()
            .ok_or_else(|| format!("path {path:?} has no parent dir; cannot place tmpfile"))?;

        // #214: a missing parent was made 0700 by `execute` already; a
        // journaled one came back with its own mode ahead of this op.
        require_parent(parent)?;

        // Tmpfile name: ".shit-tmp-<pid>-<ns>" alongside target so rename(2)
        // is atomic on the same filesystem. If the rename later fails
        // across mounts, that's reported back as Failed — caller should
        // not have planned a content restore across a mount boundary.
        let tmp_name = format!(".shit-tmp-{}-{}", std::process::id(), tmpfile_suffix(),);
        let tmp_path: PathBuf = parent.join(tmp_name);

        // Write + fsync the tmpfile.
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("create tmpfile {tmp_path:?}: {e}"))?;
        let write_result = (|| -> std::io::Result<InodeRef> {
            f.write_all(&bytes)?;
            f.sync_all()?;
            let meta = f.metadata()?;
            Ok(InodeRef::new(meta.dev(), meta.ino()))
        })();
        let inode = write_result.map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("tmpfile write {tmp_path:?}: {e}")
        })?;

        // Atomic rename. On the same filesystem this overwrites the
        // target atomically. Cross-filesystem rename returns EXDEV and
        // we report it — the caller should split into copy+unlink.
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename {tmp_path:?} -> {path:?}: {e}"));
        }
        Ok(inode)
    }

    fn apply_restore_metadata(&self, op: &InverseOp) -> ExecutionOutcome {
        let InverseOp::RestoreMetadata { path, target, .. } = op else {
            return ExecutionOutcome::Failed {
                err: "apply_restore_metadata: wrong variant".into(),
            };
        };
        match restore_metadata_inner(path, target) {
            Ok(()) => ExecutionOutcome::Applied,
            Err(MetadataRestoreError::ChownNeedsPrivilege { uid, gid }) => {
                // DR-15: retry via the helper IPC router. The helper
                // does the chown; the daemon finishes mode + mtime
                // here. W09.13 — chmod MUST run after chown so that
                // setuid/setgid bits in `target.mode` survive (chown
                // strips them).
                match self.privileged_router.chown(path, uid, gid, false) {
                    PrivilegedOpOutcome::Applied => {
                        use std::os::unix::fs::PermissionsExt;
                        let mode_only = target.mode & 0o7777;
                        let perms = std::fs::Permissions::from_mode(mode_only);
                        if let Err(e) = fs::set_permissions(path, perms) {
                            return ExecutionOutcome::Failed {
                                err: format!("chmod {path:?} -> {mode_only:o}: {e}"),
                            };
                        }
                        match restore_mtime_only(path, target) {
                            Ok(()) => ExecutionOutcome::Applied,
                            Err(e) => ExecutionOutcome::Failed { err: e },
                        }
                    }
                    PrivilegedOpOutcome::OutOfScope => ExecutionOutcome::Failed {
                        err: format!(
                            "chown {path:?} -> uid={uid} gid={gid}: helper refused (out of session scope)"
                        ),
                    },
                    PrivilegedOpOutcome::PermissionDenied => ExecutionOutcome::Failed {
                        err: format!(
                            "chown {path:?} -> uid={uid} gid={gid}: EPERM (helper also lacks privilege)"
                        ),
                    },
                    PrivilegedOpOutcome::NotFound => ExecutionOutcome::Failed {
                        err: format!(
                            "chown {path:?}: ENOENT (path vanished between capture and undo)"
                        ),
                    },
                    PrivilegedOpOutcome::Conflict { detail } => ExecutionOutcome::Conflict {
                        kind: crate::inverse::Conflict::Hard {
                            detail: format!("chown {path:?}: {detail}"),
                        },
                    },
                    PrivilegedOpOutcome::Refused { reason } => ExecutionOutcome::Failed {
                        err: format!("chown {path:?}: helper refused: {reason}"),
                    },
                    PrivilegedOpOutcome::Failed { err } => ExecutionOutcome::Failed {
                        err: format!("chown {path:?} via helper: {err}"),
                    },
                }
            }
            Err(MetadataRestoreError::Other(e)) => ExecutionOutcome::Failed { err: e },
        }
    }

    fn apply_restore_flags(&self, op: &InverseOp) -> ExecutionOutcome {
        let InverseOp::RestoreFlags { path, flags, .. } = op else {
            return ExecutionOutcome::Failed {
                err: "apply_restore_flags: wrong variant".into(),
            };
        };
        match restore_flags_value(path, *flags) {
            Ok(()) => ExecutionOutcome::Applied,
            Err(err) => ExecutionOutcome::Failed { err },
        }
    }

    fn apply_unlink(&self, op: &InverseOp) -> ExecutionOutcome {
        let InverseOp::Unlink { path } = op else {
            return ExecutionOutcome::Failed {
                err: "apply_unlink: wrong variant".into(),
            };
        };
        match unlink_inner(path) {
            Ok(()) => ExecutionOutcome::Applied,
            Err(e) => ExecutionOutcome::Failed { err: e },
        }
    }

    fn apply_recreate_path(&self, op: &InverseOp) -> ExecutionOutcome {
        let InverseOp::RecreatePath {
            path,
            kind,
            mode,
            device,
        } = op
        else {
            return ExecutionOutcome::Failed {
                err: "apply_recreate_path: wrong variant".into(),
            };
        };
        use crate::metadata::FileKind;
        // AU22 — Fifo/Socket need mknod(2); dispatch through the
        // privileged-op router (the helper has CAP_MKNOD). The
        // local recreate_path_inner handles Regular/Directory only.
        // L4 - BlockDevice/CharDevice take the same route with the
        // journaled capture (rdev, mode, owner, and the helper's capture
        // token, L4b). Without a journaled device number they are
        // refused rather than guessed.
        let is_device = matches!(kind, FileKind::BlockDevice | FileKind::CharDevice);
        if is_device && device.is_none() {
            return ExecutionOutcome::Failed {
                err: format!(
                    "mknod {path:?} kind={kind:?}: no device number was captured \
                     for this node, so it is not recreated"
                ),
            };
        }
        if let Some(d) = device
            && d.token.is_none()
        {
            let why = d
                .untrusted
                .map(|u| u.reason())
                .unwrap_or("the helper issued no capture token");
            return ExecutionOutcome::Failed {
                err: format!("mknod {path:?} kind={kind:?}: refused: {why}"),
            };
        }
        if is_device || matches!(kind, FileKind::Fifo | FileKind::Socket) {
            // #214 — `execute` made any missing parent already.
            if let Some(parent) = path.parent()
                && let Err(err) = require_parent(parent)
            {
                return ExecutionOutcome::Failed { err };
            }
            // mode wire carries perm bits + S_IF* kind. The router
            // dispatches into the helper which calls libc::mknod
            // with S_IFIFO/S_IFSOCK | perm_bits. A device sends the
            // captured mode, which is what its token covers.
            let (send_mode, rdev) = match device {
                Some(d) => (d.mode, d.rdev),
                None => (*mode, 0),
            };
            let made = self
                .privileged_router
                .mknod(path, send_mode, rdev, device.as_ref());
            return match made {
                PrivilegedOpOutcome::Applied => ExecutionOutcome::Applied,
                PrivilegedOpOutcome::OutOfScope => ExecutionOutcome::Failed {
                    err: format!(
                        "mknod {path:?} kind={kind:?}: helper refused (out of session scope)"
                    ),
                },
                PrivilegedOpOutcome::PermissionDenied => ExecutionOutcome::Failed {
                    err: format!("mknod {path:?} kind={kind:?}: EPERM (helper lacks CAP_MKNOD?)"),
                },
                PrivilegedOpOutcome::NotFound => ExecutionOutcome::Failed {
                    err: format!("mknod {path:?} kind={kind:?}: parent path missing"),
                },
                PrivilegedOpOutcome::Conflict { detail } => ExecutionOutcome::Conflict {
                    kind: crate::inverse::Conflict::Hard {
                        detail: format!("mknod {path:?} kind={kind:?}: {detail}"),
                    },
                },
                PrivilegedOpOutcome::Refused { reason } => ExecutionOutcome::Failed {
                    err: format!("mknod {path:?} kind={kind:?}: refused: {reason}"),
                },
                PrivilegedOpOutcome::Failed { err } => ExecutionOutcome::Failed {
                    err: format!("mknod {path:?} kind={kind:?}: {err}"),
                },
            };
        }
        match recreate_path_inner(path, *kind, *mode) {
            Ok(()) => ExecutionOutcome::Applied,
            Err(e) => ExecutionOutcome::Failed { err: e },
        }
    }

    fn apply_rename(&self, op: &InverseOp, staging: &StagingDirectories) -> ExecutionOutcome {
        let InverseOp::Rename { from, to } = op else {
            return ExecutionOutcome::Failed {
                err: "apply_rename: wrong variant".into(),
            };
        };
        // std::fs::rename is atomic on same-fs; cross-fs returns EXDEV
        // (mapped to io::Error). Cross-fs renames are stage-2 work —
        // they need the copy+unlink fallback noted in the sprint plan.
        //
        // The original source's parent can be gone by undo time when
        // the command removed it after moving the entry out, unseen
        // (`mv d/f x; rmdir d`, plain rmdir is not interposed; a journaled
        // removal has already been reversed by now). Its mode was not
        // recorded, so create it private and say so: wider than the
        // original would expose the file, narrower only needs a chmod.
        //
        // The source check stops a missing source from leaving directories
        // behind. A rename that then fails, EXDEV included, does leave them.
        if let Err(e) = fs::symlink_metadata(from) {
            return ExecutionOutcome::Failed {
                err: format!("rename {from:?} -> {to:?}: {e}"),
            };
        }
        let mut note = None;
        if let Some(parent) = to.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            if let Err(err) = staging.make_private(&missing_ancestors(parent)) {
                return ExecutionOutcome::Failed { err };
            }
            note = Some(format!(
                "{} did not exist and its mode was not captured; recreated it 0700",
                parent.display()
            ));
        }
        match fs::rename(from, to) {
            Ok(()) => match note {
                Some(note) => ExecutionOutcome::AppliedWithNote { note },
                None => ExecutionOutcome::Applied,
            },
            Err(e) => ExecutionOutcome::Failed {
                err: format!("rename {from:?} -> {to:?}: {e}"),
            },
        }
    }

    fn apply_create_symlink(&self, op: &InverseOp) -> ExecutionOutcome {
        let InverseOp::CreateSymlink {
            target: link_target,
            path,
        } = op
        else {
            return ExecutionOutcome::Failed {
                err: "apply_create_symlink: wrong variant".into(),
            };
        };
        use std::os::unix::fs::symlink;
        match symlink(link_target, path) {
            Ok(()) => ExecutionOutcome::Applied,
            Err(e) => ExecutionOutcome::Failed {
                err: format!("symlink {path:?} -> {link_target:?}: {e}"),
            },
        }
    }

    /// W09.20 — `link(source, target)`. Restores a hardlink: the
    /// surviving alias (`source`) is the still-live path; `target`
    /// is the freshly-dead path we want to re-alias to the same
    /// inode. POSIX `link(2)` preserves inode (no content copy);
    /// nlink on the inode increments to match the original
    /// pre-unlink count.
    fn apply_create_hardlink(&self, op: &InverseOp) -> ExecutionOutcome {
        let InverseOp::CreateHardlink { source, target } = op else {
            return ExecutionOutcome::Failed {
                err: "apply_create_hardlink: wrong variant".into(),
            };
        };
        match fs::hard_link(source, target) {
            Ok(()) => ExecutionOutcome::Applied,
            Err(e) => ExecutionOutcome::Failed {
                err: format!("link {source:?} -> {target:?}: {e}"),
            },
        }
    }

    /// C06.6: truncate a file back to its pre-append size. The
    /// capture path stashed `truncate_to` as a single `stat` call —
    /// dramatically cheaper than reading the entire file just to
    /// emit a no-op restore for the bytes the user never touched.
    /// Append-only ops are the common case (logs, command output
    /// captured via `>>`).
    fn apply_file_extend(&self, op: &InverseOp) -> ExecutionOutcome {
        let (InverseOp::FileExtend { path, truncate_to }
        | InverseOp::FileExtendWithInode {
            path, truncate_to, ..
        }) = op
        else {
            return ExecutionOutcome::Failed {
                err: "apply_file_extend: wrong variant".into(),
            };
        };
        // Defensive size check: if the current file is SHORTER than
        // truncate_to, something has rewritten the file out from
        // under us (another process truncated; the redirect
        // semantics differ from what the capture assumed). Refuse —
        // truncating UP would write zero bytes the user never put
        // there.
        match fs::metadata(path) {
            Ok(m) if !m.is_file() => {
                return ExecutionOutcome::Failed {
                    err: format!("FileExtend: {path:?} is not a regular file"),
                };
            }
            Ok(m) if m.len() < *truncate_to => {
                return ExecutionOutcome::Failed {
                    err: format!(
                        "FileExtend: current size {} < pre-append size {}; refusing to grow \
                         file with zeros (something else truncated the file since capture)",
                        m.len(),
                        truncate_to,
                    ),
                };
            }
            Ok(_) => {}
            Err(e) => {
                return ExecutionOutcome::Failed {
                    err: format!("FileExtend: stat {path:?}: {e}"),
                };
            }
        }
        // Open RW + ftruncate. `OpenOptions::write(true)` doesn't
        // truncate the existing content (no `truncate(true)`); the
        // explicit `set_len` does the truncate-back.
        match fs::OpenOptions::new().write(true).open(path) {
            Ok(f) => match f.set_len(*truncate_to) {
                Ok(()) => ExecutionOutcome::Applied,
                Err(e) => ExecutionOutcome::Failed {
                    err: format!("FileExtend: truncate {path:?} to {truncate_to}: {e}"),
                },
            },
            Err(e) => ExecutionOutcome::Failed {
                err: format!("FileExtend: open {path:?}: {e}"),
            },
        }
    }
}

/// Categorised metadata-restore failure. `ChownNeedsPrivilege` is the
/// DR-15 signal: caller (the executor) retries via the helper IPC
/// router, then finishes the mtime half via [`restore_mtime_only`].
/// Everything else is a hard failure with a human-readable message.
#[derive(Debug)]
pub(crate) enum MetadataRestoreError {
    ChownNeedsPrivilege { uid: u32, gid: u32 },
    Other(String),
}

/// Restore chown + mode + mtime. On EPERM during chown, returns
/// [`MetadataRestoreError::ChownNeedsPrivilege`] so the executor can
/// route through the helper; any other error becomes `Other(err)`.
///
/// **Order matters**: chown MUST run before chmod. POSIX `chown(2)`
/// strips `S_ISUID`/`S_ISGID` from regular files for security
/// (so a setuid-root binary can't be re-owned to a regular user and
/// keep its powers). FreeBSD enforces this; Linux enforces it unless
/// the calling process holds `CAP_FSETID`. If we chmod first and chown
/// second, the restored setuid/setgid bits get cleared by the chown —
/// the W09.13 setuid-restore bug. chown-then-chmod keeps the final
/// mode authoritative.
fn restore_metadata_inner(
    path: &Path,
    target: &crate::metadata::FileMetadata,
) -> Result<(), MetadataRestoreError> {
    use std::os::unix::fs::PermissionsExt;

    let uid = Some(nix::unistd::Uid::from_raw(target.uid));
    let gid = Some(nix::unistd::Gid::from_raw(target.gid));
    match nix::unistd::chown(path, uid, gid) {
        Ok(()) => {}
        Err(nix::errno::Errno::EPERM) => {
            return Err(MetadataRestoreError::ChownNeedsPrivilege {
                uid: target.uid,
                gid: target.gid,
            });
        }
        Err(other) => {
            return Err(MetadataRestoreError::Other(format!(
                "chown {path:?} -> uid={} gid={}: {other}",
                target.uid, target.gid
            )));
        }
    }

    let mode_only = target.mode & 0o7777;
    let perms = std::fs::Permissions::from_mode(mode_only);
    fs::set_permissions(path, perms).map_err(|e| {
        MetadataRestoreError::Other(format!("chmod {path:?} -> {mode_only:o}: {e}"))
    })?;

    // W09.21 — converge xattrs to the captured set. After chmod
    // because some FSes refuse xattr ops on a 0o000-permission file
    // owned by another uid; chmod first ensures we can write the
    // attribute. Best-effort: individual op failures are warn-logged
    // and don't fail the whole restore (see [`xattr::restore_user_xattrs`]).
    if let Err(e) = crate::executors::xattr::restore_user_xattrs(path, &target.xattrs) {
        tracing::warn!(path = %path.display(), err = %e, "xattr restore reported error");
    }

    // M03.x.SETATTR — restore BSD/macOS st_flags via chflags(2). Must
    // run AFTER mtime / chmod because UF_IMMUTABLE / SF_IMMUTABLE
    // (once set) refuse further mutations to the file's metadata. On
    // Linux has no st_flags; this block is compiled only on the two
    // platforms whose libc exposes chflags.
    //
    // System flags (SF_*) need root; falling back to a privileged-
    // helper round-trip for those is a follow-up. UF_* (user flags
    // like UF_HIDDEN, UF_IMMUTABLE) work for the file's owner.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    if let Err(e) = restore_flags_value(path, target.flags) {
        // Best-effort: log + continue rather than fail the whole
        // restore. SF_* flag restoration without root is the typical
        // benign-EPERM case; we surface it but don't block undo.
        tracing::warn!(
            path = %path.display(),
            err = %e,
            target_flags = format!("0x{:x}", target.flags),
            "chflags restore reported error (likely needs root for system flags)"
        );
    }

    restore_mtime_only(path, target).map_err(MetadataRestoreError::Other)
}

/// M03.x.SETATTR — restore BSD/macOS `st_flags` to the captured value.
/// No-op on Linux (no st_flags), no-op when target.flags matches current
/// (cheap probe avoids the syscall on the common "flags didn't change"
/// path).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn restore_flags_value(path: &Path, target_flags: u32) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    // Quick stat to skip when current matches captured. The chflags
    // syscall is cheap, but skipping when unchanged avoids touching
    // UF_IMMUTABLE-protected files when the captured pre-state
    // already matches.
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("chflags: path contains NUL: {path:?}"))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: c_path is a valid NUL-terminated CString; st is owned.
    let rc = unsafe { libc::lstat(c_path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(format!(
            "lstat for chflags-probe {path:?}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // libc types `st_flags` as u32 on both macOS and FreeBSD (fflags_t);
    // an `as u32` cast is a no-op there and trips clippy::unnecessary_cast.
    let current_flags: u32 = st.st_flags;
    if current_flags == target_flags {
        return Ok(());
    }
    // SAFETY: c_path is valid; chflags takes path + flags. Same
    // divergence: Apple chflags takes c_uint, FreeBSD takes c_ulong.
    // `target.flags` is u32; widen only on FreeBSD.
    #[cfg(target_os = "macos")]
    let flags_arg: libc::c_uint = target_flags;
    #[cfg(target_os = "freebsd")]
    let flags_arg: libc::c_ulong = u64::from(target_flags);
    let rc = unsafe { libc::chflags(c_path.as_ptr(), flags_arg) };
    if rc != 0 {
        return Err(format!(
            "chflags {path:?} -> 0x{:x}: {}",
            target_flags,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
fn restore_flags_value(_path: &Path, _target_flags: u32) -> Result<(), String> {
    Err("RestoreFlags is unsupported on this operating system".into())
}

/// Apply mtime alone — used after a successful helper-routed chown
/// to finish the metadata-restore sequence.
fn restore_mtime_only(path: &Path, target: &crate::metadata::FileMetadata) -> Result<(), String> {
    if target.mtime_unix_nanos == 0 {
        return Ok(());
    }
    use nix::sys::stat::utimensat;
    use nix::sys::time::TimeSpec;
    let secs = target.mtime_unix_nanos.div_euclid(1_000_000_000);
    let nsecs = target.mtime_unix_nanos.rem_euclid(1_000_000_000);
    let secs_i64: i64 = secs.try_into().unwrap_or(i64::MAX);
    let nsecs_i64: i64 = nsecs.try_into().unwrap_or(0);
    let ts = TimeSpec::new(secs_i64, nsecs_i64);
    let omit = TimeSpec::new(0, libc::UTIME_OMIT);
    utimensat(
        None,
        path,
        &omit,
        &ts,
        nix::sys::stat::UtimensatFlags::FollowSymlink,
    )
    .map_err(|e| format!("utimensat {path:?}: {e}"))
}

/// Remove `path`. Auto-detects file-vs-directory via lstat so the
/// caller doesn't need to pass `FileKind`.
///
/// For symlinks: removes the symlink itself, not the target — matches
/// the `unlink(2)` semantic.
///
/// A directory's creation says nothing about the origin of its entries.
/// Require the other inverses to empty it before removing it.
fn unlink_inner(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("lstat {path:?}: {e}"))?;
    if meta.file_type().is_dir() {
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Err(format!(
                "refusing to remove {path:?}: directory still contains entries after its planned removals"
            )),
            Err(e) => Err(format!("rmdir {path:?}: {e}")),
        }
    } else {
        fs::remove_file(path).map_err(|e| format!("unlink {path:?}: {e}"))
    }
}

fn outcome(r: Result<(), String>) -> ExecutionOutcome {
    match r {
        Ok(()) => ExecutionOutcome::Applied,
        Err(err) => ExecutionOutcome::Failed { err },
    }
}

/// #214: a guard for the inner functions. The executor's entry has
/// already made any missing parent (see `execute`), so this only fails
/// when one vanished in between.
fn require_parent(parent: &Path) -> Result<(), String> {
    if parent.as_os_str().is_empty() || fs::symlink_metadata(parent).is_ok() {
        return Ok(());
    }
    Err(format!("{} is missing", parent.display()))
}

/// The missing directories from the topmost one down to `dir`. Empty
/// when `dir` exists.
fn missing_ancestors(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = dir
        .ancestors()
        .take_while(|a| {
            !a.as_os_str().is_empty()
                && fs::symlink_metadata(a)
                    .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
        })
        .map(Path::to_path_buf)
        .collect();
    out.reverse();
    out
}

/// #215: recreate a directory the command created and removed, with
/// its journaled mode. An existing directory is left untouched.
fn ensure_dir(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => return Err(format!("{path:?} exists and is not a directory")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("lstat {path:?}: {e}")),
    }
    if let Some(parent) = path.parent() {
        require_parent(parent)?;
    }
    let perm_bits = mode & 0o7777;
    fs::create_dir(path).map_err(|e| format!("mkdir {path:?}: {e}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(perm_bits))
        .map_err(|e| format!("chmod {path:?} -> {perm_bits:o}: {e}"))
}

/// #215: rmdir a directory born in the command once the undo has moved
/// everything back out. Not there is fine. Still holding something
/// (for example a file created after the command) means it stays, with
/// a note.
fn remove_born_dir(path: &Path) -> ExecutionOutcome {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ExecutionOutcome::Applied,
        Ok(m) if !m.is_dir() => {
            return ExecutionOutcome::Skipped {
                reason: format!(
                    "{} was created by the command and is now not a directory; left in place",
                    path.display()
                ),
            };
        }
        _ => {}
    }
    match fs::remove_dir(path) {
        Ok(()) => ExecutionOutcome::Applied,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ExecutionOutcome::Applied,
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => ExecutionOutcome::Skipped {
            reason: format!(
                "{} was created by the command but is not empty after undo; left in place",
                path.display()
            ),
        },
        Err(e) => ExecutionOutcome::Failed {
            err: format!("rmdir {path:?}: {e}"),
        },
    }
}

/// Recreate a path the original command unlinked. Handles regular
/// files and directories. Fifo, Socket, BlockDevice and CharDevice
/// are NOT routed here; the executor dispatches those through
/// PrivilegedOpRouter::mknod before reaching this function (see
/// apply_recreate_path's mknod branch).
fn recreate_path_inner(
    path: &Path,
    kind: crate::metadata::FileKind,
    mode: u32,
) -> Result<(), String> {
    use crate::metadata::FileKind;
    use std::os::unix::fs::PermissionsExt;

    let perm_bits = mode & 0o7777;
    // #214 — never `mkdir -p` a missing parent at the umask; `execute`
    // made it 0700 already.
    if let Some(parent) = path.parent() {
        require_parent(parent)?;
    }
    match kind {
        FileKind::Regular => {
            // Create empty file; `RestoreContent` (if present in the
            // plan) fills it. Setting perms after create so umask
            // doesn't shave bits off.
            fs::File::create(path).map_err(|e| format!("create {path:?}: {e}"))?;
            fs::set_permissions(path, fs::Permissions::from_mode(perm_bits))
                .map_err(|e| format!("chmod {path:?} -> {perm_bits:o}: {e}"))?;
            Ok(())
        }
        FileKind::Directory => {
            // G03 — recreate_path for a Directory may run AFTER a
            // child's RestoreContent has already `mkdir -p`'d this
            // path at default umask. Treat AlreadyExists-and-is-dir
            // as success and just chmod to the captured mode; any
            // other AlreadyExists kind (file/symlink in our place)
            // is a real conflict and bubbles up.
            match fs::create_dir(path) {
                Ok(()) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        && fs::symlink_metadata(path)
                            .map(|m| m.file_type().is_dir())
                            .unwrap_or(false) => {}
                Err(e) => return Err(format!("mkdir {path:?}: {e}")),
            }
            fs::set_permissions(path, fs::Permissions::from_mode(perm_bits))
                .map_err(|e| format!("chmod {path:?} -> {perm_bits:o}: {e}"))?;
            Ok(())
        }
        FileKind::Symlink => Err(format!(
            "RecreatePath for symlink at {path:?} is a planner bug — \
             use InverseOp::CreateSymlink which carries the target"
        )),
        // Fifo, Socket and the device kinds are handled upstream by
        // apply_recreate_path's mknod branch (helper IPC) and never
        // reach here.
        other => Err(format!(
            "RecreatePath for kind {other:?} at {path:?}: needs mknod(2) \
             through the helper"
        )),
    }
}

/// Monotonic-ish suffix for tmpfile names. We use nanoseconds since
/// the Unix epoch — uniqueness in tight loops is helped by the pid
/// prefix the caller adds, and worst-case a collision just causes a
/// retryable rename error.
fn tmpfile_suffix() -> u128 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::InMemoryBlobReader;
    use crate::inode::{BlobHash, InodeRef};
    use std::path::PathBuf;

    fn file_op() -> InverseOp {
        InverseOp::Unlink {
            path: PathBuf::from("/tmp/x"),
        }
    }

    fn non_file_op() -> InverseOp {
        InverseOp::SetEnv {
            name: "X".into(),
            value: "y".into(),
        }
    }

    #[test]
    fn supports_only_file_tier() {
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        assert!(e.supports(&file_op()));
        assert!(!e.supports(&non_file_op()));
    }

    #[test]
    fn rejects_non_file_op_with_failed() {
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let out = e.execute(&non_file_op(), false, ConflictPolicy::default());
        assert!(matches!(out, ExecutionOutcome::Failed { .. }));
    }

    #[test]
    fn dry_run_short_circuits_to_would_apply() {
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RestoreContent {
            inode: InodeRef::new(1, 1),
            path: PathBuf::from("/tmp/x"),
            blob: BlobHash::from_bytes([0; 32]),
        };
        assert_eq!(
            e.execute(&op, true, ConflictPolicy::default()),
            ExecutionOutcome::WouldApply
        );
    }

    #[test]
    fn restore_flags_is_a_file_tier_dry_run() {
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RestoreFlags {
            inode: InodeRef::new(1, 1),
            path: PathBuf::from("/tmp/flags"),
            flags: 0,
        };
        assert!(e.supports(&op));
        assert_eq!(
            e.execute(&op, true, ConflictPolicy::default()),
            ExecutionOutcome::WouldApply
        );
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn restore_flags_dispatches_on_supported_platform() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("flags");
        std::fs::write(&path, b"x").expect("write");
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RestoreFlags {
            inode: InodeRef::new(1, 1),
            path,
            flags: 0,
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
    }

    #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
    #[test]
    fn restore_flags_fails_honestly_on_unsupported_platform() {
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RestoreFlags {
            inode: InodeRef::new(1, 1),
            path: PathBuf::from("/tmp/flags"),
            flags: 0,
        };
        assert!(matches!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Failed { err } if err.contains("unsupported")
        ));
    }

    #[test]
    fn file_extend_truncates_file_back_to_pre_size() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("log");
        // Pre: 8 bytes. Post (after `>>`): 32 bytes. Reverse: truncate to 8.
        std::fs::write(&target, vec![0u8; 32]).unwrap();
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::FileExtend {
            path: target.clone(),
            truncate_to: 8,
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert_eq!(std::fs::metadata(&target).unwrap().len(), 8);
    }

    #[test]
    fn file_extend_refuses_to_grow_with_zeros() {
        // If something truncated the file shorter than truncate_to
        // since capture, refusing is the right answer — we'd be
        // appending zeros the user never wrote.
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("log");
        std::fs::write(&target, vec![0u8; 4]).unwrap(); // current = 4
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::FileExtend {
            path: target.clone(),
            truncate_to: 16, // would grow with zeros
        };
        match e.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::Failed { err } => {
                assert!(err.contains("refusing to grow"), "got: {err}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        // File was not modified.
        assert_eq!(std::fs::metadata(&target).unwrap().len(), 4);
    }

    #[test]
    fn file_extend_missing_path_returns_failed() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("ghost");
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::FileExtend {
            path: target,
            truncate_to: 0,
        };
        let out = e.execute(&op, false, ConflictPolicy::default());
        assert!(matches!(out, ExecutionOutcome::Failed { .. }));
    }

    #[test]
    fn file_extend_to_zero_makes_file_empty() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("log");
        std::fs::write(&target, b"some content here").unwrap();
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::FileExtend {
            path: target.clone(),
            truncate_to: 0,
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert_eq!(std::fs::metadata(&target).unwrap().len(), 0);
    }

    #[test]
    fn unlink_removes_regular_file() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("f");
        std::fs::write(&target, b"x").unwrap();

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::Unlink {
            path: target.clone(),
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert!(!target.exists());
    }

    #[test]
    fn unlink_removes_empty_directory() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("d");
        std::fs::create_dir(&target).unwrap();

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::Unlink {
            path: target.clone(),
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert!(!target.exists());
    }

    #[test]
    fn unlink_of_born_directory_preserves_unjournaled_moved_file() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let original = tmpdir.path().join("original");
        std::fs::write(&original, b"before the command").unwrap();
        let target = tmpdir.path().join("born");
        std::fs::create_dir(&target).unwrap();
        let moved = target.join("moved");
        std::fs::rename(original, &moved).unwrap();

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::Unlink {
            path: target.clone(),
        };
        assert!(matches!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Failed { err }
                if err.contains("refusing to remove") && err.contains("born")
        ));
        assert_eq!(std::fs::read(&moved).unwrap(), b"before the command");
    }

    #[test]
    fn unlink_on_missing_path_returns_failed() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("nope");

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::Unlink { path: target };
        assert!(matches!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Failed { .. }
        ));
    }

    #[test]
    fn recreate_path_makes_directory_with_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("newdir");

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RecreatePath {
            path: target.clone(),
            kind: crate::metadata::FileKind::Directory,
            mode: 0o040711,
            device: None,
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert!(target.is_dir());
        let m = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o711);
    }

    #[test]
    fn recreate_path_makes_an_unjournaled_parent_0700_with_a_note() {
        // #214: a nested `rm -rf` journals each directory's removal, and
        // the planner orders that RecreatePath ahead of the children. A
        // parent missing here had no journaled removal, so its mode is
        // unknown: it is made 0700, which cannot widen access, never at
        // the umask, and the step says so.
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let dir = tmpdir.path().join("a").join("b").join("empty");
        let file = tmpdir.path().join("c").join("d").join("f");

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        for (path, kind, mode, top) in [
            (&dir, crate::metadata::FileKind::Directory, 0o040711, "a"),
            (&file, crate::metadata::FileKind::Regular, 0o100600, "c"),
        ] {
            let op = InverseOp::RecreatePath {
                path: path.clone(),
                kind,
                mode,
                device: None,
            };
            match e.execute(&op, false, ConflictPolicy::default()) {
                ExecutionOutcome::AppliedWithNote { note } => {
                    assert!(note.contains("mode was not captured"), "{note}");
                    assert!(note.contains(top), "{note}");
                }
                other => panic!("expected AppliedWithNote, got {other:?}"),
            }
            let m = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(m, mode & 0o7777, "{path:?}");
            for p in path.parent().unwrap().ancestors().take(2) {
                let pm = std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
                assert_eq!(pm, 0o700, "{p:?}");
            }
        }
    }

    #[test]
    fn dry_run_reports_the_parent_it_would_make() {
        // Review of #262, item 3: a dry run shows the same note the
        // real run gives, and creates nothing.
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("gone").join("f");
        let blob_hash = BlobHash::from_bytes([2; 32]);
        let mut reader = InMemoryBlobReader::new();
        reader.insert(blob_hash, b"x".to_vec());
        let e = FileExecutor::new(&reader);
        let op = InverseOp::RestoreContent {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            blob: blob_hash,
        };
        match e.execute(&op, true, ConflictPolicy::default()) {
            ExecutionOutcome::WouldApplyWithNote { note } => {
                assert!(note.contains("0700"), "{note}")
            }
            other => panic!("expected WouldApplyWithNote, got {other:?}"),
        }
        assert!(!tmpdir.path().join("gone").exists());
    }

    #[test]
    fn ensure_dir_makes_the_journaled_mode_past_the_umask() {
        // #214/#215: EnsureDir creates with the exact journaled mode
        // (0700 survives a 022 umask, 0777 is not shaved to 0755) and
        // leaves an existing directory alone.
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        for (name, mode) in [("private", 0o040700), ("open", 0o040777)] {
            let p = tmpdir.path().join(name);
            let op = InverseOp::EnsureDir {
                path: p.clone(),
                mode,
            };
            assert_eq!(
                e.execute(&op, false, ConflictPolicy::default()),
                ExecutionOutcome::Applied
            );
            let m = std::fs::metadata(&p).unwrap().permissions().mode() & 0o7777;
            assert_eq!(m, mode & 0o7777, "{p:?}");
        }
        let existing = tmpdir.path().join("private");
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o750)).unwrap();
        let op = InverseOp::EnsureDir {
            path: existing.clone(),
            mode: 0o040700,
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        let m = std::fs::metadata(&existing).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o750);
        // Missing grandparent: made 0700 like any other unjournaled
        // parent; the directory itself gets its journaled mode.
        let deep = tmpdir.path().join("gone").join("x");
        let op = InverseOp::EnsureDir {
            path: deep.clone(),
            mode: 0o040755,
        };
        assert!(matches!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::AppliedWithNote { .. }
        ));
        let m = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m(&deep), 0o755);
        assert_eq!(m(&tmpdir.path().join("gone")), 0o700);
    }

    #[test]
    fn staging_cleanup_keeps_existing_replaced_and_nonempty_directories() {
        let root = tempfile::tempdir().unwrap();
        let existing = root.path().join("existing");
        let replaced = root.path().join("replaced");
        let nonempty = root.path().join("nonempty");
        let empty = root.path().join("empty");
        fs::create_dir(&existing).unwrap();
        let staging = StagingDirectories::default();
        staging
            .make_private(&[
                existing.clone(),
                replaced.clone(),
                nonempty.clone(),
                empty.clone(),
            ])
            .unwrap();
        fs::remove_dir(&replaced).unwrap();
        fs::create_dir(&replaced).unwrap();
        fs::write(nonempty.join("unrelated"), b"keep").unwrap();

        staging.prune_below(Some(root.path())).unwrap();
        assert!(!empty.exists());
        assert!(existing.is_dir());
        assert!(replaced.is_dir());
        assert!(nonempty.join("unrelated").is_file());
    }

    #[test]
    fn remove_born_dir_takes_an_empty_dir_and_keeps_a_full_one() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let empty = tmpdir.path().join("empty");
        let full = tmpdir.path().join("full");
        std::fs::create_dir(&empty).unwrap();
        std::fs::create_dir(&full).unwrap();
        std::fs::write(full.join("later"), b"x").unwrap();
        let run = |p: &Path| {
            e.execute(
                &InverseOp::RemoveBornDir {
                    path: p.to_path_buf(),
                },
                false,
                ConflictPolicy::default(),
            )
        };
        assert_eq!(run(&empty), ExecutionOutcome::Applied);
        assert!(!empty.exists());
        assert_eq!(
            run(&empty),
            ExecutionOutcome::Applied,
            "gone already is fine"
        );
        assert!(matches!(run(&full), ExecutionOutcome::Skipped { .. }));
        assert!(full.join("later").exists());
    }

    #[test]
    fn recreate_path_makes_empty_regular_file_with_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("empty.bin");

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RecreatePath {
            path: target.clone(),
            kind: crate::metadata::FileKind::Regular,
            mode: 0o100640,
            device: None,
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert!(target.is_file());
        assert_eq!(std::fs::metadata(&target).unwrap().len(), 0);
        let m = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o640);
    }

    /// W09.13 — setuid/setgid must survive RestoreMetadata. The naive
    /// chmod-then-chown ordering loses these bits because POSIX
    /// `chown(2)` strips `S_ISUID`/`S_ISGID` from regular files for
    /// security. The executor's restore_metadata_inner runs chown
    /// FIRST and chmod second so the final mode is authoritative.
    #[test]
    fn restore_metadata_preserves_setuid() {
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("setuid-binary");
        std::fs::write(&target, b"#!/bin/sh\n").unwrap();
        // Start with 0o755 (no setuid). Capture the current uid/gid;
        // we'll "chown to self" which is the only chown we can do
        // unprivileged but still triggers the kernel's setuid-strip
        // behavior.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let st = std::fs::metadata(&target).unwrap();
        let uid = std::os::unix::fs::MetadataExt::uid(&st);
        let gid = std::os::unix::fs::MetadataExt::gid(&st);
        let target_meta = crate::metadata::FileMetadata {
            mode: 0o104755, // S_IFREG | setuid | rwxr-xr-x
            uid,
            gid,
            size: 0,
            mtime_unix_nanos: 0,
            xattrs: std::collections::BTreeMap::new(),
            acl: None,
            flags: 0,
        };
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RestoreMetadata {
            inode: InodeRef::new(0, 0),
            path: target.clone(),
            target: target_meta,
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        let final_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            final_mode, 0o4755,
            "setuid bit (0o4000) was stripped — chown probably ran after chmod"
        );
    }

    #[test]
    fn recreate_path_symlink_kind_is_planner_bug() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::RecreatePath {
            path: tmpdir.path().join("link"),
            kind: crate::metadata::FileKind::Symlink,
            mode: 0o120777,
            device: None,
        };
        match e.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::Failed { err } => {
                assert!(err.contains("CreateSymlink"), "got: {err}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn rename_round_trips() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let from = tmpdir.path().join("a");
        let to = tmpdir.path().join("b");
        std::fs::write(&from, b"hi").unwrap();

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::Rename {
            from: from.clone(),
            to: to.clone(),
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert!(!from.exists());
        assert_eq!(std::fs::read(&to).unwrap(), b"hi");
    }

    #[test]
    fn rename_missing_source_creates_nothing() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let from = tmpdir.path().join("nope");
        let parent = tmpdir.path().join("gone");

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::Rename {
            from,
            to: parent.join("f"),
        };
        assert!(matches!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Failed { .. }
        ));
        assert!(
            !parent.exists(),
            "parent created for a rename that cannot run"
        );
    }

    #[test]
    fn rename_creates_missing_parents_private_and_says_so() {
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let from = tmpdir.path().join("x");
        let gone = tmpdir.path().join("gone");
        let deeper = gone.join("deeper");
        std::fs::write(&from, b"hi").unwrap();

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::Rename {
            from: from.clone(),
            to: deeper.join("f"),
        };
        let outcome = e.execute(&op, false, ConflictPolicy::default());
        assert!(!from.exists());
        assert_eq!(std::fs::read(deeper.join("f")).unwrap(), b"hi");
        assert!(
            matches!(&outcome, ExecutionOutcome::AppliedWithNote { note } if note.contains("0700")),
            "{outcome:?}"
        );
        for dir in [&gone, &deeper] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{dir:?}");
        }
    }

    #[test]
    fn create_symlink_creates_link() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let link = tmpdir.path().join("alink");

        let r = InMemoryBlobReader::new();
        let e = FileExecutor::new(&r);
        let op = InverseOp::CreateSymlink {
            target: "/tmp/nonexistent-target".into(),
            path: link.clone(),
        };
        assert_eq!(
            e.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            PathBuf::from("/tmp/nonexistent-target")
        );
    }

    #[test]
    fn restore_content_writes_blob_atomically() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("hello.txt");
        // Pre-existing content the undo should overwrite.
        std::fs::write(&target, b"current state").unwrap();

        let blob_hash = BlobHash::from_bytes([42; 32]);
        let mut reader = InMemoryBlobReader::new();
        reader.insert(blob_hash, b"captured state".to_vec());

        let executor = FileExecutor::new(&reader);
        let op = InverseOp::RestoreContent {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            blob: blob_hash,
        };
        let out = executor.execute(&op, false, ConflictPolicy::default());
        assert_eq!(out, ExecutionOutcome::Applied, "got {out:?}");

        let bytes = std::fs::read(&target).unwrap();
        assert_eq!(bytes, b"captured state");
    }

    #[test]
    fn restore_content_creates_target_when_absent() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("new.txt");
        // Target does NOT exist beforehand.

        let blob_hash = BlobHash::from_bytes([7; 32]);
        let mut reader = InMemoryBlobReader::new();
        reader.insert(blob_hash, b"recreated".to_vec());

        let executor = FileExecutor::new(&reader);
        let op = InverseOp::RestoreContent {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            blob: blob_hash,
        };
        assert_eq!(
            executor.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"recreated");
    }

    #[test]
    fn restore_content_returns_failed_when_blob_missing() {
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("x");
        let reader = InMemoryBlobReader::new(); // empty
        let executor = FileExecutor::new(&reader);
        let op = InverseOp::RestoreContent {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            blob: BlobHash::from_bytes([1; 32]),
        };
        match executor.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::Failed { err } => {
                assert!(err.contains("blob read"), "got: {err}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        // Target was never created.
        assert!(!target.exists());
    }

    #[test]
    fn restore_metadata_restores_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("perms");
        std::fs::write(&target, b"x").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();

        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);

        // Pretend the captured mode was 0o600.
        let captured = crate::metadata::FileMetadata {
            mode: 0o100600,
            uid: nix::unistd::getuid().as_raw(),
            gid: nix::unistd::getgid().as_raw(),
            size: 1,
            mtime_unix_nanos: 0,
            xattrs: Default::default(),
            acl: None,
            flags: 0,
        };
        let op = InverseOp::RestoreMetadata {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            target: captured,
        };
        let out = exec.execute(&op, false, ConflictPolicy::default());
        assert_eq!(out, ExecutionOutcome::Applied, "{out:?}");

        let m = std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, 0o600);
    }

    #[test]
    fn restore_metadata_to_different_uid_without_router_surfaces_eperm() {
        // Unprivileged tests can't chown to a uid we don't own, so
        // this exercises the EPERM → no-op-router PermissionDenied
        // path. With a real helper-IPC router the chown would
        // succeed; without one, the EPERM propagates as Failed.
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("foreign");
        std::fs::write(&target, b"x").unwrap();

        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader); // NoOpPrivilegedOpRouter
        let foreign_uid = 0;
        let captured = crate::metadata::FileMetadata {
            mode: 0o100644,
            uid: foreign_uid,
            gid: nix::unistd::getgid().as_raw(),
            size: 1,
            mtime_unix_nanos: 0,
            xattrs: Default::default(),
            acl: None,
            flags: 0,
        };
        let op = InverseOp::RestoreMetadata {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            target: captured,
        };
        match exec.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::Failed { err } => {
                assert!(err.contains("chown"), "expected chown error, got: {err}");
                assert!(err.contains("EPERM"), "expected EPERM mention, got: {err}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn restore_metadata_with_router_retries_via_chown_route() {
        // DR-15: when the local chown EPERMs, the executor falls
        // back to the privileged-op router. With the in-memory
        // router returning Applied, the overall outcome is Applied
        // and the router records the call.
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("foreign");
        std::fs::write(&target, b"x").unwrap();

        let reader = InMemoryBlobReader::new();
        let router = crate::executor::InMemoryPrivilegedOpRouter::new();
        router.set_outcome(PrivilegedOpOutcome::Applied);
        let exec = FileExecutor::with_privileged_router(&reader, router);
        let captured = crate::metadata::FileMetadata {
            mode: 0o100644,
            uid: 0,
            gid: nix::unistd::getgid().as_raw(),
            size: 1,
            mtime_unix_nanos: 0,
            xattrs: Default::default(),
            acl: None,
            flags: 0,
        };
        let op = InverseOp::RestoreMetadata {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            target: captured,
        };
        let outcome = exec.execute(&op, false, ConflictPolicy::default());
        assert_eq!(outcome, ExecutionOutcome::Applied);
        let log = exec.privileged_router.chown_log();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].0, target);
        assert_eq!(log[0].1, 0);
        assert!(
            !log[0].3,
            "no_dereference should be false for a regular file"
        );
    }

    #[test]
    fn restore_metadata_with_router_out_of_scope_surfaces_clear_error() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let target = tmpdir.path().join("foreign");
        std::fs::write(&target, b"x").unwrap();

        let reader = InMemoryBlobReader::new();
        let router = crate::executor::InMemoryPrivilegedOpRouter::new();
        router.set_outcome(PrivilegedOpOutcome::OutOfScope);
        let exec = FileExecutor::with_privileged_router(&reader, router);
        let captured = crate::metadata::FileMetadata {
            mode: 0o100644,
            uid: 0,
            gid: nix::unistd::getgid().as_raw(),
            size: 1,
            mtime_unix_nanos: 0,
            xattrs: Default::default(),
            acl: None,
            flags: 0,
        };
        let op = InverseOp::RestoreMetadata {
            inode: InodeRef::new(1, 1),
            path: target,
            target: captured,
        };
        match exec.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::Failed { err } => {
                assert!(err.contains("out of session scope"), "got: {err}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn restore_content_makes_a_missing_parent_0700_not_at_the_umask() {
        // #214: G01.5 used to `mkdir -p` the chain at the umask, so a
        // 0700 directory removed without a journal row came back 0755.
        // The data still comes back; the unjournaled parents are 0700.
        use std::os::unix::fs::PermissionsExt;
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let nonexistent_parent = tmpdir.path().join("nested-a").join("nested-b");
        let target = nonexistent_parent.join("file");

        let blob_hash = BlobHash::from_bytes([1; 32]);
        let mut reader = InMemoryBlobReader::new();
        reader.insert(blob_hash, b"hello".to_vec());

        let executor = FileExecutor::new(&reader);
        let op = InverseOp::RestoreContent {
            inode: InodeRef::new(1, 1),
            path: target.clone(),
            blob: blob_hash,
        };
        match executor.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::AppliedWithNote { note } => {
                assert!(note.contains("nested-a did not exist"), "{note}")
            }
            other => panic!("expected AppliedWithNote, got {other:?}"),
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"hello");
        for d in [&nonexistent_parent, &tmpdir.path().join("nested-a")] {
            let m = std::fs::metadata(d).unwrap().permissions().mode() & 0o7777;
            assert_eq!(m, 0o700, "{d:?}");
        }
    }

    fn device_op(
        kind: crate::metadata::FileKind,
        device: Option<crate::metadata::DeviceNode>,
    ) -> InverseOp {
        InverseOp::RecreatePath {
            path: PathBuf::from("/tmp/l4-dev-null"),
            kind,
            mode: 0o020666,
            device,
        }
    }

    #[test]
    fn device_recreate_without_a_journaled_rdev_is_refused() {
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::with_privileged_router(
            &reader,
            crate::executor::InMemoryPrivilegedOpRouter::new(),
        );
        for kind in [
            crate::metadata::FileKind::CharDevice,
            crate::metadata::FileKind::BlockDevice,
        ] {
            match exec.execute(&device_op(kind, None), false, ConflictPolicy::default()) {
                ExecutionOutcome::Failed { err } => {
                    assert!(err.contains("no device number was captured"), "got: {err}");
                }
                other => panic!("expected Failed, got {other:?}"),
            }
        }
        assert!(
            exec.privileged_router
                .mknod_calls
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    fn captured_node(uid: u32, gid: u32) -> crate::metadata::DeviceNode {
        crate::metadata::DeviceNode {
            rdev: 0x103,
            mode: 0o020640,
            uid,
            gid,
            inode: crate::inode::InodeRef::new(1, 5),
            removed_by: crate::events::CommandId {
                session: uuid::Uuid::nil(),
                seq: 3,
            },
            token: Some(crate::metadata::CaptureToken {
                helper: [1; 16],
                mac: [2; 32],
            }),
            untrusted: None,
        }
    }

    /// Review round 2, item 1: a capture from a `nodev` filesystem has
    /// no token; undo refuses with the reason and asks nothing of the
    /// helper.
    #[test]
    fn device_capture_without_a_token_is_refused_with_the_reason() {
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::with_privileged_router(
            &reader,
            crate::executor::InMemoryPrivilegedOpRouter::new(),
        );
        let mut d = captured_node(7, 9);
        d.token = None;
        d.untrusted = Some(crate::metadata::UntrustedSource::Nodev);
        let op = device_op(crate::metadata::FileKind::CharDevice, Some(d));
        match exec.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::Failed { err } => {
                assert!(
                    err.contains("source filesystem does not allow device nodes"),
                    "got: {err}"
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(
            exec.privileged_router
                .mknod_calls
                .lock()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn device_recreate_sends_the_captured_node_in_one_mknod_request() {
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::with_privileged_router(
            &reader,
            crate::executor::InMemoryPrivilegedOpRouter::new(),
        );
        let dev = captured_node(7, 9);
        let op = device_op(crate::metadata::FileKind::CharDevice, Some(dev));
        assert_eq!(
            exec.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Applied
        );
        // The captured mode (what the token covers) is sent, not the
        // RecreatePath's own mode.
        assert_eq!(
            exec.privileged_router.mknod_calls.lock().unwrap().clone(),
            vec![(
                PathBuf::from("/tmp/l4-dev-null"),
                0o020640,
                0x103,
                Some(dev)
            )]
        );
        // The executor makes no chown of its own.
        assert!(exec.privileged_router.chown_log().is_empty());
    }

    #[test]
    fn device_recreate_surfaces_helper_refusal_and_conflict() {
        let reader = InMemoryBlobReader::new();
        let router = crate::executor::InMemoryPrivilegedOpRouter::new();
        router.set_outcome(PrivilegedOpOutcome::Refused {
            reason: "capture evidence expired: helper restarted".into(),
        });
        let exec = FileExecutor::with_privileged_router(&reader, router);
        let op = device_op(
            crate::metadata::FileKind::CharDevice,
            Some(captured_node(0, 0)),
        );
        match exec.execute(&op, false, ConflictPolicy::default()) {
            ExecutionOutcome::Failed { err } => {
                assert!(err.contains("helper restarted"), "got: {err}");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        exec.privileged_router
            .set_outcome(PrivilegedOpOutcome::Conflict {
                detail: "owner differs".into(),
            });
        assert!(matches!(
            exec.execute(&op, false, ConflictPolicy::default()),
            ExecutionOutcome::Conflict {
                kind: crate::inverse::Conflict::Hard { .. }
            }
        ));
        assert!(exec.privileged_router.chown_log().is_empty());
    }
}
