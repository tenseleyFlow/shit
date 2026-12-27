// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shit_planner::events::{
    COMMAND_CAPTURE_GAP, CaptureEvent, CaptureEventKind as Kind, CommandId, CommandRecord, EventId,
    EvidencePath, FOLDER_CHECKPOINT_PENDING, TreeOp,
};
use shit_planner::{
    BlobHash, FileKind, FileMetadata, FilePreImageSource, InodeRef, PlannerStore, TimePoint,
};
use shit_proto::entry_evidence::{BoundaryPhase, Fact, Id, Identity, State};
use shit_store::{BlobStore, Index};

use crate::config::ResolvedConfig;

unsafe extern "C" {
    fn fclonefileat(
        src: libc::c_int,
        dir: libc::c_int,
        dst: *const libc::c_char,
        flags: u32,
    ) -> libc::c_int;
    fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
    fn acl_free(object: *mut libc::c_void) -> libc::c_int;
}

const CLONE_NOOWNERCOPY: u32 = 2;
const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
const MAX_XATTR_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub entries: usize,
    pub bytes: u64,
    pub deadline_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            entries: 256,
            bytes: 64 * 1024 * 1024,
            deadline_ms: 500,
        }
    }
}

#[derive(Debug)]
struct Gap {
    code: &'static str,
    detail: String,
}

impl Gap {
    fn new(code: &'static str, path: &Path, detail: impl std::fmt::Display) -> Self {
        Self {
            code,
            detail: format!("{}: {detail}", path.display()),
        }
    }
}

type Result<T> = std::result::Result<T, Gap>;

pub struct Checkpoints {
    roots: Vec<PathBuf>,
    state_dir: PathBuf,
    limits: Limits,
    pending: Mutex<HashMap<CommandId, Checkpoint>>,
}

impl Checkpoints {
    pub fn new(cfg: &ResolvedConfig) -> Self {
        Self {
            roots: cfg.folder_checkpoint_dirs.clone(),
            state_dir: cfg.state_dir.clone(),
            limits: cfg.folder_checkpoint_limits,
            pending: Mutex::default(),
        }
    }

    /// None means the command did not opt in.
    pub fn start(
        &self,
        record: &CommandRecord,
        expected: InodeRef,
        sent_unix_nanos: u64,
        index: &Index,
    ) -> Option<std::result::Result<Instant, String>> {
        if self.roots.is_empty() {
            return None;
        }
        let command = record.command;
        let cwd = &record.cwd;
        let received = Instant::now();
        let queued = SystemTime::now()
            .duration_since(UNIX_EPOCH + Duration::from_nanos(sent_unix_nanos))
            .unwrap_or(Duration::MAX);
        let physical = fs::canonicalize(cwd);
        let root = physical.as_deref().unwrap_or(cwd);
        let opt_in = self
            .roots
            .iter()
            .filter(|opted| root.starts_with(opted))
            .max_by_key(|opted| opted.components().count())?;
        if let Err(err) = index.put_command_with_checkpoint(record, true) {
            let reason = format!("checkpoint-journal: could not record checkpoint command: {err}");
            self.publish(index, None, &[gap_event(command, root, reason.clone())]);
            return Some(Err(reason));
        }
        match index.pending_checkpoints(command.session, Some(command.seq)) {
            Ok(rows) if !rows.is_empty() => {
                return Some(Err("checkpoint-readiness: repeated pre-exec".into()));
            }
            Ok(_) => {}
            Err(err) => {
                let reason = format!("checkpoint-journal: {err}");
                self.publish(index, None, &[gap_event(command, root, reason.clone())]);
                return Some(Err(reason));
            }
        }
        let marker =
            match index.put_event(&gap_event(command, root, FOLDER_CHECKPOINT_PENDING.into())) {
                Ok(marker) => marker,
                Err(err) => {
                    let reason =
                        format!("checkpoint-journal: could not record pending checkpoint: {err}");
                    self.publish(index, None, &[gap_event(command, root, reason.clone())]);
                    return Some(Err(reason));
                }
            };
        let budget = Duration::from_millis(self.limits.deadline_ms);
        let deadline = received + budget.saturating_sub(queued);
        let checkpoint = if deadline <= Instant::now() {
            Err(Gap::new(
                "checkpoint-deadline",
                root,
                "readiness budget expired before enumeration",
            ))
        } else if root == opt_in {
            match physical {
                Ok(root) => {
                    Checkpoint::take_until(root, expected, &self.state_dir, self.limits, deadline)
                }
                Err(err) => Err(Gap::new("checkpoint-cwd", cwd, err)),
            }
        } else {
            Err(Gap::new(
                "checkpoint-subdirectory",
                root,
                "command started below the opted-in folder",
            ))
        };
        match checkpoint {
            Ok(checkpoint) => {
                self.pending.lock().unwrap().insert(command, checkpoint);
                Some(Ok(deadline))
            }
            Err(gap) => {
                let reason = format!("{}: {}", gap.code, gap.detail);
                self.publish(
                    index,
                    Some(marker),
                    &[gap_event(command, cwd, reason.clone())],
                );
                Some(Err(reason))
            }
        }
    }

    pub fn finish(
        &self,
        record: &CommandRecord,
        cwd: Option<InodeRef>,
        ready: bool,
        index: &Index,
        blobs: &BlobStore,
    ) -> bool {
        let command = record.command;
        let Ok(marker) = pending_marker(index, command) else {
            return false;
        };
        let Some(checkpoint) = self.pending.lock().unwrap().remove(&command) else {
            return self.refuse_interrupted(index, record, marker);
        };
        if marker.is_none() {
            let _ = checkpoint.cleanup();
            return self.refuse_interrupted(index, record, None);
        }
        let root = checkpoint.root.clone();
        let result = if !ready {
            Err(Gap::new(
                "checkpoint-deadline",
                &root,
                "the hook did not confirm checkpoint readiness",
            ))
        } else {
            checkpoint.finish(command, cwd, self.limits, blobs, index)
        };
        let cleanup = checkpoint.cleanup();
        let events = result
            .and_then(|events| cleanup.map(|()| events))
            .unwrap_or_else(|gap| {
                vec![gap_event(
                    command,
                    &root,
                    format!("{}: {}", gap.code, gap.detail),
                )]
            });
        self.publish(index, marker, &events) || marker.is_some()
    }

    pub fn close_session(
        &self,
        session: uuid::Uuid,
        index: &Index,
        ts: TimePoint,
        closing: &[CommandId],
    ) {
        let Ok(commands) = index.open_checkpoint_commands(session).inspect_err(|err| {
            tracing::error!(%session, %err, "could not read open checkpoint commands");
        }) else {
            return;
        };
        for command in commands {
            if closing.contains(&command) {
                // PostExec owns this close until the helper has flushed.
                continue;
            }
            if let Some(checkpoint) = self.pending.lock().unwrap().remove(&command) {
                let _ = checkpoint.cleanup();
            }
            if let Some(mut record) = index.command_by_id(command)
                && record.ended_at.is_none()
                && let Ok(marker) = pending_marker(index, command)
                && self.refuse_interrupted(index, &record, marker)
            {
                record.ended_at = Some(ts);
                if let Err(err) = index.put_command_with_checkpoint(&record, true) {
                    tracing::error!(%command, %err, "could not close interrupted command");
                }
            }
        }
    }

    fn refuse_interrupted(
        &self,
        index: &Index,
        record: &CommandRecord,
        marker: Option<EventId>,
    ) -> bool {
        let command = record.command;
        let Ok((required, outcome)) = index.checkpoint_state(command).inspect_err(|err| {
            tracing::error!(%command, %err, "could not read folder checkpoint outcome");
        }) else {
            return false;
        };
        if outcome || (!required && marker.is_none()) {
            return true;
        }
        let reason = if marker.is_some() {
            "checkpoint-interrupted: no live checkpoint survived to close"
        } else {
            "checkpoint-journal: no durable folder checkpoint evidence at close"
        };
        self.publish(
            index,
            marker,
            &[gap_event(command, &record.cwd, reason.into())],
        ) || marker.is_some()
    }

    fn publish(&self, index: &Index, pending: Option<EventId>, events: &[CaptureEvent]) -> bool {
        index
            .replace_pending_checkpoint(pending, events)
            .inspect_err(|err| {
                tracing::error!(%err, "could not publish folder checkpoint outcome");
            })
            .is_ok()
    }
}

fn pending_marker(
    index: &Index,
    command: CommandId,
) -> std::result::Result<Option<EventId>, shit_store::IndexError> {
    index
        .pending_checkpoints(command.session, Some(command.seq))
        .inspect_err(
            |err| tracing::error!(%command, %err, "could not read pending folder checkpoint"),
        )
        .map(|rows| rows.first().map(|(_, id)| *id))
}

fn gap_event(command: CommandId, path: &Path, detail: String) -> CaptureEvent {
    CaptureEvent {
        id: EventId(0),
        command,
        ts: crate::server::next_ts(),
        partial: false,
        kind: Kind::CaptureRefused {
            class: COMMAND_CAPTURE_GAP.into(),
            path: path.to_owned(),
            detail,
        },
    }
}

#[derive(Debug)]
struct Entry {
    identity: InodeRef,
    kind: FileKind,
    links: u64,
    _atime: i128,
    ctime: i128,
    birthtime: i128,
    digest: Option<BlobHash>,
    image: Option<CloneImage>,
    meta: FileMetadata,
}

impl Entry {
    fn matches_observation(&self, other: &Self) -> bool {
        // Access time can move on a read. It is not used as restore evidence.
        self.identity == other.identity
            && self.kind == other.kind
            && self.links == other.links
            && self.ctime == other.ctime
            && self.birthtime == other.birthtime
            && self.digest == other.digest
            && self.meta == other.meta
    }

    fn restorable_metadata(&self) -> FileMetadata {
        let mut meta = self.meta.clone();
        meta.xattrs
            .retain(|name, _| shit_planner::executors::xattr::is_restorable_xattr(name));
        meta
    }

    fn state(&self) -> State {
        State::Present(Identity {
            id: Some(wire_id(self.identity)),
            kind: Some(match self.kind {
                FileKind::Regular => shit_proto::FileKindWire::Regular,
                FileKind::Directory => shit_proto::FileKindWire::Directory,
                _ => unreachable!("unsupported entry passed the checkpoint diff"),
            }),
            links: Some(self.links),
        })
    }
}

type Manifest = BTreeMap<OsString, Entry>;

#[derive(Debug)]
struct CloneImage {
    file: File,
    stat: libc::stat,
    digest: BlobHash,
}

impl CloneImage {
    fn verified_bytes(&self, stage: &Stage, name: &OsStr) -> io::Result<Vec<u8>> {
        let named = entry_stat(&stage.dir, name)?;
        if stat_id(&named) != stat_id(&self.stat) {
            return Err(io::Error::other(
                "staged name no longer refers to the clone",
            ));
        }
        check_entry(&self.file, &self.stat)?;
        let size = self.stat.st_size as u64;
        let mut file = &self.file;
        file.rewind()?;
        let mut bytes = Vec::with_capacity(size as usize);
        file.take(size + 1).read_to_end(&mut bytes)?;
        check_entry(&self.file, &self.stat)?;
        if bytes.len() as u64 != size || blake3::hash(&bytes).as_bytes() != self.digest.as_bytes() {
            return Err(io::Error::other(
                "staged bytes disagree with the pre-exec digest",
            ));
        }
        Ok(bytes)
    }
}

struct Stage {
    dir: File,
    temp: Option<tempfile::TempDir>,
}

impl Stage {
    fn open(temp: tempfile::TempDir) -> io::Result<Self> {
        let dir = match open_dir(temp.path()) {
            Ok(dir) => dir,
            Err(err) => {
                let path = temp.path().to_owned();
                if let Err(cleanup) = temp.close() {
                    tracing::error!(%cleanup, staging = %path.display(), "could not remove folder checkpoint staging");
                }
                return Err(err);
            }
        };
        Ok(Self {
            dir,
            temp: Some(temp),
        })
    }

    fn close(&mut self) -> io::Result<()> {
        if let Some(temp) = self.temp.take() {
            let path = temp.path().to_owned();
            if let Err(err) = temp.close() {
                tracing::error!(%err, staging = %path.display(), "could not remove folder checkpoint staging");
                return Err(err);
            }
        }
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

struct Checkpoint {
    root: PathBuf,
    root_fd: File,
    parent: InodeRef,
    stage: Stage,
    before: Manifest,
}

impl Checkpoint {
    #[cfg(test)]
    fn take(root: PathBuf, parent: InodeRef, state_dir: &Path, limits: Limits) -> Result<Self> {
        Self::take_until(
            root,
            parent,
            state_dir,
            limits,
            Instant::now() + Duration::from_millis(limits.deadline_ms),
        )
    }

    fn take_until(
        root: PathBuf,
        parent: InodeRef,
        state_dir: &Path,
        limits: Limits,
        deadline: Instant,
    ) -> Result<Self> {
        let started = Instant::now();
        let state = fs::canonicalize(state_dir)
            .map_err(|err| Gap::new("checkpoint-volume", state_dir, err))?;
        if state.starts_with(&root) || root.starts_with(&state) {
            return Err(Gap::new(
                "checkpoint-volume",
                &root,
                "folder overlaps daemon state",
            ));
        }
        let root_fd = open_dir(&root).map_err(|err| Gap::new("checkpoint-cwd", &root, err))?;
        if !is_apfs(&root_fd).map_err(|err| Gap::new("checkpoint-volume", &root, err))?
            || stat_id(&stat(&state).map_err(|err| Gap::new("checkpoint-volume", &state, err))?).dev
                != parent.dev
        {
            return Err(Gap::new(
                "checkpoint-volume",
                &root,
                "checkpoint requires APFS and same-volume state storage",
            ));
        }
        let staging_root = state.join(shit_proto::FOLDER_CHECKPOINT_STAGING);
        let mut builder = fs::DirBuilder::new();
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
        match builder.create(&staging_root) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(Gap::new("checkpoint-clone", &staging_root, err)),
        }
        let stat =
            stat(&staging_root).map_err(|err| Gap::new("checkpoint-clone", &staging_root, err))?;
        if stat.st_mode & (libc::S_IFMT | 0o077) != libc::S_IFDIR
            || stat.st_uid != unsafe { libc::geteuid() }
            || stat_id(&stat).dev != parent.dev
        {
            return Err(Gap::new(
                "checkpoint-volume",
                &staging_root,
                "staging must be a private directory on the same volume",
            ));
        }
        let temp = tempfile::Builder::new()
            .prefix("folder-checkpoint-")
            .tempdir_in(staging_root)
            .map_err(|err| Gap::new("checkpoint-clone", &root, err))?;
        let stage = Stage::open(temp).map_err(|err| Gap::new("checkpoint-clone", &root, err))?;
        let check_time = |path: &Path| {
            if Instant::now() >= deadline {
                Err(Gap::new(
                    "checkpoint-deadline",
                    path,
                    format_args!("{} ms elapsed", limits.deadline_ms),
                ))
            } else {
                Ok(())
            }
        };
        let before = manifest(&root, &root_fd, parent, limits, &check_time, Some(&stage))?;
        check_time(&root)?;
        tracing::debug!(
            entries = before.len(),
            elapsed_us = started.elapsed().as_micros(),
            "folder checkpoint ready"
        );
        Ok(Self {
            root,
            root_fd,
            parent,
            stage,
            before,
        })
    }

    fn cleanup(mut self) -> Result<()> {
        self.stage
            .close()
            .map_err(|err| Gap::new("checkpoint-cleanup", &self.root, err))
    }

    fn finish(
        &self,
        command: CommandId,
        cwd: Option<InodeRef>,
        limits: Limits,
        blobs: &BlobStore,
        index: &Index,
    ) -> Result<Vec<CaptureEvent>> {
        if cwd != Some(self.parent) {
            return Err(Gap::new(
                "checkpoint-cwd",
                &self.root,
                "shell working directory changed or is unavailable",
            ));
        }
        let after = manifest(
            &self.root,
            &self.root_fd,
            self.parent,
            limits,
            &|_| Ok(()),
            None,
        )?;
        let diff = differences(&self.root, &self.before, &after)?;
        let ts = crate::server::next_ts();
        let make = |kind| CaptureEvent {
            id: EventId(0),
            command,
            ts,
            partial: false,
            kind,
        };
        let mut records = Vec::new();
        let mut end_ctimes = Vec::new();
        let mut end_metadata = Vec::new();
        for (name, old, new) in diff {
            let path = self.root.join(name);
            let end_hash = new.and_then(|entry| entry.digest);
            if let Some(new) = new {
                end_ctimes.push((EvidencePath(path.clone()), new.ctime));
                end_metadata.push((EvidencePath(path.clone()), new.restorable_metadata()));
            }
            let boundary = |phase, entry: Option<&Entry>, hash: Option<shit_planner::BlobHash>| {
                make(Kind::EntryEvidence(Fact::Boundary {
                    path: EvidencePath(path.clone()),
                    parent: Some(wire_id(self.parent)),
                    phase,
                    state: entry.map_or(State::Absent, Entry::state),
                    complete: true,
                    hash: hash.map(|hash| hash.0),
                }))
            };
            records.push(boundary(BoundaryPhase::Start, old, None));
            records.push(boundary(BoundaryPhase::End, new, end_hash));
            match (old, new) {
                (None, Some(new)) => records.push(make(Kind::TreeOp(TreeOp::Create {
                    inode: new.identity,
                    path,
                    kind: new.kind,
                    mode: new.meta.mode,
                }))),
                (Some(old), right) => {
                    if old.kind == FileKind::Regular {
                        let image = old
                            .image
                            .as_ref()
                            .ok_or_else(|| Gap::new("checkpoint-clone", &path, "missing clone"))?;
                        let bytes = image
                            .verified_bytes(&self.stage, name)
                            .map_err(|err| Gap::new("checkpoint-clone", &path, err))?;
                        let (blob, stat) = blobs
                            .put(&bytes)
                            .map_err(|err| Gap::new("checkpoint-journal", &path, err))?;
                        index
                            .put_blob_record(blob, stat.stored_bytes, stat.compressed, ts)
                            .map_err(|err| Gap::new("checkpoint-journal", &path, err))?;
                        records.push(make(Kind::FilePreImage {
                            inode: old.identity,
                            path: path.clone(),
                            blob,
                            meta: old.restorable_metadata(),
                            post_content_hash: end_hash,
                            source: FilePreImageSource::FolderCheckpoint,
                        }));
                    } else {
                        records.push(make(Kind::MetadataChange {
                            inode: old.identity,
                            path: path.clone(),
                            before: old.restorable_metadata(),
                            after: right.unwrap_or(old).restorable_metadata(),
                        }));
                    }
                    if right.is_none() {
                        records.push(make(Kind::TreeOp(TreeOp::Unlink {
                            inode: old.identity,
                            path,
                            kind: old.kind,
                            mode: old.meta.mode,
                        })));
                    }
                }
                (None, None) => unreachable!("a difference has at least one occupied boundary"),
            }
        }
        records.push(make(Kind::FolderCheckpoint {
            root: self.root.clone(),
            end_ctimes,
            end_metadata,
        }));
        Ok(records)
    }
}

fn manifest(
    root: &Path,
    root_fd: &File,
    parent: InodeRef,
    limits: Limits,
    check_time: &impl Fn(&Path) -> Result<()>,
    stage: Option<&Stage>,
) -> Result<Manifest> {
    let root_error = |err| Gap::new("checkpoint-manifest", root, err);
    let root_before = fd_stat(root_fd).map_err(root_error)?;
    if stat_id(&root_before) != parent || stat_id(&stat(root).map_err(root_error)?) != parent {
        return Err(Gap::new("checkpoint-cwd", root, "folder identity changed"));
    }
    if has_acl(root_fd).map_err(root_error)? {
        return Err(Gap::new("checkpoint-acl", root, "folder has an ACL"));
    }

    let mut listing = open_listing(root_fd).map_err(root_error)?;
    let mut entries = Manifest::new();
    let mut bytes = 0u64;
    let mut xattr_bytes = 0usize;
    for child in listing.iter() {
        check_time(root)?;
        let child = child.map_err(io::Error::from).map_err(root_error)?;
        let name = child.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        if entries.len() == limits.entries {
            return Err(Gap::new(
                "checkpoint-entries",
                root,
                format_args!("more than {} entries", limits.entries),
            ));
        }
        let name = std::ffi::OsStr::from_bytes(name.to_bytes()).to_os_string();
        let path = root.join(&name);
        let failure = |err| Gap::new("checkpoint-manifest", &path, err);
        let first = entry_stat(root_fd, &name).map_err(failure)?;
        if stat_id(&first).dev != parent.dev {
            return Err(Gap::new(
                "checkpoint-volume",
                &path,
                "entry is on another volume",
            ));
        }
        let mode = u32::from(first.st_mode);
        let kind = FileKind::from_mode(mode)
            .ok_or_else(|| Gap::new("checkpoint-entry-kind", &path, "unknown file type"))?;
        if first.st_flags
            & (libc::UF_IMMUTABLE | libc::UF_APPEND | libc::SF_IMMUTABLE | libc::SF_APPEND)
            != 0
        {
            return Err(Gap::new(
                "checkpoint-entry-kind",
                &path,
                "immutable or append-only entry",
            ));
        }
        if first.st_flags & 0x20 != 0 {
            // Darwin's UF_COMPRESSED is not user-restorable through chflags.
            return Err(Gap::new(
                "checkpoint-compressed",
                &path,
                "entry is compressed",
            ));
        }
        let regular = kind == FileKind::Regular && first.st_nlink == 1;
        let size = first.st_size.max(0) as u64;
        if regular {
            bytes = bytes.saturating_add(size);
            if bytes > limits.bytes {
                return Err(Gap::new(
                    "checkpoint-bytes",
                    &path,
                    format_args!("more than {} logical bytes", limits.bytes),
                ));
            }
        }
        let file = open_entry(root_fd, &name, kind).map_err(|err| {
            if regular && stage.is_some() {
                Gap::new("checkpoint-clone", &path, err)
            } else {
                failure(err)
            }
        })?;
        check_entry(&file, &first).map_err(failure)?;
        if kind == FileKind::Directory && !empty_directory(&file).map_err(failure)? {
            return Err(Gap::new(
                "checkpoint-subdirectory",
                &path,
                "subdirectory has contents",
            ));
        }
        if matches!(kind, FileKind::Regular | FileKind::Directory)
            && has_acl(&file).map_err(failure)?
        {
            return Err(Gap::new("checkpoint-acl", &path, "entry has an ACL"));
        }
        let xattrs = xattrs(&file, &path, &mut xattr_bytes)?;
        let image = if let Some(stage) = stage.filter(|_| regular) {
            Some(clone_image(&file, &first, stage, &name, &path)?)
        } else {
            None
        };
        let digest = match (&image, regular) {
            // The second pass independently checks the open source's bytes.
            (Some(image), _) => Some(image.digest),
            (None, true) => {
                check_entry(&file, &first).map_err(failure)?;
                Some(hash_entry(&file, size).map_err(failure)?)
            }
            (None, false) => None,
        };
        check_entry(&file, &first).map_err(failure)?;
        entries.insert(
            name,
            Entry {
                identity: stat_id(&first),
                kind,
                links: u64::from(first.st_nlink),
                _atime: nanos(first.st_atime, first.st_atime_nsec),
                ctime: nanos(first.st_ctime, first.st_ctime_nsec),
                birthtime: nanos(first.st_birthtime, first.st_birthtime_nsec),
                digest,
                image,
                meta: FileMetadata {
                    mode,
                    uid: first.st_uid,
                    gid: first.st_gid,
                    size,
                    mtime_unix_nanos: nanos(first.st_mtime, first.st_mtime_nsec),
                    xattrs,
                    acl: None,
                    flags: first.st_flags,
                },
            },
        );
    }

    // A mapping can change bytes without updating stat until it closes.
    // Re-read the regular files as well as confirming the entry bindings.
    for (name, entry) in &entries {
        let path = root.join(name);
        let failure = |err| Gap::new("checkpoint-manifest", &path, err);
        check_time(&path)?;
        let last = entry_stat(root_fd, name).map_err(failure)?;
        if stat_id(&last) != entry.identity
            || nanos(last.st_ctime, last.st_ctime_nsec) != entry.ctime
        {
            return Err(Gap::new(
                "checkpoint-manifest",
                &path,
                "entry changed during scan",
            ));
        }
        if let Some(digest) = entry.digest {
            let file = open_entry(root_fd, name, entry.kind).map_err(failure)?;
            check_entry(&file, &last).map_err(failure)?;
            if hash_entry(&file, entry.meta.size).map_err(failure)? != digest {
                return Err(Gap::new(
                    "checkpoint-manifest",
                    &path,
                    "entry bytes changed during scan",
                ));
            }
            check_entry(&file, &last).map_err(failure)?;
        }
    }
    check_entry(root_fd, &root_before).map_err(root_error)?;
    if stat_id(&stat(root).map_err(root_error)?) != parent {
        return Err(Gap::new("checkpoint-cwd", root, "folder identity changed"));
    }
    Ok(entries)
}

fn clone_image(
    file: &File,
    first: &libc::stat,
    stage: &Stage,
    name: &OsStr,
    path: &Path,
) -> Result<CloneImage> {
    let failed = |err| Gap::new("checkpoint-clone", path, err);
    check_entry(file, first).map_err(failed)?;
    let c_name = CString::new(name.as_bytes())
        .map_err(io::Error::other)
        .map_err(failed)?;
    // The source is pinned and the destination is a single component relative to private staging.
    if unsafe {
        fclonefileat(
            file.as_raw_fd(),
            stage.dir.as_raw_fd(),
            c_name.as_ptr(),
            CLONE_NOOWNERCOPY,
        )
    } != 0
    {
        return Err(failed(io::Error::last_os_error()));
    }
    let created = entry_stat(&stage.dir, name).map_err(failed)?;
    let clone = open_entry(&stage.dir, name, FileKind::Regular).map_err(failed)?;
    check_entry(&clone, &created).map_err(failed)?;
    if created.st_mode & libc::S_IFMT != libc::S_IFREG
        || created.st_nlink != 1
        || created.st_size != first.st_size
    {
        return Err(Gap::new(
            "checkpoint-clone",
            path,
            "invalid clone identity or size",
        ));
    }
    let digest = hash_entry(&clone, first.st_size as u64).map_err(failed)?;
    check_entry(&clone, &created).map_err(failed)?;
    Ok(CloneImage {
        file: clone,
        stat: created,
        digest,
    })
}

fn open_dir(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn open_listing(fd: &File) -> io::Result<nix::dir::Dir> {
    use nix::fcntl::OFlag;
    nix::dir::Dir::openat(
        Some(fd.as_raw_fd()),
        Path::new("."),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(io::Error::from)
}

fn empty_directory(fd: &File) -> io::Result<bool> {
    for entry in open_listing(fd)?.iter() {
        let entry = entry.map_err(io::Error::from)?;
        if entry.file_name() != c"." && entry.file_name() != c".." {
            return Ok(false);
        }
    }
    Ok(true)
}

fn open_entry(dir: &File, name: &OsStr, kind: FileKind) -> io::Result<File> {
    let flags = match kind {
        FileKind::Directory => libc::O_DIRECTORY | libc::O_NOFOLLOW,
        FileKind::Regular => libc::O_NOFOLLOW,
        FileKind::Symlink => libc::O_SYMLINK | libc::O_EVTONLY,
        _ => libc::O_NOFOLLOW | libc::O_EVTONLY,
    };
    let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
    // Nonblocking prevents a changed directory slot from hanging on a FIFO.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn entry_stat(dir: &File, name: &OsStr) -> io::Result<libc::stat> {
    nix::sys::stat::fstatat(
        Some(dir.as_raw_fd()),
        name,
        nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
    )
    .map_err(io::Error::from)
}

fn fd_stat(file: &File) -> io::Result<libc::stat> {
    nix::sys::stat::fstat(file.as_raw_fd()).map_err(io::Error::from)
}

fn check_entry(file: &File, before: &libc::stat) -> io::Result<()> {
    let now = fd_stat(file)?;
    if stat_id(&now) != stat_id(before)
        || now.st_mode != before.st_mode
        || now.st_nlink != before.st_nlink
        || now.st_size != before.st_size
        || now.st_flags != before.st_flags
        || (now.st_ctime, now.st_ctime_nsec) != (before.st_ctime, before.st_ctime_nsec)
    {
        return Err(io::Error::other("entry identity or state changed"));
    }
    Ok(())
}

fn hash_entry(file: &File, size: u64) -> io::Result<BlobHash> {
    let mut file = file;
    file.rewind()?;
    let mut digest = blake3::Hasher::new();
    let mut reader = file.take(size + 1);
    digest.update_reader(&mut reader)?;
    if reader.limit() != 1 {
        return Err(io::Error::other("entry changed length during read"));
    }
    Ok(BlobHash::from_bytes(*digest.finalize().as_bytes()))
}

type Difference<'a> = (&'a OsString, Option<&'a Entry>, Option<&'a Entry>);

fn differences<'a>(
    root: &Path,
    before: &'a Manifest,
    after: &'a Manifest,
) -> Result<Vec<Difference<'a>>> {
    let supported = |entry: &Entry| match entry.kind {
        FileKind::Regular if entry.links != 1 => Err("checkpoint-hard-link"),
        FileKind::Regular | FileKind::Directory => Ok(()),
        _ => Err("checkpoint-entry-kind"),
    };
    let mut diff = Vec::new();
    for (name, old) in before {
        let new = after.get(name);
        if new.is_none_or(|new| !old.matches_observation(new)) {
            diff.push((name, Some(old), new));
        }
    }
    for (name, new) in after {
        if !before.contains_key(name) {
            diff.push((name, None, Some(new)));
        }
    }
    let parent_gid = stat(root)
        .map_err(|err| Gap::new("checkpoint-manifest", root, err))?
        .st_gid;
    for &(name, old, new) in &diff {
        for entry in [old, new].into_iter().flatten() {
            if let Err(code) = supported(entry) {
                return Err(Gap::new(
                    code,
                    &root.join(name),
                    "unsupported entry changed",
                ));
            }
            // These flags can forbid a later replacement or make the clone
            // impossible to remove, and the ordinary executor cannot clear them safely.
            if entry.meta.flags
                & (libc::UF_IMMUTABLE | libc::UF_APPEND | libc::SF_IMMUTABLE | libc::SF_APPEND)
                != 0
            {
                return Err(Gap::new(
                    "checkpoint-entry-kind",
                    &root.join(name),
                    "immutable or append-only entry changed",
                ));
            }
        }
        if let Some(old) = old {
            if !can_restore_owner(&old.meta, parent_gid) {
                return Err(Gap::new(
                    "checkpoint-entry-kind",
                    &root.join(name),
                    "entry has ownership the executor cannot restore",
                ));
            }
            if old.meta.mode & 0o200 == 0
                && [Some(old), new].into_iter().flatten().any(|entry| {
                    entry
                        .meta
                        .xattrs
                        .keys()
                        .any(|name| shit_planner::executors::xattr::is_restorable_xattr(name))
                })
            {
                return Err(Gap::new(
                    "checkpoint-readonly-xattr",
                    &root.join(name),
                    "an entry that started read-only needs extended attributes or a resource fork restored or removed",
                ));
            }
        }
        if let (Some(old), Some(new)) = (old, new)
            && old.kind != new.kind
        {
            return Err(Gap::new(
                "checkpoint-entry-kind",
                &root.join(name),
                "entry type changed",
            ));
        }
    }
    Ok(diff)
}

fn can_restore_owner(meta: &FileMetadata, parent_gid: u32) -> bool {
    let uid = nix::unistd::geteuid();
    if uid.is_root() {
        return true;
    }
    if uid.as_raw() != meta.uid {
        return false;
    }
    // APFS inherits the containing directory's group for the restore temp file.
    if meta.gid == parent_gid || nix::unistd::getegid().as_raw() == meta.gid {
        return true;
    }
    // Ask the kernel for the required count, then supply a buffer of that size.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count <= 0 {
        return false;
    }
    let mut groups = vec![0; count as usize];
    let actual = unsafe { libc::getgroups(count, groups.as_mut_ptr()) };
    actual >= 0 && groups[..actual as usize].contains(&meta.gid)
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)
}

fn stat(path: &Path) -> io::Result<libc::stat> {
    let cpath = c_path(path)?;
    let mut stat = std::mem::MaybeUninit::uninit();
    // lstat initializes the buffer on success and never follows the leaf.
    if unsafe { libc::lstat(cpath.as_ptr(), stat.as_mut_ptr()) } == 0 {
        Ok(unsafe { stat.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

fn stat_id(stat: &libc::stat) -> InodeRef {
    InodeRef::new(u64::from(stat.st_dev as u32), stat.st_ino)
}

fn wire_id(inode: InodeRef) -> Id {
    Id {
        dev: inode.dev,
        inode: inode.inode,
    }
}

fn nanos(secs: i64, subsec: i64) -> i128 {
    i128::from(secs) * 1_000_000_000 + i128::from(subsec)
}

fn is_apfs(file: &File) -> io::Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // statfs fills f_fstypename with a NUL-terminated filesystem name.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok(unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) } == c"apfs")
}

fn xattrs(file: &File, path: &Path, total: &mut usize) -> Result<BTreeMap<String, Vec<u8>>> {
    let fd = file.as_raw_fd();
    // A null buffer asks macOS for the required byte count.
    let size = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0, 0) };
    let mut buffer = xattr_buffer(path, total, size)?;
    let count = unsafe { libc::flistxattr(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
    if count != size {
        return Err(Gap::new(
            "checkpoint-manifest",
            path,
            "xattr names changed during scan",
        ));
    }
    let mut attrs = BTreeMap::new();
    for attr in buffer.split_inclusive(|&byte| byte == 0) {
        let attr = CStr::from_bytes_with_nul(attr)
            .map_err(|err| Gap::new("checkpoint-manifest", path, err))?;
        let key = attr
            .to_str()
            .map_err(|err| Gap::new("checkpoint-manifest", path, err))?;
        let size = unsafe { libc::fgetxattr(fd, attr.as_ptr(), std::ptr::null_mut(), 0, 0, 0) };
        let mut value = xattr_buffer(path, total, size)?;
        let count = unsafe {
            libc::fgetxattr(
                fd,
                attr.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        if count != size {
            return Err(Gap::new(
                "checkpoint-manifest",
                path,
                "xattr value changed during scan",
            ));
        }
        attrs.insert(key.to_owned(), value);
    }
    Ok(attrs)
}

fn xattr_buffer(path: &Path, total: &mut usize, size: isize) -> Result<Vec<u8>> {
    let size = usize::try_from(size)
        .map_err(|_| Gap::new("checkpoint-manifest", path, io::Error::last_os_error()))?;
    *total = total.saturating_add(size);
    if *total > MAX_XATTR_BYTES {
        return Err(Gap::new(
            "checkpoint-bytes",
            path,
            "extended attribute data exceeds 8 MiB",
        ));
    }
    Ok(vec![0; size])
}

fn has_acl(file: &File) -> io::Result<bool> {
    // On macOS ENOENT from this descriptor API means no ACL is set.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let err = io::Error::last_os_error();
        return if err.kind() == io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(err)
        };
    }
    unsafe { acl_free(acl) };
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shit_planner::{
        ConflictPolicy, FileExecutor, InMemoryBlobReader, LiveStateProbe, Orchestrator, OutcomeKind,
    };

    fn scratch_tree() -> (tempfile::TempDir, PathBuf, PathBuf, InodeRef) {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap().join("root");
        let state = scratch.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&state).unwrap();
        let parent = stat_id(&stat(&root).unwrap());
        (scratch, root, state, parent)
    }

    #[test]
    fn session_close_leaves_a_pending_post_exec_barrier_in_charge() {
        let (_scratch, root, state_dir, _) = scratch_tree();
        let index = Index::open(state_dir.join("index.sqlite")).unwrap();
        let checkpoints = Checkpoints {
            roots: vec![root.clone()],
            state_dir,
            limits: Limits::default(),
            pending: Mutex::default(),
        };
        let command = CommandId {
            session: uuid::Uuid::now_v7(),
            seq: 1,
        };
        index
            .put_command_with_checkpoint(
                &CommandRecord {
                    command,
                    cmd_string: None,
                    cwd: root.clone(),
                    pid: 1,
                    shell_kind: shit_proto::ShellKind::Bash,
                    started_at: TimePoint::new(1, 1),
                    ended_at: None,
                    exit_code: None,
                    event_ids: vec![],
                },
                true,
            )
            .unwrap();
        let refusal = gap_event(command, &root, "checkpoint-deadline: late hook".into());
        index.put_event(&refusal).unwrap();

        let end = TimePoint::new(2, 2);
        checkpoints.close_session(command.session, &index, end, &[command]);
        assert_eq!(index.command_by_id(command).unwrap().ended_at, None);
        checkpoints.close_session(command.session, &index, end, &[]);
        assert_eq!(index.command_by_id(command).unwrap().ended_at, Some(end));
        let evidence = index.checked_events_for_command(command).unwrap();
        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].kind, refusal.kind);
    }

    #[test]
    fn manifest_keeps_names_that_have_no_clone() {
        let (_scratch, root, state, parent) = scratch_tree();
        let name = OsString::from("regular");
        fs::write(root.join(&name), b"original").unwrap();
        fs::write(root.join("linked"), b"linked").unwrap();
        fs::hard_link(root.join("linked"), root.join("alias")).unwrap();
        std::os::unix::fs::symlink(&name, root.join("symlink")).unwrap();
        fs::create_dir(root.join("empty")).unwrap();

        let start = Checkpoint::take(root.clone(), parent, &state, Limits::default()).unwrap();
        assert_eq!(start.before.len(), 5);
        assert_eq!(start.before[&OsString::from("linked")].links, 2);
        assert_eq!(
            start.before[&OsString::from("symlink")].kind,
            FileKind::Symlink
        );
        assert_eq!(
            start.before[&OsString::from("empty")].kind,
            FileKind::Directory
        );
        assert_eq!(
            fs::read_dir(start.stage.temp.as_ref().unwrap().path())
                .unwrap()
                .count(),
            1
        );
        fs::write(root.join(&name), b"modified").unwrap();
        assert_eq!(
            fs::read(start.stage.temp.as_ref().unwrap().path().join(name)).unwrap(),
            b"original"
        );
    }

    #[test]
    fn manifest_diff_distinguishes_replacement_removal_and_creation() {
        let (_scratch, root, state, parent) = scratch_tree();
        for name in ["from", "to"] {
            fs::write(root.join(name), name).unwrap();
        }
        let limits = Limits::default();
        let start = Checkpoint::take(root.clone(), parent, &state, limits).unwrap();
        fs::rename(root.join("from"), root.join("to")).unwrap();
        fs::write(root.join("created"), b"new").unwrap();
        let end = manifest(&root, &start.root_fd, parent, limits, &|_| Ok(()), None).unwrap();
        let diff = differences(&root, &start.before, &end).unwrap();
        let rows: Vec<_> = diff
            .iter()
            .map(|(name, old, new)| (name.to_str().unwrap(), old.is_some(), new.is_some()))
            .collect();
        assert_eq!(
            rows,
            [
                ("from", true, false),
                ("to", true, true),
                ("created", false, true)
            ]
        );
    }

    #[test]
    fn overwrite_move_and_create_fold_other_tiers_and_undo() {
        let (_scratch, root, state, parent) = scratch_tree();
        let from = root.join("from");
        let to = root.join("to");
        let created = root.join("created");
        fs::write(&from, b"from").unwrap();
        fs::write(&to, b"to").unwrap();
        let limits = Limits::default();
        let start = Checkpoint::take(root.clone(), parent, &state, limits).unwrap();
        fs::rename(&from, &to).unwrap();
        fs::write(&created, b"new").unwrap();
        let cmd = CommandId {
            session: uuid::Uuid::nil(),
            seq: 1,
        };
        let index = Index::open(state.join("index.sqlite")).unwrap();
        let blobs = BlobStore::open(state.join("blobs")).unwrap();
        let record = CommandRecord {
            command: cmd,
            cmd_string: None,
            cwd: root.clone(),
            pid: std::process::id(),
            shell_kind: shit_proto::ShellKind::Bash,
            started_at: crate::server::next_ts(),
            ended_at: Some(crate::server::next_ts()),
            exit_code: Some(0),
            event_ids: vec![],
        };
        index.put_command(&record).unwrap();
        let events = start
            .finish(cmd, Some(parent), limits, &blobs, &index)
            .unwrap();
        index.put_event_batch(&events).unwrap();

        let duplicate = |kind| CaptureEvent {
            id: EventId(0),
            command: cmd,
            ts: crate::server::next_ts(),
            partial: false,
            kind,
        };
        let live_inode = stat_id(&stat(&to).unwrap());
        index
            .put_event_batch(&[
                duplicate(Kind::TreeOp(TreeOp::Rename {
                    from: from.clone(),
                    to: to.clone(),
                    inode: live_inode,
                })),
                duplicate(Kind::TreeOp(TreeOp::Create {
                    path: to.clone(),
                    kind: FileKind::Regular,
                    mode: 0o100644,
                    inode: live_inode,
                })),
                duplicate(Kind::FileAppendPreStash {
                    inode: live_inode,
                    path: to.clone(),
                    pre_size: 1,
                }),
            ])
            .unwrap();

        let events = index.checked_events_for_command(cmd).unwrap();
        let probe = LiveStateProbe::new();
        let plan = shit_planner::plan(record, &events, &probe, &index);
        assert_eq!(plan.nodes.len(), 5, "{plan:?}");
        let mut reader = InMemoryBlobReader::new();
        for event in events {
            if let Kind::FilePreImage { blob, .. } = event.kind {
                reader.insert(blob, blobs.get(blob).unwrap());
            }
        }
        let executor = FileExecutor::new(&reader);
        let report = Orchestrator::new(&executor, &probe).run(&plan, false, ConflictPolicy::Abort);
        assert_eq!(report.records.len(), 5, "{report:?}");
        assert!(
            report
                .records
                .iter()
                .all(|entry| entry.outcome_kind == OutcomeKind::Applied),
            "{report:?}"
        );
        assert_eq!(fs::read(&from).unwrap(), b"from");
        assert_eq!(fs::read(&to).unwrap(), b"to");
        assert!(!created.exists());
    }
}
