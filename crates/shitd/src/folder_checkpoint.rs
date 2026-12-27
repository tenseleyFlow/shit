// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString, OsString};
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use shit_planner::events::{
    COMMAND_CAPTURE_GAP, CaptureEvent, CaptureEventKind as Kind, CommandId, EventId, EvidencePath,
    TreeOp,
};
use shit_planner::{FileKind, FileMetadata, FilePreImageSource, InodeRef};
use shit_proto::entry_evidence::{BoundaryPhase, Fact, Id, Identity, State};
use shit_store::{BlobStore, Index};

use crate::config::ResolvedConfig;

unsafe extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    fn acl_get_link_np(path: *const libc::c_char, kind: libc::c_int) -> *mut libc::c_void;
    fn acl_to_text(acl: *mut libc::c_void, len: *mut libc::ssize_t) -> *mut libc::c_char;
    fn acl_free(object: *mut libc::c_void) -> libc::c_int;
}

const CLONE_NOFOLLOW: u32 = 1;
const CLONE_NOOWNERCOPY: u32 = 2;
const CLONE_NOFOLLOW_ANY: u32 = 8;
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
        command: CommandId,
        cwd: &Path,
        expected: InodeRef,
        index: &Index,
    ) -> Option<bool> {
        if self.roots.is_empty() {
            return None;
        }
        let physical = fs::canonicalize(cwd);
        let root = physical.as_deref().unwrap_or(cwd);
        let opt_in = self
            .roots
            .iter()
            .filter(|opted| root.starts_with(opted))
            .max_by_key(|opted| opted.components().count())?;
        let checkpoint = if root == opt_in {
            match physical {
                Ok(root) => Checkpoint::take(root, expected, &self.state_dir, self.limits),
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
                Some(true)
            }
            Err(gap) => {
                record_gap(index, command, gap);
                Some(false)
            }
        }
    }

    pub fn finish(
        &self,
        command: CommandId,
        cwd: Option<InodeRef>,
        ready: bool,
        index: &Index,
        blobs: &BlobStore,
    ) {
        let Some(checkpoint) = self.pending.lock().unwrap().remove(&command) else {
            return;
        };
        let result = if !ready {
            Err(Gap::new(
                "checkpoint-deadline",
                &checkpoint.root,
                "the hook did not observe checkpoint readiness",
            ))
        } else {
            checkpoint
                .finish(command, cwd, self.limits, blobs, index)
                .and_then(|events| {
                    index
                        .put_event_batch(&events)
                        .map(|_| ())
                        .map_err(|err| Gap::new("checkpoint-journal", &checkpoint.root, err))
                })
        };
        if let Err(gap) = result {
            record_gap(index, command, gap);
        }
    }

    pub fn forget_session(&self, session: uuid::Uuid) {
        self.pending
            .lock()
            .unwrap()
            .retain(|command, _| command.session != session);
    }
}

fn record_gap(index: &Index, command: CommandId, gap: Gap) {
    if let Err(err) = crate::helper_link::journal_refusal(
        index,
        command,
        None,
        COMMAND_CAPTURE_GAP,
        format!("{}: {}", gap.code, gap.detail),
    ) {
        tracing::error!(%command, %err, "could not record folder checkpoint gap");
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    identity: InodeRef,
    kind: FileKind,
    links: u64,
    _atime: i128,
    ctime: i128,
    birthtime: i128,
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

struct Checkpoint {
    root: PathBuf,
    parent: InodeRef,
    stage: tempfile::TempDir,
    before: Manifest,
}

impl Checkpoint {
    fn take(root: PathBuf, parent: InodeRef, state_dir: &Path, limits: Limits) -> Result<Self> {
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
        if !is_apfs(&root).map_err(|err| Gap::new("checkpoint-volume", &root, err))?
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
        let stage = tempfile::Builder::new()
            .prefix("folder-checkpoint-")
            .tempdir_in(staging_root)
            .map_err(|err| Gap::new("checkpoint-clone", &root, err))?;
        let check_time = |path: &Path| {
            if started.elapsed() >= Duration::from_millis(limits.deadline_ms) {
                Err(Gap::new(
                    "checkpoint-deadline",
                    path,
                    format_args!("{} ms elapsed", limits.deadline_ms),
                ))
            } else {
                Ok(())
            }
        };
        let before = manifest(&root, parent, limits, &check_time, Some(stage.path()))?;
        check_time(&root)?;
        tracing::debug!(
            entries = before.len(),
            elapsed_us = started.elapsed().as_micros(),
            "folder checkpoint ready"
        );
        Ok(Self {
            root,
            parent,
            stage,
            before,
        })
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
        let after = manifest(&self.root, self.parent, limits, &|_| Ok(()), None)?;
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
        for (name, old, new) in diff {
            let path = self.root.join(name);
            let end_hash = match new.filter(|entry| entry.kind == FileKind::Regular) {
                Some(_) => Some(
                    shit_planner::probe_live::hash_file(&path)
                        .map_err(|err| Gap::new("checkpoint-manifest", &path, err))?,
                ),
                None => None,
            };
            if let Some(new) = new {
                end_ctimes.push((EvidencePath(path.clone()), new.ctime));
                let rechecked =
                    stat(&path).map_err(|err| Gap::new("checkpoint-manifest", &path, err))?;
                if stat_id(&rechecked) != new.identity
                    || nanos(rechecked.st_ctime, rechecked.st_ctime_nsec) != new.ctime
                {
                    return Err(Gap::new(
                        "checkpoint-manifest",
                        &path,
                        "entry changed during the end scan",
                    ));
                }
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
                        let clone = File::open(self.stage.path().join(name))
                            .map_err(|err| Gap::new("checkpoint-clone", &path, err))?;
                        let (blob, stat) = blobs
                            .put_stream(clone, Some(old.meta.size))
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
        }));
        Ok(records)
    }
}

fn manifest(
    root: &Path,
    parent: InodeRef,
    limits: Limits,
    check_time: &impl Fn(&Path) -> Result<()>,
    stage: Option<&Path>,
) -> Result<Manifest> {
    let failed = |err: io::Error| Gap::new("checkpoint-manifest", root, err);
    let root_before = stat(root).map_err(failed)?;
    if stat_id(&root_before) != parent || root_before.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(Gap::new("checkpoint-cwd", root, "folder identity changed"));
    }
    let mut entries = Manifest::new();
    let mut bytes = 0u64;
    let mut xattr_bytes = 0usize;
    for child in fs::read_dir(root).map_err(failed)? {
        check_time(root)?;
        if entries.len() == limits.entries {
            return Err(Gap::new(
                "checkpoint-entries",
                root,
                format_args!("more than {} entries", limits.entries),
            ));
        }
        let child = child.map_err(failed)?;
        let path = child.path();
        let first = stat(&path).map_err(failed)?;
        if stat_id(&first).dev != parent.dev {
            return Err(Gap::new(
                "checkpoint-volume",
                &path,
                "entry is on another volume",
            ));
        }
        let mode = u32::from(first.st_mode);
        let Some(kind) = FileKind::from_mode(mode) else {
            return Err(Gap::new(
                "checkpoint-entry-kind",
                &path,
                "unknown file type",
            ));
        };
        if kind == FileKind::Directory
            && fs::read_dir(&path)
                .map_err(failed)?
                .next()
                .transpose()
                .map_err(failed)?
                .is_some()
        {
            return Err(Gap::new(
                "checkpoint-subdirectory",
                &path,
                "subdirectory has contents",
            ));
        }
        let size = first.st_size.max(0) as u64;
        if kind == FileKind::Regular && first.st_nlink == 1 {
            bytes = bytes.saturating_add(size);
            if bytes > limits.bytes {
                return Err(Gap::new(
                    "checkpoint-bytes",
                    &path,
                    format_args!("more than {} logical bytes", limits.bytes),
                ));
            }
        }
        if let Some(stage) = stage
            && kind == FileKind::Regular
            && first.st_nlink == 1
        {
            let dest = stage.join(child.file_name());
            let from = c_path(&path).map_err(failed)?;
            let to = c_path(&dest).map_err(failed)?;
            // Both C strings live across the no-follow, same-volume clone.
            if unsafe {
                clonefile(
                    from.as_ptr(),
                    to.as_ptr(),
                    CLONE_NOFOLLOW | CLONE_NOOWNERCOPY | CLONE_NOFOLLOW_ANY,
                )
            } != 0
            {
                return Err(Gap::new(
                    "checkpoint-clone",
                    &path,
                    io::Error::last_os_error(),
                ));
            }
        }
        let xattrs = xattrs(&path, &mut xattr_bytes)?;
        let acl = if matches!(kind, FileKind::Regular | FileKind::Directory) {
            read_acl(&path).map_err(|err| Gap::new("checkpoint-manifest", &path, err))?
        } else {
            None
        };
        let entry = Entry {
            identity: stat_id(&first),
            kind,
            links: u64::from(first.st_nlink),
            _atime: nanos(first.st_atime, first.st_atime_nsec),
            ctime: nanos(first.st_ctime, first.st_ctime_nsec),
            birthtime: nanos(first.st_birthtime, first.st_birthtime_nsec),
            meta: FileMetadata {
                mode,
                uid: first.st_uid,
                gid: first.st_gid,
                size,
                mtime_unix_nanos: nanos(first.st_mtime, first.st_mtime_nsec),
                xattrs,
                acl,
                flags: first.st_flags,
            },
        };
        entries.insert(child.file_name(), entry);
    }
    // An early entry can change while a later entry is cloned.
    for (name, entry) in &entries {
        let path = root.join(name);
        check_time(&path)?;
        let last = stat(&path).map_err(failed)?;
        if stat_id(&last) != entry.identity
            || nanos(last.st_ctime, last.st_ctime_nsec) != entry.ctime
        {
            return Err(Gap::new(
                "checkpoint-manifest",
                &path,
                "entry changed during scan",
            ));
        }
    }
    let root_after = stat(root).map_err(failed)?;
    if stat_id(&root_after) != parent
        || nanos(root_before.st_ctime, root_before.st_ctime_nsec)
            != nanos(root_after.st_ctime, root_after.st_ctime_nsec)
    {
        return Err(Gap::new(
            "checkpoint-manifest",
            root,
            "folder changed during scan",
        ));
    }
    Ok(entries)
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
        if let Some(old) = old
            && (old.meta.acl.is_some() || !can_restore_owner(&old.meta, parent_gid))
        {
            return Err(Gap::new(
                "checkpoint-entry-kind",
                &root.join(name),
                "entry has metadata the executor cannot restore",
            ));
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

fn is_apfs(path: &Path) -> io::Result<bool> {
    let cpath = c_path(path)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // statfs fills f_fstypename with a NUL-terminated filesystem name.
    if unsafe { libc::statfs(cpath.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok(unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) } == c"apfs")
}

fn xattrs(path: &Path, total: &mut usize) -> Result<BTreeMap<String, Vec<u8>>> {
    let failure = |err| Gap::new("checkpoint-manifest", path, err);
    let name = c_path(path).map_err(failure)?;
    let flags = libc::XATTR_NOFOLLOW;
    // A null buffer asks macOS for the required byte count.
    let size = unsafe { libc::listxattr(name.as_ptr(), std::ptr::null_mut(), 0, flags) };
    let mut buffer = xattr_buffer(path, total, size)?;
    let count = unsafe {
        libc::listxattr(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            flags,
        )
    };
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
        let size = unsafe {
            libc::getxattr(
                name.as_ptr(),
                attr.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                flags,
            )
        };
        let mut value = xattr_buffer(path, total, size)?;
        let count = unsafe {
            libc::getxattr(
                name.as_ptr(),
                attr.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
                0,
                flags,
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

fn read_acl(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let path = c_path(path)?;
    // macOS returns an allocated ACL or ENOENT when no ACL is set.
    let acl = unsafe { acl_get_link_np(path.as_ptr(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let err = io::Error::last_os_error();
        return if err.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(err)
        };
    }
    let text = unsafe { acl_to_text(acl, std::ptr::null_mut()) };
    let result = if text.is_null() {
        Err(io::Error::last_os_error())
    } else {
        let bytes = unsafe { CStr::from_ptr(text) }.to_bytes().to_vec();
        unsafe { acl_free(text.cast()) };
        Ok(Some(bytes))
    };
    unsafe { acl_free(acl) };
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use shit_planner::events::CommandRecord;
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
        assert_eq!(fs::read_dir(start.stage.path()).unwrap().count(), 1);
        fs::write(root.join(&name), b"modified").unwrap();
        assert_eq!(
            fs::read(start.stage.path().join(name)).unwrap(),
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
        let end = manifest(&root, parent, limits, &|_| Ok(()), None).unwrap();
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
