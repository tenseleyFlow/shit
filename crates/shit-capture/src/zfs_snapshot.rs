// SPDX-License-Identifier: AGPL-3.0-or-later

//! B6 - per-command ZFS snapshots as the pre-image source.
//!
//! On BSD the kqueue tier hears about a write after it happened, so a
//! pre-image read at event time can be post-write bytes. When the
//! command's cwd is on a ZFS dataset the user may snapshot (delegated
//! `zfs allow snapshot,destroy,mount`, or root), the daemon takes a
//! snapshot at PreExec, before the command runs, and reads pre-images
//! from it instead. Everywhere else capture keeps the read-time path.
//!
//! Snapshots are named `shitd-<owner>-<session>-<seq>`. `owner` is a
//! random id kept in the daemon's state dir. The daemon records the
//! dataset and GUID it created before using or releasing a snapshot.
//! The daemon keeps a snapshot while its
//! command is in the journal, and declines new snapshots at the cap.
//! At start and after every prune it destroys unused snapshots
//! ([`SnapshotManager::reconcile`]).
//! Reconciliation leaves snapshots with missing identity records alone.
//!
//! The `zfs(8)` calls go through [`ZfsOps`] so the policy is tested on
//! every platform. [`SystemZfs`] shells out to `/sbin/zfs`; where that
//! does not exist every call fails and capture stays read-time.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use shit_planner::BlobHash;
use shit_planner::events::CommandId;
use uuid::Uuid;

/// Prefix of every snapshot the daemon takes.
pub const SNAPSHOT_PREFIX: &str = "shitd-";

/// Default cap on live snapshots per daemon.
pub const DEFAULT_SNAPSHOT_CAP: usize = 64;

/// How long a dataset the daemon could not snapshot stays on read-time
/// capture before the daemon tries again (the user may delegate the
/// permission meanwhile).
const DENIED_RETRY: Duration = Duration::from_secs(60);

/// A ZFS dataset and where it is mounted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    pub name: String,
    pub mountpoint: PathBuf,
}

/// One snapshot, as `zfs list` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotId {
    pub dataset: String,
    /// The part after `@`.
    pub name: String,
}

impl std::fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.dataset, self.name)
    }
}

/// The `zfs(8)` operations the manager needs.
pub trait ZfsOps {
    /// Whether the snapshot root is a real ZFS mount.
    fn verify_snapshot_mount(&self) -> bool {
        false
    }
    /// The mounted dataset that holds `path`, or `None` when `path` is
    /// not on ZFS.
    fn dataset_for(&self, path: &Path) -> Result<Option<Dataset>, String>;
    /// The mountpoint of `dataset`, `None` when it has none.
    fn mountpoint(&self, dataset: &str) -> Result<Option<PathBuf>, String>;
    fn snapshot(&self, id: &SnapshotId) -> Result<(), String>;
    fn destroy(&self, id: &SnapshotId) -> Result<(), String>;
    fn guid(&self, id: &SnapshotId) -> Result<u64, String>;
    /// Every named snapshot and its ZFS GUID.
    fn list(&self) -> Result<Vec<(SnapshotId, u64)>, String>;
}

/// `zfs(8)` at its base-system path; absent off the BSDs.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemZfs;

const ZFS_BIN: &str = "/sbin/zfs";

fn zfs(args: &[&std::ffi::OsStr]) -> Result<String, String> {
    if !Path::new(ZFS_BIN).exists() {
        return Err(format!("{ZFS_BIN} is not installed"));
    }
    let out = std::process::Command::new(ZFS_BIN)
        .args(args)
        .output()
        .map_err(|e| format!("{ZFS_BIN}: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn mountpoint_value(s: &str) -> Option<PathBuf> {
    let s = s.trim();
    (s.starts_with('/')).then(|| PathBuf::from(s))
}

impl ZfsOps for SystemZfs {
    fn verify_snapshot_mount(&self) -> bool {
        cfg!(target_os = "freebsd")
    }

    fn dataset_for(&self, path: &Path) -> Result<Option<Dataset>, String> {
        let out = match zfs(&[
            "list".as_ref(),
            "-H".as_ref(),
            "-o".as_ref(),
            "name,mountpoint,mounted".as_ref(),
            path.as_os_str(),
        ]) {
            Ok(out) => out,
            // `zfs list <path>` fails for a path on another filesystem.
            Err(e) if e.contains("not a ZFS filesystem") => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(line) = out.lines().next() else {
            return Ok(None);
        };
        let mut cols = line.split('\t');
        let (Some(name), Some(mp), Some(mounted)) = (cols.next(), cols.next(), cols.next()) else {
            return Err(format!("unexpected zfs list output: {line:?}"));
        };
        if mounted.trim() != "yes" {
            return Ok(None);
        }
        Ok(mountpoint_value(mp).map(|mountpoint| Dataset {
            name: name.to_string(),
            mountpoint,
        }))
    }

    fn mountpoint(&self, dataset: &str) -> Result<Option<PathBuf>, String> {
        let out = zfs(&[
            "get".as_ref(),
            "-H".as_ref(),
            "-o".as_ref(),
            "value".as_ref(),
            "mountpoint".as_ref(),
            dataset.as_ref(),
        ])?;
        Ok(mountpoint_value(&out))
    }

    fn snapshot(&self, id: &SnapshotId) -> Result<(), String> {
        let full = id.to_string();
        zfs(&["snapshot".as_ref(), full.as_ref()]).map(|_| ())
    }

    fn destroy(&self, id: &SnapshotId) -> Result<(), String> {
        let full = id.to_string();
        zfs(&["destroy".as_ref(), full.as_ref()]).map(|_| ())
    }

    fn guid(&self, id: &SnapshotId) -> Result<u64, String> {
        let full = id.to_string();
        let out = zfs(&[
            "get".as_ref(),
            "-Hp".as_ref(),
            "-o".as_ref(),
            "value".as_ref(),
            "guid".as_ref(),
            full.as_ref(),
        ])?;
        out.trim()
            .parse()
            .map_err(|e| format!("invalid ZFS GUID for {id}: {e}"))
    }

    fn list(&self) -> Result<Vec<(SnapshotId, u64)>, String> {
        let out = zfs(&[
            "list".as_ref(),
            "-Hp".as_ref(),
            "-t".as_ref(),
            "snapshot".as_ref(),
            "-o".as_ref(),
            "name,guid".as_ref(),
        ])?;
        Ok(out
            .lines()
            .filter_map(|line| {
                let (full, guid) = line.split_once('\t')?;
                let (dataset, name) = full.split_once('@')?;
                if !name.starts_with(SNAPSHOT_PREFIX) {
                    return None;
                }
                Some((
                    SnapshotId {
                        dataset: dataset.into(),
                        name: name.into(),
                    },
                    guid.parse().ok()?,
                ))
            })
            .collect())
    }
}

/// The snapshot name for `command`, owned by `owner`.
pub fn snapshot_name(owner: &str, command: CommandId) -> String {
    format!(
        "{SNAPSHOT_PREFIX}{owner}-{}-{}",
        command.session.simple(),
        command.seq
    )
}

/// Parse a name [`snapshot_name`] made back into its owner and command.
pub fn parse_snapshot_name(name: &str) -> Option<(&str, CommandId)> {
    let rest = name.strip_prefix(SNAPSHOT_PREFIX)?;
    let mut parts = rest.splitn(3, '-');
    let owner = parts.next()?;
    let session = parts.next()?;
    let seq = parts.next()?;
    if !is_owner_id(owner) || session.len() != 32 {
        return None;
    }
    let session = Uuid::try_parse(session).ok()?;
    let seq = seq.parse().ok()?;
    Some((owner, CommandId { session, seq }))
}

fn is_owner_id(s: &str) -> bool {
    s.len() == 8
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Read the owner id kept in `state_dir`, or make one.
pub fn load_owner_id(state_dir: &Path) -> std::io::Result<String> {
    let path = state_dir.join("zfs-snapshot-owner");
    match std::fs::read_to_string(&path) {
        Ok(s) if is_owner_id(s.trim()) => return Ok(s.trim().to_string()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let simple = Uuid::now_v7().simple().to_string();
    let id = simple[simple.len() - 8..].to_string();
    std::fs::write(&path, format!("{id}\n"))?;
    Ok(id)
}

/// A snapshot taken for one command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    pub id: SnapshotId,
    pub mountpoint: PathBuf,
    /// `st_dev` of files on the dataset.
    pub dev: u64,
    /// Authenticate the root mount before reading from it.
    pub verify_mount: bool,
}

impl Taken {
    fn root(&self) -> PathBuf {
        self.mountpoint.join(".zfs/snapshot").join(&self.id.name)
    }

    /// Where the snapshot holds the file now at `live`, or `None` when
    /// `live` is not under the dataset's mountpoint.
    pub fn path_in_snapshot(&self, live: &Path) -> Option<PathBuf> {
        let rel = live.strip_prefix(&self.mountpoint).ok()?;
        if rel.components().any(|c| !matches!(c, Component::Normal(_)))
            || !matches!(
                Path::new(&self.id.name).components().next(),
                Some(Component::Normal(name)) if name == self.id.name.as_str()
            )
        {
            return None;
        }
        Some(self.root().join(rel))
    }
}

/// Where a command's pre-images come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreImageSource {
    Snapshot(Taken),
    /// Read at event time, and why.
    ReadTime(String),
}

/// Takes, tracks and releases the daemon's snapshots.
pub struct SnapshotManager<Z: ZfsOps = SystemZfs> {
    zfs: Z,
    owner: String,
    identities: PathBuf,
    cap: usize,
    /// Datasets the last snapshot attempt failed on, with the reason.
    denied: Mutex<HashMap<String, (Instant, String)>>,
    permissions_checked: Mutex<HashMap<String, Instant>>,
    /// Serializes creation and destruction, including the cap check.
    active: Mutex<HashSet<CommandId>>,
    taken: Mutex<HashMap<CommandId, Taken>>,
}

impl<Z: ZfsOps> SnapshotManager<Z> {
    pub fn new(zfs: Z, owner: String, cap: usize, state_dir: &Path) -> Self {
        Self {
            zfs,
            owner,
            identities: state_dir.join("zfs-snapshot-identities"),
            cap: cap.max(1),
            denied: Mutex::new(HashMap::new()),
            permissions_checked: Mutex::new(HashMap::new()),
            active: Mutex::new(HashSet::new()),
            taken: Mutex::new(HashMap::new()),
        }
    }

    fn persist_identity(&self, id: &SnapshotId, guid: u64) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.identities)?;
        let mut record = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.identities.join(&id.name))?;
        writeln!(record, "{}\t{guid}", id.dataset)?;
        record.sync_all()?;
        std::fs::File::open(&self.identities)?.sync_all()
    }

    fn identity(&self, name: String) -> Option<(SnapshotId, u64)> {
        let record = std::fs::read_to_string(self.identities.join(&name)).ok()?;
        let (dataset, guid) = record.strip_suffix('\n')?.split_once('\t')?;
        Some((
            SnapshotId {
                dataset: dataset.into(),
                name,
            },
            guid.parse().ok()?,
        ))
    }

    /// Snapshot the dataset holding `cwd` for `command`, before it runs.
    /// Declines new snapshots once the cap is reached.
    pub fn take(&self, command: CommandId, cwd: &Path) -> PreImageSource {
        use std::os::unix::fs::MetadataExt;
        let dataset = match self.zfs.dataset_for(cwd) {
            Ok(Some(d)) => d,
            Ok(None) => {
                return PreImageSource::ReadTime(format!("{} is not on ZFS", cwd.display()));
            }
            Err(e) => return PreImageSource::ReadTime(format!("zfs list failed: {e}")),
        };
        if let Some((at, why)) = self.denied.lock().unwrap().get(&dataset.name)
            && at.elapsed() < DENIED_RETRY
        {
            return PreImageSource::ReadTime(why.clone());
        }
        let mountpoint = match dataset.mountpoint.canonicalize() {
            Ok(path) => path,
            Err(e) => {
                return PreImageSource::ReadTime(format!(
                    "cannot stat {}: {e}",
                    dataset.mountpoint.display()
                ));
            }
        };
        let dev = match (std::fs::metadata(&mountpoint), std::fs::metadata(cwd)) {
            (Ok(mount), Ok(root)) if cwd.starts_with(&mountpoint) && mount.dev() == root.dev() => {
                mount.dev()
            }
            _ => {
                return PreImageSource::ReadTime(format!(
                    "{} cannot be mapped to dataset {} at {}",
                    cwd.display(),
                    dataset.name,
                    mountpoint.display()
                ));
            }
        };
        let id = SnapshotId {
            dataset: dataset.name.clone(),
            name: snapshot_name(&self.owner, command),
        };
        let mut active = self.active.lock().unwrap();
        if self.identities.join(&id.name).exists() {
            return PreImageSource::ReadTime(format!(
                "zfs snapshot identity already recorded for {id}"
            ));
        }
        match self.ours() {
            Ok(ours) if ours.len() < self.cap => {}
            Ok(_) => {
                return PreImageSource::ReadTime(format!(
                    "zfs snapshot cap ({}) reached",
                    self.cap
                ));
            }
            Err(e) => return PreImageSource::ReadTime(format!("cannot count zfs snapshots: {e}")),
        }
        {
            let mut checked = self.permissions_checked.lock().unwrap();
            if checked
                .get(&dataset.name)
                .is_none_or(|at| at.elapsed() >= DENIED_RETRY)
            {
                if let Err(why) = probe_permissions(&self.zfs, &dataset.name) {
                    self.denied
                        .lock()
                        .unwrap()
                        .insert(dataset.name, (Instant::now(), why.clone()));
                    return PreImageSource::ReadTime(why);
                }
                checked.insert(dataset.name.clone(), Instant::now());
            }
        }
        if let Err(e) = self.zfs.snapshot(&id) {
            let why = format!("cannot snapshot {}: {e}", dataset.name);
            self.denied
                .lock()
                .unwrap()
                .insert(dataset.name, (Instant::now(), why.clone()));
            return PreImageSource::ReadTime(why);
        }
        let registered = self
            .zfs
            .guid(&id)
            .and_then(|guid| self.persist_identity(&id, guid).map_err(|e| e.to_string()));
        if let Err(e) = registered {
            let why = format!("cannot record created zfs snapshot {id}: {e}");
            tracing::warn!(%why);
            self.denied
                .lock()
                .unwrap()
                .insert(dataset.name, (Instant::now(), why.clone()));
            return PreImageSource::ReadTime(why);
        }
        self.denied.lock().unwrap().remove(&dataset.name);
        let taken = Taken {
            id,
            mountpoint,
            dev,
            verify_mount: self.zfs.verify_snapshot_mount(),
        };
        self.taken.lock().unwrap().insert(command, taken.clone());
        active.insert(command);
        PreImageSource::Snapshot(taken)
    }

    /// The close barrier finished. The journal now decides retention.
    pub fn finish(&self, command: CommandId) {
        self.active.lock().unwrap().remove(&command);
    }

    /// The snapshot taken for `command`, if it is still live. After a
    /// restart the daemon resolves its persisted identity.
    pub fn snapshot_for(&self, command: CommandId) -> Option<Taken> {
        let (id, guid) = self.identity(snapshot_name(&self.owner, command))?;
        if self.zfs.guid(&id).ok()? != guid {
            return None;
        }
        if let Some(t) = self.taken.lock().unwrap().get(&command) {
            return Some(t.clone());
        }
        let mountpoint = self
            .zfs
            .mountpoint(&id.dataset)
            .ok()??
            .canonicalize()
            .ok()?;
        let dev = std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(&mountpoint).ok()?);
        let taken = Taken {
            id,
            mountpoint,
            dev,
            verify_mount: self.zfs.verify_snapshot_mount(),
        };
        self.taken.lock().unwrap().insert(command, taken.clone());
        Some(taken)
    }

    fn ours(&self) -> Result<Vec<(SnapshotId, u64, CommandId)>, String> {
        Ok(self
            .zfs
            .list()?
            .into_iter()
            .filter_map(|(id, guid)| {
                let (owner, command) = parse_snapshot_name(&id.name)?;
                let (registered, recorded_guid) = self.identity(id.name.clone())?;
                (owner == self.owner && id == registered && guid == recorded_guid)
                    .then_some((id, guid, command))
            })
            .collect())
    }

    fn release(&self, id: &SnapshotId, guid: u64, command: CommandId) -> bool {
        if self.zfs.guid(id).ok() != Some(guid) {
            return false;
        }
        match self.zfs.destroy(id) {
            Ok(()) => {
                self.taken.lock().unwrap().remove(&command);
                if let Err(e) = std::fs::remove_file(self.identities.join(&id.name)) {
                    tracing::warn!(snapshot = %id, err = %e, "could not remove released zfs snapshot identity");
                }
                tracing::info!(snapshot = %id, "released zfs snapshot");
                true
            }
            Err(e) => {
                tracing::warn!(snapshot = %id, err = %e, "zfs snapshot destroy failed");
                false
            }
        }
    }

    /// Destroy every snapshot of this daemon whose command `keep` says
    /// is gone and is no longer capturing. Returns how many were destroyed.
    pub fn reconcile(
        &self,
        keep: impl Fn(CommandId) -> Result<bool, String>,
    ) -> Result<usize, String> {
        let active = self.active.lock().unwrap();
        let mut pruned = Vec::new();
        for (id, guid, command) in self.ours()? {
            if !active.contains(&command) && !keep(command)? {
                pruned.push((id, guid, command));
            }
        }
        let gone = pruned
            .iter()
            .filter(|(id, guid, command)| self.release(id, *guid, *command))
            .count();
        Ok(gone)
    }
}

/// Why a snapshot pre-image could not be used.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotReadError {
    #[error("{0} is not under the snapshot's dataset")]
    OffDataset(PathBuf),
    #[error("{path}: {err}")]
    Io { path: PathBuf, err: std::io::Error },
    #[error("{0} crosses a mount outside the expected ZFS snapshot")]
    MountTransition(PathBuf),
    #[error("{0} in the snapshot is not a regular file")]
    NotRegular(PathBuf),
    #[error("{path} in the snapshot is inode {found}, not the event's inode {expected}")]
    OtherInode {
        path: PathBuf,
        found: u64,
        expected: u64,
    },
    #[error("{path} in the snapshot hashes to {found}, not {expected}")]
    Hash {
        path: PathBuf,
        found: BlobHash,
        expected: BlobHash,
    },
}

/// A file's state in a snapshot, opened.
#[derive(Debug)]
pub struct SnapshotFile {
    pub path: PathBuf,
    pub file: std::fs::File,
    pub meta: std::fs::Metadata,
}

fn open_components(
    root: &std::fs::File,
    path: &Path,
    directory: bool,
    dev: Option<u64>,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let mut file = root.try_clone()?;
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid snapshot path component",
            ));
        };
        let name = std::ffi::CString::new(name.as_bytes())?;
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        if directory || components.peek().is_some() {
            flags |= libc::O_DIRECTORY;
        }
        // SAFETY: file is open and name is NUL-terminated. A successful
        // openat without O_CREAT returns a fresh owned fd.
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        file = unsafe { std::fs::File::from_raw_fd(fd) };
        if let Some(dev) = dev
            && file.metadata()?.dev() != dev
        {
            return Err(std::io::Error::from_raw_os_error(libc::EXDEV));
        }
    }
    Ok(file)
}

#[cfg(target_os = "freebsd")]
fn is_snapshot_mount(root: &std::fs::File, id: &SnapshotId) -> std::io::Result<bool> {
    use std::ffi::CStr;
    use std::os::fd::AsRawFd;
    // SAFETY: the fd is open and stats points at writable storage.
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(root.as_raw_fd(), &mut stats) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fstatfs supplies NUL-terminated filesystem type and source.
    let kind = unsafe { CStr::from_ptr(stats.f_fstypename.as_ptr()) };
    let from = unsafe { CStr::from_ptr(stats.f_mntfromname.as_ptr()) };
    Ok(kind == c"zfs" && from.to_bytes() == id.to_string().as_bytes())
}

/// Open the snapshot's copy of the file at `live`. When `inode` is
/// given, the snapshot's file must be that inode: ZFS keeps object
/// numbers in a snapshot, so a different number means `live` names a
/// different file than it did when the snapshot was taken.
pub fn open_in_snapshot(
    taken: &Taken,
    live: &Path,
    inode: Option<u64>,
) -> Result<SnapshotFile, SnapshotReadError> {
    use std::os::unix::fs::MetadataExt;
    let path = taken
        .path_in_snapshot(live)
        .ok_or_else(|| SnapshotReadError::OffDataset(live.to_path_buf()))?;
    let io = |err| SnapshotReadError::Io {
        path: path.clone(),
        err,
    };
    let root_path = taken.root();
    let from_slash = root_path
        .strip_prefix("/")
        .map_err(|_| SnapshotReadError::OffDataset(live.to_path_buf()))?;
    let slash = std::fs::File::open("/").map_err(io)?;
    let root = open_components(&slash, from_slash, true, None).map_err(io)?;
    #[cfg(target_os = "freebsd")]
    if taken.verify_mount && !is_snapshot_mount(&root, &taken.id).unwrap_or(false) {
        return Err(SnapshotReadError::MountTransition(root_path));
    }
    let dev = root.metadata().map_err(io)?.dev();
    let rel = live
        .strip_prefix(&taken.mountpoint)
        .expect("validated dataset path");
    let file = open_components(&root, rel, false, Some(dev)).map_err(|err| {
        if err.raw_os_error() == Some(libc::EXDEV) {
            SnapshotReadError::MountTransition(path.clone())
        } else {
            io(err)
        }
    })?;
    let meta = file.metadata().map_err(io)?;
    if !meta.file_type().is_file() {
        return Err(SnapshotReadError::NotRegular(path));
    }
    if let Some(expected) = inode
        && meta.ino() != expected
    {
        return Err(SnapshotReadError::OtherInode {
            path,
            found: meta.ino(),
            expected,
        });
    }
    Ok(SnapshotFile { path, file, meta })
}

/// blake3 of everything `r` yields, and its length.
pub fn hash_stream(mut r: impl Read) -> std::io::Result<(BlobHash, u64)> {
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut len = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..n]);
        len += n as u64;
    }
    Ok((BlobHash::from_bytes(*h.finalize().as_bytes()), len))
}

/// Copy the snapshot's copy of `live` to `out`, checking that it still
/// hashes to `expected` (undo's read of a pre-image kept only in the
/// snapshot). Bytes reach `out` before the check completes; the caller
/// discards `out` on error.
pub fn copy_checked(
    taken: &Taken,
    live: &Path,
    expected: BlobHash,
    out: &mut dyn std::io::Write,
) -> Result<(), SnapshotReadError> {
    let f = open_in_snapshot(taken, live, None)?;
    let path = f.path.clone();
    let io = |err| SnapshotReadError::Io {
        path: path.clone(),
        err,
    };
    let mut reader = std::io::BufReader::with_capacity(256 * 1024, f.file);
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io(e)),
        };
        h.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(io)?;
    }
    let found = BlobHash::from_bytes(*h.finalize().as_bytes());
    if found != expected {
        return Err(SnapshotReadError::Hash {
            path,
            found,
            expected,
        });
    }
    Ok(())
}

/// Test both permissions with a real snapshot. A stable name bounds
/// failed destroy probes to one snapshot per uid and dataset.
fn probe_permissions(zfs: &impl ZfsOps, dataset: &str) -> Result<(), String> {
    // SAFETY: geteuid takes no arguments and has no side effects.
    let uid = unsafe { libc::geteuid() };
    let id = SnapshotId {
        dataset: dataset.to_string(),
        name: format!("{SNAPSHOT_PREFIX}doctor-{uid}"),
    };
    zfs.snapshot(&id).map_err(|e| format!(
        "cannot create permission probe {id}: {e} (delegate with `zfs allow -u <user> snapshot,destroy,mount {dataset}`)"
    ))?;
    zfs.destroy(&id)
        .map_err(|e| format!("cannot destroy permission probe {id}, which may remain: {e}"))
}

/// Doctor's view: would a command in `cwd` get snapshot pre-images?
pub fn probe_source(zfs: &impl ZfsOps, cwd: &Path) -> PreImageSource {
    let dataset = match zfs.dataset_for(cwd) {
        Ok(Some(d)) => d,
        Ok(None) => return PreImageSource::ReadTime(format!("{} is not on ZFS", cwd.display())),
        Err(e) => return PreImageSource::ReadTime(format!("zfs list failed: {e}")),
    };
    if let Err(why) = probe_permissions(zfs, &dataset.name) {
        return PreImageSource::ReadTime(why);
    }
    let dev = std::fs::metadata(&dataset.mountpoint)
        .map(|m| std::os::unix::fs::MetadataExt::dev(&m))
        .unwrap_or(0);
    PreImageSource::Snapshot(Taken {
        id: SnapshotId {
            dataset: dataset.name,
            name: String::new(),
        },
        mountpoint: dataset.mountpoint,
        dev,
        verify_mount: zfs.verify_snapshot_mount(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn tempdir() -> TempDir {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap()
    }

    /// In-memory `zfs`: one dataset mounted at `root`, snapshots kept
    /// in creation order. `deny` makes `snapshot` fail.
    struct FakeZfs {
        root: PathBuf,
        snaps: Mutex<Vec<(SnapshotId, u64)>>,
        next_guid: std::sync::atomic::AtomicU64,
        deny: bool,
        deny_destroy: bool,
    }

    impl FakeZfs {
        fn new(root: &Path) -> Self {
            Self {
                root: root.to_path_buf(),
                snaps: Mutex::new(Vec::new()),
                next_guid: std::sync::atomic::AtomicU64::new(1),
                deny: false,
                deny_destroy: false,
            }
        }
        fn names(&self) -> Vec<String> {
            self.snaps
                .lock()
                .unwrap()
                .iter()
                .map(|(id, _)| id.name.clone())
                .collect()
        }
    }

    impl ZfsOps for FakeZfs {
        fn dataset_for(&self, path: &Path) -> Result<Option<Dataset>, String> {
            Ok(path.starts_with(&self.root).then(|| Dataset {
                name: "pool/w".into(),
                mountpoint: self.root.clone(),
            }))
        }
        fn mountpoint(&self, _: &str) -> Result<Option<PathBuf>, String> {
            Ok(Some(self.root.clone()))
        }
        fn snapshot(&self, id: &SnapshotId) -> Result<(), String> {
            if self.deny {
                return Err("permission denied".into());
            }
            let mut snapshots = self.snaps.lock().unwrap();
            if snapshots.iter().any(|(snapshot, _)| snapshot == id) {
                return Err("snapshot already exists".into());
            }
            let guid = self
                .next_guid
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            snapshots.push((id.clone(), guid));
            Ok(())
        }
        fn destroy(&self, id: &SnapshotId) -> Result<(), String> {
            if self.deny_destroy {
                return Err("destroy permission denied".into());
            }
            let mut s = self.snaps.lock().unwrap();
            let before = s.len();
            s.retain(|(x, _)| x != id);
            if s.len() == before {
                return Err("no such snapshot".into());
            }
            Ok(())
        }
        fn guid(&self, id: &SnapshotId) -> Result<u64, String> {
            self.snaps
                .lock()
                .unwrap()
                .iter()
                .find_map(|(snap, guid)| (id == snap).then_some(*guid))
                .ok_or_else(|| "no such snapshot".into())
        }
        fn list(&self) -> Result<Vec<(SnapshotId, u64)>, String> {
            Ok(self.snaps.lock().unwrap().clone())
        }
    }

    fn cmd(seq: u64) -> CommandId {
        CommandId {
            session: Uuid::from_u128(0xabcdef),
            seq,
        }
    }

    #[test]
    fn names_round_trip_and_reject_foreign_names() {
        let name = snapshot_name("0a1b2c3d", cmd(7));
        assert_eq!(name, "shitd-0a1b2c3d-00000000000000000000000000abcdef-7");
        assert_eq!(parse_snapshot_name(&name), Some(("0a1b2c3d", cmd(7))));
        for foreign in [
            "shit-01970000-00000042",
            "shitd-doctor-1234",
            "shitd-0A1B2C3D-00000000000000000000000000abcdef-7",
            "shitd-0a1b2c3d-abcdef-7",
            "shitd-0a1b2c3d-00000000000000000000000000abcdef-x",
        ] {
            assert_eq!(parse_snapshot_name(foreign), None, "{foreign}");
        }
    }

    #[test]
    fn owner_id_persists_in_the_state_dir() {
        let dir = tempdir();
        let a = load_owner_id(dir.path()).unwrap();
        assert!(is_owner_id(&a), "{a}");
        assert_eq!(load_owner_id(dir.path()).unwrap(), a);
    }

    #[test]
    fn take_snapshots_a_zfs_cwd_and_maps_paths_into_it() {
        let dir = tempdir();
        let m = SnapshotManager::new(FakeZfs::new(dir.path()), "0a1b2c3d".into(), 8, dir.path());
        let PreImageSource::Snapshot(t) = m.take(cmd(1), dir.path()) else {
            panic!("expected a snapshot");
        };
        assert_eq!(m.zfs.names(), vec![snapshot_name("0a1b2c3d", cmd(1))]);
        assert_eq!(
            t.path_in_snapshot(&dir.path().join("a/b")),
            Some(
                dir.path()
                    .join(".zfs/snapshot")
                    .join(&t.id.name)
                    .join("a/b")
            )
        );
        assert_eq!(t.path_in_snapshot(Path::new("/elsewhere/f")), None);
        assert_eq!(t.path_in_snapshot(&dir.path().join("a/../../x")), None);
        assert_eq!(m.snapshot_for(cmd(1)), Some(t));
    }

    #[test]
    fn off_zfs_and_denied_datasets_stay_read_time() {
        let dir = tempdir();
        let m = SnapshotManager::new(FakeZfs::new(dir.path()), "0a1b2c3d".into(), 8, dir.path());
        assert!(matches!(
            m.take(cmd(1), Path::new("/not/zfs")),
            PreImageSource::ReadTime(why) if why.contains("not on ZFS")
        ));
        let mut z = FakeZfs::new(dir.path());
        z.deny = true;
        let m = SnapshotManager::new(z, "0a1b2c3d".into(), 8, dir.path());
        assert!(matches!(
            m.take(cmd(1), dir.path()),
            PreImageSource::ReadTime(why) if why.contains("permission denied")
        ));
        assert!(m.snapshot_for(cmd(1)).is_none());
    }

    #[test]
    fn the_cap_preserves_active_and_journaled_snapshots() {
        let dir = tempdir();
        let m = SnapshotManager::new(FakeZfs::new(dir.path()), "0a1b2c3d".into(), 1, dir.path());
        std::thread::scope(|s| {
            let a = s.spawn(|| m.take(cmd(1), dir.path()));
            let b = s.spawn(|| m.take(cmd(2), dir.path()));
            let active = match (a.join().unwrap(), b.join().unwrap()) {
                (PreImageSource::Snapshot(_), PreImageSource::ReadTime(_)) => cmd(1),
                (PreImageSource::ReadTime(_), PreImageSource::Snapshot(_)) => cmd(2),
                sources => panic!("expected exactly one snapshot: {sources:?}"),
            };
            assert_eq!(m.reconcile(|_| Ok(false)), Ok(0));
            m.finish(active);
            assert_eq!(m.reconcile(|c| Ok(c == active)), Ok(0));
            assert!(matches!(
                m.take(cmd(3), dir.path()),
                PreImageSource::ReadTime(_)
            ));
            assert_eq!(m.zfs.names(), vec![snapshot_name("0a1b2c3d", active)]);
            assert_eq!(m.reconcile(|_| Ok(false)), Ok(1));
            assert!(matches!(
                m.take(cmd(4), dir.path()),
                PreImageSource::Snapshot(_)
            ));
        });
    }

    #[test]
    fn reconcile_releases_pruned_commands_and_leaves_other_owners_alone() {
        let dir = tempdir();
        let z = FakeZfs::new(dir.path());
        let other = SnapshotId {
            dataset: "pool/w".into(),
            name: snapshot_name("99999999", cmd(1)),
        };
        let foreign = SnapshotId {
            dataset: "pool/w".into(),
            name: "shitd-doctor-1".into(),
        };
        z.snapshot(&other).unwrap();
        z.snapshot(&foreign).unwrap();
        let m = SnapshotManager::new(z, "0a1b2c3d".into(), 8, dir.path());
        for seq in 1..=3 {
            m.take(cmd(seq), dir.path());
            m.finish(cmd(seq));
        }
        // A crash after the snapshot of seq 3, before it was journaled,
        // and a prune of seq 1: only seq 2 is in the journal.
        assert_eq!(m.reconcile(|c| Ok(c == cmd(2))), Ok(2));
        assert_eq!(
            m.zfs.names(),
            vec![other.name, foreign.name, snapshot_name("0a1b2c3d", cmd(2))]
        );
    }

    #[test]
    fn restart_requires_the_recorded_dataset_and_snapshot_guid() {
        let dir = tempdir();
        let m = SnapshotManager::new(FakeZfs::new(dir.path()), "0a1b2c3d".into(), 8, dir.path());
        let PreImageSource::Snapshot(taken) = m.take(cmd(1), dir.path()) else {
            panic!("expected a snapshot");
        };
        let foreign = SnapshotId {
            dataset: "pool/unrelated".into(),
            name: taken.id.name.clone(),
        };
        m.zfs.snapshot(&foreign).unwrap();
        let restarted = SnapshotManager::new(m.zfs, "0a1b2c3d".into(), 8, dir.path());
        assert_eq!(restarted.snapshot_for(cmd(1)), Some(taken.clone()));
        restarted.zfs.destroy(&taken.id).unwrap();
        restarted.zfs.snapshot(&taken.id).unwrap();
        assert!(restarted.snapshot_for(cmd(1)).is_none());
        assert_eq!(restarted.reconcile(|_| Ok(false)), Ok(0));
        assert_eq!(restarted.zfs.list().unwrap().len(), 2);
    }

    #[test]
    fn reconcile_keeps_snapshots_when_journal_lookup_fails() {
        let dir = tempdir();
        let m = SnapshotManager::new(FakeZfs::new(dir.path()), "0a1b2c3d".into(), 8, dir.path());
        for seq in 1..=2 {
            assert!(matches!(
                m.take(cmd(seq), dir.path()),
                PreImageSource::Snapshot(_)
            ));
            m.finish(cmd(seq));
        }
        assert_eq!(
            m.reconcile(|id| if id == cmd(1) {
                Ok(false)
            } else {
                Err("database read failed".into())
            }),
            Err("database read failed".into())
        );
        assert_eq!(m.zfs.list().unwrap().len(), 2);
    }

    #[test]
    fn snapshot_reads_check_inode_and_hash() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempdir();
        let taken = Taken {
            id: SnapshotId {
                dataset: "pool/w".into(),
                name: "s".into(),
            },
            mountpoint: dir.path().to_path_buf(),
            dev: 0,
            verify_mount: false,
        };
        // Stand in for the snapshot directory ZFS would provide.
        let snap_dir = dir.path().join(".zfs/snapshot/s");
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("f"), b"before").unwrap();
        let ino = std::fs::metadata(snap_dir.join("f")).unwrap().ino();
        let live = dir.path().join("f");

        let f = open_in_snapshot(&taken, &live, Some(ino)).unwrap();
        let (hash, len) = hash_stream(f.file).unwrap();
        assert_eq!(len, 6);
        assert_eq!(
            hash,
            BlobHash::from_bytes(*blake3::hash(b"before").as_bytes())
        );
        assert!(matches!(
            open_in_snapshot(&taken, &live, Some(ino + 1)),
            Err(SnapshotReadError::OtherInode { .. })
        ));
        assert!(matches!(
            open_in_snapshot(&taken, &dir.path().join("missing"), None),
            Err(SnapshotReadError::Io { .. })
        ));

        let mut out = Vec::new();
        copy_checked(&taken, &live, hash, &mut out).unwrap();
        assert_eq!(out, b"before");
        let wrong = BlobHash::from_bytes([0; 32]);
        assert!(matches!(
            copy_checked(&taken, &live, wrong, &mut Vec::new()),
            Err(SnapshotReadError::Hash { .. })
        ));
    }

    #[test]
    fn snapshot_opener_refuses_absolute_symlink_to_the_matching_live_inode() {
        use std::os::unix::fs::{MetadataExt, symlink};
        let dir = tempdir();
        let taken = Taken {
            id: SnapshotId {
                dataset: "pool/w".into(),
                name: "s".into(),
            },
            mountpoint: dir.path().to_path_buf(),
            dev: 0,
            verify_mount: false,
        };
        let live_dir = dir.path().join("real");
        let snap_dir = dir.path().join(".zfs/snapshot/s");
        std::fs::create_dir(&live_dir).unwrap();
        std::fs::create_dir_all(&snap_dir).unwrap();
        symlink(&live_dir, dir.path().join("logical")).unwrap();
        symlink(&live_dir, snap_dir.join("logical")).unwrap();
        let live = live_dir.join("f");
        std::fs::write(&live, b"post-write bytes").unwrap();
        let ino = std::fs::metadata(&live).unwrap().ino();
        assert!(matches!(
            open_in_snapshot(&taken, &dir.path().join("logical/f"), Some(ino)),
            Err(SnapshotReadError::Io { .. })
        ));
    }

    #[test]
    fn probe_reports_the_dataset_or_why_not() {
        let dir = tempdir();
        let z = FakeZfs::new(dir.path());
        assert!(matches!(
            probe_source(&z, dir.path()),
            PreImageSource::Snapshot(t) if t.id.dataset == "pool/w"
        ));
        assert!(z.names().is_empty(), "probe snapshot left behind");
        let mut z = FakeZfs::new(dir.path());
        z.deny = true;
        assert!(matches!(
            probe_source(&z, dir.path()),
            PreImageSource::ReadTime(why) if why.contains("zfs allow")
        ));
    }

    #[test]
    fn doctor_and_daemon_both_require_destroy_and_limit_failed_probes() {
        let dir = tempdir();
        let mut z = FakeZfs::new(dir.path());
        z.deny_destroy = true;
        assert!(matches!(
            probe_source(&z, dir.path()),
            PreImageSource::ReadTime(why) if why.contains("cannot destroy permission probe pool/w@shitd-doctor-")
        ));
        let m = SnapshotManager::new(z, "0a1b2c3d".into(), 8, dir.path());
        for seq in 1..=2 {
            assert!(matches!(
                m.take(cmd(seq), dir.path()),
                PreImageSource::ReadTime(_)
            ));
            assert!(matches!(
                probe_source(&m.zfs, dir.path()),
                PreImageSource::ReadTime(_)
            ));
        }
        assert_eq!(m.zfs.names().len(), 1);
    }
}
