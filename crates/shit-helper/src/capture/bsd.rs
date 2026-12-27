// SPDX-License-Identifier: AGPL-3.0-or-later

//! BSD/kqueue capture producer (S24.B).
//!
//! Consumes `DrainEvent::Vnode` events from S23.3's drain session and
//! emits `HelperResponse::CapturedPreImage` to the daemon, with the
//! pre-image bytes attached via `SCM_RIGHTS` per the S24.A wire.
//!
//! Architecture:
//!
//! ```text
//!   request_loop thread          pump thread (this module)
//!   ────────────────────         ──────────────────────────
//!   recv HelperRequest           recv DrainEvent | recv ControlMsg
//!         │                            │
//!         ▼                            ▼
//!   WatchTree { command,         decide route:
//!               root_pid }       ─ Vnode: capture + send
//!         │                      ─ ControlAttach: extend state
//!         │ send ControlAttach   ─ ControlDetach: shrink state
//!         ▼                      ─ Shutdown: clean exit
//!   (control channel) ───────────┘
//!         ▲                            │
//!         └── attach + baseline result ───┘
//! ```
//!
//! State mutations happen *only* on the pump thread — no locks needed.
//! The control channel and the drain channel are both `sync_channel(N)`
//! and the pump alternates `try_recv` on them. A `WatchTree` caller waits
//! on a per-attach completion channel before it may emit `WatchTreeReady`.
//!
//! **Stage-1 limits the producer to a single watched subtree per
//! CommandId.** Recursive lazy expansion on directory NOTE_WRITE
//! events is filed as a follow-up; for the rm-undo smoke (S24.C)
//! the initial walk under the command's cwd is sufficient.

#![cfg(any(
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
))]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use shit_planner::events::CommandId;
use shit_proto::HelperResponse;
use uuid::Uuid;

use crate::capture::accounting::{CloseAccounting, send_observations};
use crate::ipc::Conn;
use crate::kqueue::{
    DrainEvent, DrainSession, KqueueError, KqueueFd, STREAM_COPY_CAP, TrackedSubtree,
    VnodeEventKind, init as kqueue_init, register_subtree, register_subtree_at, spawn_drain,
    stream_copy_to_staging,
};

/// Default subtree depth — matches `kqueue::vnode::DEFAULT_DEPTH_LIMIT`.
const DEFAULT_DEPTH: usize = 8;

/// Inbound control commands the request_loop sends to the pump.
enum ControlMsg {
    Attach {
        command: CommandId,
        root_path: PathBuf,
        /// B6 - the daemon's snapshot of the root's dataset, if any.
        snapshot: Option<shit_proto::ZfsSnapshotRef>,
    },
    Detach {
        command: CommandId,
    },
    Shutdown,
}

/// Failure to make a BSD command watch capture-ready.
///
/// Kept attach-specific so the readiness fix does not silently broaden
/// AU16 into changing detach/shutdown semantics in the same patch.
#[derive(Debug, thiserror::Error)]
pub enum CaptureAttachError {
    #[error("could not resolve cwd for root pid {root_pid}")]
    CwdUnavailable { root_pid: u32 },
    #[error("BSD capture control channel is full")]
    ControlChannelFull,
    #[error("BSD capture control channel is closed")]
    ControlChannelClosed,
    #[error("register kqueue subtree at {root_path:?}: {source}")]
    RegisterSubtree {
        root_path: PathBuf,
        #[source]
        source: KqueueError,
    },
}

/// Map the pump's attach outcome to the response the daemon is waiting
/// for. Success means registration, metadata maps and the live-baseline
/// walk are done, so `WatchTreeReady` is truthful.
fn attach_response(command: CommandId, result: &Result<(), CaptureAttachError>) -> HelperResponse {
    match result {
        Ok(()) => HelperResponse::WatchTreeReady {
            session: command.session,
            command_seq: command.seq,
        },
        Err(e) => HelperResponse::WatchTreeFailed {
            session: command.session,
            command_seq: command.seq,
            reason: e.to_string(),
        },
    }
}

/// Producer state owned by the pump thread.
struct WatchState {
    subtree: TrackedSubtree,
    /// `(dev, inode)` → was the pre-image already captured? `true`
    /// = invalidated by NOTE_DELETE (next write should re-capture).
    dedupe: HashMap<(u64, u64), DedupeEntry>,
    /// S29.1 — per-dir-fd snapshot of immediate child entries, captured
    /// at attach time and refreshed after every dir-diff. The diff
    /// between current entries and the baseline is what we emit as
    /// `TreeOpWire::Create` / `TreeOpWire::Unlink`.
    dir_baselines: HashMap<RawFd, DirBaseline>,
    /// S29.3 — per-fd metadata snapshot, populated at attach time
    /// (and at `add_path` time for new files). On `NOTE_ATTRIB`,
    /// re-stat the fd; if anything user-visible (mode/uid/gid/mtime)
    /// changed, emit `CapturedMetadataChange` with this baseline as
    /// `before`, and update the baseline.
    meta_baselines: HashMap<RawFd, StatMeta>,
    /// R3 slice B — identities present at attach and the born set. A
    /// tracked fd whose identity is not in the attach listing was added
    /// by a directory diff, so it was born in the command.
    acct: CloseAccounting,
    /// Tracked directories whose diff baseline is a complete listing:
    /// listed at attach, or created in the command. An entry a diff
    /// finds in one of these was born; in any other it may be an entry
    /// the listing missed.
    listed_dirs: HashSet<RawFd>,
    /// Regular files the live-baseline walk shipped a pre-image for.
    /// kqueue reports writes after they happen, so a pre-existing file
    /// outside this set has no pre-write content anywhere.
    baselined: HashSet<(u64, u64)>,
    /// False when `SHIT_BASELINE_PREEXEC=0` turned the walk off.
    baseline_ran: bool,
    /// Capture responses that never reached the daemon.
    send_failures: u32,
    /// Wall clock when the attach began, in ns since the epoch. An entry
    /// whose birth time is later was created after the listing started.
    attached_at_ns: i128,
    /// B6 - the ZFS snapshot the daemon took before the command ran.
    /// A file it holds gets its pre-image from there.
    snapshot: Option<shit_proto::ZfsSnapshotRef>,
    /// Attach-time names for each regular file on the snapshotted device.
    snapshot_paths: HashMap<(u64, u64), Vec<PathBuf>>,
    /// Single-name snapshot inodes whose last unlink was already sent.
    snapshot_final_deletes: HashSet<(u64, u64)>,
    /// Held vnode fds whose snapshot writes need a final drift hash.
    snapshot_writes: HashMap<(u64, u64), RawFd>,
}

#[derive(Debug, Clone)]
struct DirBaseline {
    /// Absolute path of the directory (for emitting child paths).
    path: PathBuf,
    /// Child name → per-entry baseline. We store inode so the diff
    /// can detect rename-within-dir; the optional symlink_target
    /// (captured via readlinkat at scan time) lets the diff detect
    /// `ln -sf newtarget link` and emit a SymlinkRemoved event
    /// carrying the OLD target so undo can restore it.
    entries: BTreeMap<std::ffi::OsString, DirEntryBaseline>,
}

/// W09.16.1 — per-directory-entry baseline. The (dev, inode) pair
/// detects entry replacement at the same name; `symlink_target`
/// (populated for symlink entries via readlinkat) lets the dir-diff
/// emit a `SymlinkRemoved` event carrying the OLD target so undo
/// can restore it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DirEntryBaseline {
    dev: u64,
    inode: u64,
    /// `Some(readlink_value)` if this entry was a symlink at scan
    /// time. `None` for regular files, dirs, FIFOs, sockets, etc.
    symlink_target: Option<String>,
    /// The entry is a directory (not a symlink to one).
    is_dir: bool,
    /// Birth time in ns since the epoch, from the same `fstatat` as the
    /// identity. `None` where the platform or file system has none.
    birth_ns: Option<i128>,
    /// Modification time in ns since the epoch, from the same `fstatat`.
    mtime_ns: i128,
}

#[derive(Debug, Clone, Copy)]
struct DedupeEntry {
    invalidated: bool,
}

/// Decide whether the producer should emit a pre-image capture for
/// the given `(dev, inode)`, given the current dedupe map state.
///
/// First-write-wins per (dev, inode) within a watch window. A delete
/// flips `invalidated=true`, which lets the *next* write re-capture
/// (handles inode reuse and the rm-then-recreate pattern).
fn should_capture_dedupe(map: &HashMap<(u64, u64), DedupeEntry>, key: (u64, u64)) -> bool {
    match map.get(&key) {
        None => true,
        Some(e) if e.invalidated => true,
        Some(_) => false,
    }
}

/// Pump thread's working set. Maps RawFd to which CommandId owns it,
/// so a DrainEvent's `fd` resolves quickly to its watch state.
struct PumpState {
    watches: BTreeMap<CommandId, WatchState>,
    fd_to_command: HashMap<RawFd, CommandId>,
    /// B05 Phase C: pre-cap_enter `O_DIRECTORY` open of the staging
    /// dir. `stream_copy_to_staging` uses `openat(staging_dir_fd,
    /// name, ...)` instead of absolute opens so it works under
    /// capability mode. (The original `staging_dir: PathBuf` field
    /// was removed once every staging op switched to the fd-relative
    /// API.)
    staging_dir_fd: Arc<OwnedFd>,
    conn: Arc<Conn>,
    /// S29.2 — kept here so `handle_dir_change` can register fresh
    /// kqueue watches via `TrackedSubtree::add_path` when a new entry
    /// appears in a watched directory.
    kq: Arc<KqueueFd>,
    /// B05 Phase B — pre-cap_enter `O_DIRECTORY` open of `/`.
    /// When `Some`, `attach()` opens watch roots via
    /// `openat(slash_fd, abspath_minus_slash, ...)` so the open
    /// survives Capsicum capability mode. When `None`, falls back
    /// to absolute-path `open(...)` (the non-capsicum path).
    slash_fd: Option<Arc<OwnedFd>>,
}

impl PumpState {
    fn new(
        staging_dir_fd: Arc<OwnedFd>,
        conn: Arc<Conn>,
        kq: Arc<KqueueFd>,
        slash_fd: Option<Arc<OwnedFd>>,
    ) -> Self {
        Self {
            watches: BTreeMap::new(),
            fd_to_command: HashMap::new(),
            staging_dir_fd,
            conn,
            kq,
            slash_fd,
        }
    }

    fn attach(
        &mut self,
        kq: &KqueueFd,
        command: CommandId,
        root_path: &Path,
        snapshot: Option<shit_proto::ZfsSnapshotRef>,
    ) -> Result<(), CaptureAttachError> {
        let attached_at_ns = now_unix_nanos();
        let subtree_result = match &self.slash_fd {
            Some(slash) => register_subtree_at(kq, slash.as_raw_fd(), root_path, DEFAULT_DEPTH),
            None => register_subtree(kq, root_path, DEFAULT_DEPTH),
        };
        let subtree = subtree_result.map_err(|source| CaptureAttachError::RegisterSubtree {
            root_path: root_path.to_path_buf(),
            source,
        })?;
        // Index every tracked fd → CommandId so the pump can resolve
        // DrainEvent::Vnode { fd, .. } to its watch.
        for raw in tracked_fds(&subtree) {
            self.fd_to_command.insert(raw, command);
        }
        tracing::info!(
            %command.session,
            seq = command.seq,
            path = %root_path.display(),
            tracked_entries = subtree.len(),
            "watch attached",
        );
        // Build per-dir-fd entry baselines so we can diff on
        // subsequent NOTE_WRITE events. Walks each tracked dir once
        // here; the cost is proportional to dir size.
        //
        // R3 slice B — the same pass records every tracked identity and
        // every listed entry as the baseline. A directory whose listing
        // fails keeps an empty diff baseline, as before, and is recorded
        // as not listed, so nothing found in it later counts as born.
        let mut acct = CloseAccounting::default();
        acct.note_walked();
        let mut listed_dirs: HashSet<RawFd> = HashSet::new();
        let mut dir_baselines: HashMap<RawFd, DirBaseline> = HashMap::new();
        // Directories the walk tracks, and directories some listing
        // holds. One listed but not tracked was skipped by
        // `register_subtree` (past the depth limit, or its open failed),
        // so nothing under it is in the baseline.
        let mut tracked_ids: HashSet<(u64, u64)> = HashSet::new();
        let mut snapshot_paths: HashMap<(u64, u64), Vec<PathBuf>> = HashMap::new();
        let mut listed_subdirs: Vec<(u64, u64)> = Vec::new();
        for raw in tracked_fds(&subtree) {
            let Some((dev, inode, ft, _)) = fstat_vnode(raw) else {
                continue;
            };
            acct.note_baseline_id((dev, inode));
            tracked_ids.insert((dev, inode));
            if ft == FileType::Regular
                && snapshot.as_ref().is_some_and(|snap| snap.dev == dev)
                && let Some(path) = subtree.path_for_fd(raw)
            {
                snapshot_paths
                    .entry((dev, inode))
                    .or_default()
                    .push(path.to_path_buf());
            }
            if ft != FileType::Directory {
                continue;
            }
            let Some(dir_path) = subtree.path_for_fd(raw).map(|p| p.to_path_buf()) else {
                acct.note_unwalked_dir((dev, inode));
                continue;
            };
            let entries = match attach_listing(raw, &dir_path) {
                Ok(entries) => {
                    listed_dirs.insert(raw);
                    entries
                }
                Err(e) => {
                    tracing::warn!(fd = raw, dir = %dir_path.display(), error = %e, "attach listing failed");
                    acct.note_unwalked_dir((dev, inode));
                    BTreeMap::new()
                }
            };
            for e in entries.values() {
                acct.note_baseline_id((e.dev, e.inode));
                if e.is_dir {
                    listed_subdirs.push((e.dev, e.inode));
                }
            }
            // W09.16.1 CI diag — dump baseline dir entries with
            // their symlink_target so we know if `config` is in
            // the map at attach time.
            for (name, e) in &entries {
                tracing::info!(
                    fd = raw,
                    name = %name.to_string_lossy(),
                    dev = e.dev,
                    inode = e.inode,
                    symlink_target = ?e.symlink_target,
                    "W09.16.1 baseline entry"
                );
            }
            dir_baselines.insert(
                raw,
                DirBaseline {
                    path: dir_path,
                    entries,
                },
            );
        }
        for dir in listed_subdirs {
            if !tracked_ids.contains(&dir) {
                acct.note_unwalked_dir(dir);
            }
        }
        // S29.3 — snapshot per-fd metadata so NOTE_ATTRIB events can
        // diff and emit MetadataChange with the original `before`
        // values. Populated for *every* tracked fd (file or dir);
        // we skip the dir-attrib path in handle_vnode but the data
        // is cheap and complete.
        let mut meta_baselines: HashMap<RawFd, StatMeta> = HashMap::new();
        for raw in tracked_fds(&subtree) {
            if let Some(m) = fstat_meta(raw) {
                meta_baselines.insert(raw, m);
            }
        }
        // W02.B.live-baseline — walk the just-registered subtree
        // and ship a BaselineCaptured for every regular file. This
        // is the load-bearing piece that lets `shit undo` reverse
        // in-place writes on BSD where NOTE_WRITE alone fires too
        // late to capture pre-content.
        //
        // Default-on after the W02.B regression sweep landed 12/12
        // BSD smokes green. Opt out with `SHIT_BASELINE_PREEXEC=0`
        // for diagnostics / emergency rollback.
        let mut baselined = HashSet::new();
        let baseline_ran = std::env::var("SHIT_BASELINE_PREEXEC").as_deref() != Ok("0");
        if baseline_ran {
            let (n, partial, shipped) = baseline_walk_and_emit(
                &subtree,
                &self.conn,
                self.staging_dir_fd.as_raw_fd(),
                command.session,
                root_path,
            );
            baselined = shipped;
            tracing::info!(
                %command.session,
                seq = command.seq,
                baseline_files = n,
                baseline_partial = partial,
                "live-baseline walk emitted",
            );
        }

        self.watches.insert(
            command,
            WatchState {
                subtree,
                dedupe: HashMap::new(),
                dir_baselines,
                meta_baselines,
                acct,
                listed_dirs,
                baselined,
                baseline_ran,
                send_failures: 0,
                attached_at_ns,
                snapshot,
                snapshot_paths,
                snapshot_final_deletes: HashSet::new(),
                snapshot_writes: HashMap::new(),
            },
        );
        Ok(())
    }

    fn detach(&mut self, command: CommandId) -> bool {
        if let Some(mut ws) = self.watches.remove(&command) {
            for ((dev, inode), fd) in std::mem::take(&mut ws.snapshot_writes) {
                let result = final_snapshot_hash(fd).and_then(|hash| {
                    self.conn
                        .send_response(&HelperResponse::SnapshotPostHash {
                            session: command.session,
                            seq: command.seq,
                            dev,
                            inode,
                            hash,
                        })
                        .map_err(|e| e.to_string())
                });
                if let Err(e) = result {
                    tracing::warn!(fd, error = %e, "snapshot post-write hash unavailable at close");
                    // A captured pre-image cannot substitute for the
                    // missing final drift check.
                    ws.send_failures = ws.send_failures.saturating_add(1);
                }
            }
            for raw in tracked_fds(&ws.subtree) {
                self.fd_to_command.remove(&raw);
            }
            // Before the caller's UnwatchTreeFlushed, so the daemon sees
            // every loss for the command ahead of the close barrier.
            let observations = ws.acct.close(ws.send_failures, None);
            let complete = ws.snapshot.is_none() || observations.is_empty();
            send_observations(&self.conn, command, observations);
            tracing::info!(
                %command.session,
                seq = command.seq,
                "watch detached",
            );
            return complete;
        }
        true
    }

    fn handle_vnode(&mut self, fd: RawFd, kind: VnodeEventKind) {
        // W09.16.1 CI diag — log EVERY vnode event entry so we
        // can confirm whether kqueue is firing at all for the
        // symlink-replace case on 14.2 ZFS.
        tracing::info!(fd, ?kind, "W09.16.1 handle_vnode entry");
        // S29.3: route NOTE_ATTRIB (chmod/chown/touch) into its own
        // handler before the content-capture branch so we never
        // try to pread bytes for a metadata-only event.
        if matches!(kind, VnodeEventKind::Attrib) {
            self.handle_attrib(fd);
            return;
        }
        // Only Write/Extend/Delete trigger pre-image capture; other
        // kinds (Link, Rename, Revoke) get a trace log for now —
        // future S29.x sub-sprints land them.
        let is_delete = matches!(kind, VnodeEventKind::Delete | VnodeEventKind::WriteDelete);
        let is_write = matches!(
            kind,
            VnodeEventKind::Write | VnodeEventKind::Extend | VnodeEventKind::WriteDelete
        );
        if !is_write && !is_delete {
            tracing::trace!(fd, ?kind, "vnode event ignored (not a capture trigger)");
            return;
        }
        let Some(command) = self.fd_to_command.get(&fd).copied() else {
            tracing::trace!(fd, ?kind, "vnode event for untracked fd; dropping");
            return;
        };
        let Some(ws) = self.watches.get_mut(&command) else {
            // fd_to_command had us, but the watch state is gone —
            // race with detach. Drop.
            return;
        };
        // register_subtree opens both directories and files. A delete
        // *inside* a directory delivers NOTE_DELETE on the file fd, but
        // NOTE_WRITE also fires on the parent dir fd (its contents
        // changed). pread(2) is invalid on a directory, so we filter
        // here to regular files only. The dir's NOTE_WRITE is fine —
        // it just means "someone touched the dir," which we may use
        // later for tree-mutation TreeOps but is not a pre-image
        // capture trigger.
        let (dev, inode, file_type, nlink) = match fstat_vnode(fd) {
            Some(t) => t,
            None => {
                tracing::warn!(fd, "fstat failed; skipping capture");
                ws.acct
                    .note_unkeyed("kqueue event fd could not be identified (fstat failed)");
                return;
            }
        };
        if file_type == FileType::Directory {
            if is_delete {
                self.emit_dir_removed(command, fd, dev, inode);
                return;
            }
            // S29.1: NOTE_WRITE on a tracked dir indicates child
            // entries changed. Diff against the baseline to detect
            // create/unlink/rename and emit TreeMutation events.
            self.handle_dir_change(command, fd);
            return;
        }
        if file_type != FileType::Regular {
            tracing::trace!(fd, ?kind, ?file_type, "vnode event on non-file; skipping");
            return;
        }
        // Delete events ALWAYS go through, even if we already captured
        // a pre-image for this (dev, inode) earlier in the command —
        // the daemon needs the paired TreeOp::Unlink to plan the
        // recreate side of undo. (Smoke-surfaced bug: touch + echo +
        // rm produced only Create + FilePreImage; the rm's
        // CapturedPreImage was dedupe-suppressed and the Unlink half
        // never landed.) For Write/Extend, first-write-wins still
        // applies — repeated writes to the same file get one
        // pre-image, the post-content can be reconstructed from
        // post_content_hash + the original blob.
        if !is_delete && !should_capture_dedupe(&ws.dedupe, (dev, inode)) {
            tracing::trace!(fd, dev, inode, "dedupe hit; skipping recapture");
            return;
        }
        let path = ws.subtree.path_for_fd(fd).map(|p| p.to_path_buf());
        // B6 - a file that was there when the daemon took the command's
        // ZFS snapshot: the snapshot holds its pre-command bytes, so
        // the held fd is needed only for the final post-write hash.
        if let Some(snap) = &ws.snapshot
            && snap.dev == dev
            && ws.acct.is_baseline((dev, inode))
        {
            let id = (dev, inode);
            let original_paths = ws.snapshot_paths.get(&id);
            let single_name_final_delete =
                is_delete && nlink == 0 && original_paths.is_some_and(|paths| paths.len() == 1);
            if single_name_final_delete && ws.snapshot_final_deletes.contains(&id) {
                return;
            }
            let original = original_paths.and_then(|paths| {
                // A vnode can notify both the original and the newly
                // registered fd when its last name is removed. With one
                // attach-time name, both describe loss of the same pre-state
                // entry. A surviving link or multiple original names still
                // require an exact delete path.
                let exact = path.as_ref().filter(|p| paths.contains(p));
                if !is_delete || single_name_final_delete {
                    exact.or_else(|| paths.first())
                } else {
                    exact
                }
            });
            let Some(original) = original else {
                ws.acct.note_unkeyed(format!(
                    "cannot prove a snapshot name for inode {inode} at {:?}",
                    path.as_deref()
                ));
                return;
            };
            let resp = HelperResponse::SnapshotPreImage {
                session: command.session,
                seq: command.seq,
                dev,
                inode,
                path: path_to_string(original),
                is_delete,
            };
            if is_write {
                ws.acct.note_written((dev, inode));
            }
            if !is_delete {
                ws.snapshot_writes.insert((dev, inode), fd);
            }
            if let Err(e) = self.conn.send_response(&resp) {
                tracing::warn!(error = %e, "SnapshotPreImage send failed");
                ws.send_failures = ws.send_failures.saturating_add(1);
                return;
            }
            if single_name_final_delete {
                ws.snapshot_final_deletes.insert(id);
            }
            ws.acct.note_captured((dev, inode));
            ws.dedupe.insert(
                (dev, inode),
                DedupeEntry {
                    invalidated: is_delete,
                },
            );
            tracing::info!(
                %command.session,
                seq = command.seq,
                dev,
                inode,
                ?kind,
                "SnapshotPreImage sent",
            );
            return;
        }
        // R3 slice B — kqueue fires after the write, so a pre-existing
        // file's only pre-write content is its live-baseline pre-image.
        // A tracked file absent from the attach listing was born.
        if is_write {
            ws.acct.note_written((dev, inode));
        }
        if !is_delete && !ws.baselined.contains(&(dev, inode)) {
            ws.acct.note_missing(
                (dev, inode),
                false,
                path.as_deref().map(path_to_string),
                if ws.baseline_ran {
                    "pre-existing file was written but the baseline walk captured no pre-image for it"
                } else {
                    "pre-existing file was written with the baseline walk turned off"
                },
            );
        }
        // Stat for metadata. After Delete the fstat above already
        // returned valid (dev, inode); same call works for mode/uid/gid/mtime.
        let meta = match fstat_meta(fd) {
            Some(m) => m,
            None => {
                tracing::warn!(fd, "fstat for meta failed; skipping capture");
                ws.acct.note_missing(
                    (dev, inode),
                    false,
                    path.as_deref().map(path_to_string),
                    "pre-image metadata could not be read",
                );
                return;
            }
        };
        // W07.A.1: stream the pre-image directly from the tracked fd
        // into a staging file, blake3-hashing as we go. For Delete,
        // the fd survives unlink and pread still returns original
        // bytes (S23.4's architectural test proves this).
        //
        // No `Vec<u8>` is materialized — userspace buffer bounded by
        // STREAM_COPY_CHUNK (64 KiB) regardless of file size. Cap is
        // STREAM_COPY_CAP (1 GiB this sprint; final policy in A.3).
        let (staging_fd, claimed_hash, stored_bytes) =
            match stream_copy_to_staging(fd, self.staging_dir_fd.as_raw_fd(), STREAM_COPY_CAP) {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(fd, error = %e, "stream_copy_to_staging failed");
                    ws.acct.note_missing(
                        (dev, inode),
                        false,
                        path.as_deref().map(path_to_string),
                        format!("pre-image could not be staged: {e}"),
                    );
                    return;
                }
            };
        let now_nanos = now_unix_nanos() as u64;
        // Wire's `seq` field is the *command's* seq — that's the FK
        // the daemon uses to attach the event to the originating
        // PreExec'd command (the helper-local seq_counter we had here
        // before tripped a sqlite FK constraint on the daemon side).
        // AU11 — `post_content_hash` for non-Delete events. On BSD
        // kqueue fires AFTER the syscall commits, so the held fd
        // points to the inode's POST-mutation content. The
        // `stream_copy_to_staging` call above hashed exactly those
        // bytes, so `claimed_hash` IS the post-content hash for
        // non-Delete events.
        //
        // The blob bytes the daemon ultimately journals come from
        // the LiveBaseline cache (`handle_baseline_promoted_pre_image`
        // in shitd::helper_link) — that's the pre-command snapshot.
        // So the wire's `blob_hash` gets overridden daemon-side to
        // the real pre-image hash, while `post_content_hash` we set
        // here carries the helper's view of "what's at the fd now"
        // for the planner's drift-detection at undo time.
        //
        // For Delete events the fd survives unlink (per S23.4's
        // architectural test) and `claimed_hash` IS the pre-image
        // hash — there's no "post-content" because the file is
        // gone, so keep None.
        let post_content_hash = if is_delete { None } else { Some(claimed_hash) };
        let resp = HelperResponse::CapturedPreImage {
            session: command.session,
            seq: command.seq,
            dev,
            inode,
            path: path.as_deref().map(path_to_string),
            blob_hash: claimed_hash,
            stored_bytes,
            post_content_hash,
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
            mtime_unix_nanos: meta.mtime_unix_nanos,
            xattrs: meta.xattrs.clone(),
            // M03.x.SETATTR — BSD st_flags from the pre-mutation
            // StatMeta. 0 if the file had no chflags set.
            flags: meta.flags,
            rdev: 0,
            device_token: None,
            device_untrusted: None,
            is_delete,
            fd_sent_via_scm: true,
        };
        if let Err(e) = self
            .conn
            .send_response_with_fd(&resp, staging_fd.as_raw_fd())
        {
            tracing::warn!(error = %e, "send_response_with_fd failed");
            ws.send_failures = ws.send_failures.saturating_add(1);
        } else if is_delete {
            // A delete's fd still holds the bytes. They are evidence
            // only if this command did not write the file first; a
            // write's capture is post-write content, and its evidence
            // is the baseline pre-image checked above.
            ws.acct.note_delete_captured((dev, inode));
        }
        // Mark as captured. Don't insert a NEW key — we used or_insert
        // above; just update the invalidated flag based on Delete.
        ws.dedupe.insert(
            (dev, inode),
            DedupeEntry {
                invalidated: is_delete,
            },
        );
        // Record helper-local stamp for telemetry. (TODO wire to stats.)
        tracing::info!(
            %command.session,
            seq = command.seq,
            dev,
            inode,
            ?kind,
            bytes = stored_bytes,
            now_nanos,
            "CapturedPreImage sent",
        );
    }

    /// S29.1 — diff a directory's current entries against the baseline
    /// captured at attach time, emit `TreeMutation` events for each
    /// added/removed child, and refresh the baseline. Inode preservation
    /// across a name change is detected as Unlink+Create for the same
    /// `(dev, inode)`; the planner can pair them into a Rename at cohort
    /// assignment time.
    ///
    /// S29.2 — when a new entry is a regular file, auto-add it to the
    /// kqueue watch via `subtree.add_path` so subsequent
    /// NOTE_WRITE/NOTE_DELETE on the new file's fd are picked up by
    /// the regular file branch of `handle_vnode`. The kq fd is the
    /// pump's shared `Arc<KqueueFd>` (`self.kq`).
    fn handle_dir_change(&mut self, command: CommandId, fd: RawFd) {
        // W03.B: drive the diff via a work-queue so newly-discovered
        // sub-directories can be scanned in the same handler call.
        // Without this, `cp -r src dst` only registered the top-level
        // `dst` create and lost every event inside it — S29.2's
        // original logic only watched new *regular* files, not new
        // *dirs*, so NOTE_WRITE on the new dir never fired and its
        // children stayed invisible.
        let mut to_scan: Vec<RawFd> = vec![fd];
        while let Some(fd) = to_scan.pop() {
            self.scan_dir_emit_and_watch_children(command, fd, &mut to_scan);
        }
    }

    /// #214: a watched directory was removed (NOTE_DELETE on its own
    /// fd). Journal its Unlink with the kind and mode fstat reads from
    /// the held fd, so undo recreates it with its own mode. Without this
    /// row the directory's mode was never journaled, and undo either
    /// made it at the umask or (since #214) refuses to make it at all.
    /// kqueue can deliver this before its children's deletes; the
    /// planner orders the recreate ahead of them (`EnsureDir`).
    fn emit_dir_removed(&mut self, command: CommandId, fd: RawFd, dev: u64, inode: u64) {
        let Some(ws) = self.watches.get_mut(&command) else {
            return;
        };
        let Some(baseline) = ws.dir_baselines.get(&fd) else {
            tracing::trace!(fd, "dir Delete on dir without baseline; skipping");
            return;
        };
        let path = path_to_string(&baseline.path);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is held open by the watch; st is writable.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            ws.acct
                .note_unkeyed("a removed directory's fd could not be stat'ed");
            return;
        }
        let resp = shit_proto::HelperResponse::TreeMutation {
            session: command.session,
            seq: command.seq,
            op: shit_proto::TreeOpWire::Unlink {
                dev,
                inode,
                path,
                kind: shit_proto::FileKindWire::Directory,
                mode: st.st_mode as u32,
            },
            ts_unix_nanos: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0),
        };
        if let Err(e) = self.conn.send_response(&resp) {
            tracing::warn!(error = %e, "send TreeMutation (dir removed) failed");
            ws.send_failures = ws.send_failures.saturating_add(1);
        }
    }

    /// Process one directory's diff, emit Create events, install
    /// watches for new files AND new dirs, and append any new dir
    /// fds to `to_scan` so the caller can process them in the same
    /// invocation. Split out from `handle_dir_change` so the
    /// recursive case (new dir → its children) can be handled in a
    /// single drain iteration without re-entering kqueue dispatch.
    fn scan_dir_emit_and_watch_children(
        &mut self,
        command: CommandId,
        fd: RawFd,
        to_scan: &mut Vec<RawFd>,
    ) {
        let Some(ws) = self.watches.get_mut(&command) else {
            return;
        };
        // R3 slice B — an addition to a completely listed directory was
        // born in the command; in any other it may be an entry the
        // attach listing missed.
        let parent_listed = ws.listed_dirs.contains(&fd);
        let Some(baseline) = ws.dir_baselines.get_mut(&fd) else {
            tracing::trace!(fd, "dir Write on dir without baseline; skipping");
            return;
        };
        let dir_path = baseline.path.clone();
        let current = match read_dir_entries(fd) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(fd, error = %e, "read_dir_entries failed");
                return;
            }
        };
        // Compute additions (in current, not in baseline). A name with
        // a different (dev, inode) at the same name is treated as an
        // addition (the inode-replacement case — file deleted and a new
        // one created with the same name).
        //
        // S29.2: for each *new regular file*, register a kqueue watch
        // on it via `subtree.add_path` and index its fd in
        // `fd_to_command`. Subsequent writes/deletes then fire on the
        // tracked fd and the regular-file branch of `handle_vnode`
        // picks them up.
        //
        // W03.B: do the same for *new directories*, AND queue them
        // for an immediate re-scan in this same handler call. Without
        // the watch + rescan, a `cp -r src dst` loses every event
        // under dst because NOTE_WRITE never fires on dst (no watch).
        let mut events: Vec<shit_proto::TreeOpWire> = Vec::new();
        let mut new_files_to_watch: Vec<std::path::PathBuf> = Vec::new();
        let mut new_dirs_to_watch: Vec<(std::path::PathBuf, Birth, (u64, u64))> = Vec::new();
        // W09.16.1 CI diag — dump current entries pre-diff.
        for (name, e) in &current {
            tracing::info!(
                fd,
                name = %name.to_string_lossy(),
                dev = e.dev,
                inode = e.inode,
                symlink_target = ?e.symlink_target,
                "W09.16.1 dir-diff current entry"
            );
        }
        for (name, cur_entry) in &current {
            let prev = baseline.entries.get(name);
            tracing::info!(
                fd,
                name = %name.to_string_lossy(),
                prev_some = prev.is_some(),
                "W09.16.1 dir-diff per-iter (pre check)"
            );
            // Unchanged entry: same (dev, inode) AND (for symlinks)
            // same target. Symlink target equality is checked because
            // `ln -sf newtarget link` allocates a NEW inode for the
            // new symlink, so (dev, inode) already detects the
            // replacement — but we want to ALSO catch the degenerate
            // case where the inode happens to land back on the old
            // one (filesystem reuse with same st_ino under heavy
            // churn). Cheap to compare.
            if let Some(p) = prev
                && p.dev == cur_entry.dev
                && p.inode == cur_entry.inode
                && p.symlink_target == cur_entry.symlink_target
            {
                continue;
            }
            // W09.16.1 — `ln -sf newtarget existing_link`: the OLD
            // symlink got unlinked and a new symlink took its place
            // at the same name. The OS may or may not reuse the
            // freed st_ino for the new symlink; we can't depend on
            // inode change to detect the replacement (FreeBSD 14.2's
            // ZFS reuses the freed inode in tight succession,
            // leaving the entry's (dev, inode) identical pre- and
            // post-replacement — surfaced via CI on the W09.16.1 PR).
            // Emit `SymlinkRemoved` whenever the old entry was a
            // symlink AND its target differs from the new one — the
            // target string is the load-bearing signal, not the
            // inode. The planner inverts SymlinkRemoved as
            // `CreateSymlink { target: old_target, path }` and the
            // paired Create's inverse (Unlink) runs first in
            // reverse-event-order; net effect restores the OLD
            // target.
            if let Some(p) = prev {
                tracing::info!(
                    name = %name.to_string_lossy(),
                    prev_inode = p.inode,
                    cur_inode = cur_entry.inode,
                    prev_target = ?p.symlink_target,
                    cur_target = ?cur_entry.symlink_target,
                    "W09.16.1 dir-diff: same-name-changed entry"
                );
                if let Some(old_target) = &p.symlink_target
                    && p.symlink_target != cur_entry.symlink_target
                {
                    let child = dir_path.join(name);
                    events.push(shit_proto::TreeOpWire::SymlinkRemoved {
                        target: old_target.clone(),
                        path: path_to_string(&child),
                    });
                }
            }
            // New entry, or entry with different inode at same name.
            let child = dir_path.join(name);
            // file_kind_AT (not _for): under cap_enter,
            // absolute-path stat returns ENOTCAPABLE, falls
            // through to Regular, and the dir-watching branch
            // below never fires for new dirs. W03.B.
            let kind = file_kind_at(fd, name);
            let id = (cur_entry.dev, cur_entry.inode);
            // #234: an entry new to this directory was born if its birth
            // time says so. Otherwise, when the time cannot say, absence
            // from a complete listing decides at close. An entry whose
            // birth time is well before the attach and differs from its
            // mtime came from outside the walked tree: a rename or link
            // the kqueue tier cannot see the source of.
            let birth = if ws.acct.is_baseline(id) {
                Birth::Unknown
            } else {
                birth_evidence(cur_entry.birth_ns, cur_entry.mtime_ns, ws.attached_at_ns)
            };
            if !ws.acct.is_baseline(id) {
                match birth {
                    Birth::After => ws.acct.note_born(id),
                    Birth::Before if parent_listed => ws.acct.note_unresolved_rename(),
                    Birth::Unknown if parent_listed => ws.acct.note_absent_from_listing(id),
                    Birth::Before | Birth::Unknown => {}
                }
            }
            events.push(shit_proto::TreeOpWire::Create {
                dev: cur_entry.dev,
                inode: cur_entry.inode,
                path: path_to_string(&child),
                kind,
                mode: file_mode_for(&child).unwrap_or(0),
            });
            match kind {
                shit_proto::FileKindWire::Regular => {
                    new_files_to_watch.push(child);
                }
                shit_proto::FileKindWire::Directory => {
                    new_dirs_to_watch.push((child, birth, id));
                }
                _ => {} // symlinks/other tracked via S29.1's tree-op pairing path
            }
        }
        // **Intentionally do not emit Unlink for removed entries here.**
        // Every name that *was* in the baseline was an fd-tracked entry
        // (since `register_subtree` opens directories AND files). Its
        // removal raises NOTE_DELETE on the file's own fd, which the
        // file branch of `handle_vnode` handles by emitting
        // CapturedPreImage(is_delete=true) — that path produces the
        // paired TreeOp::Unlink via `journal_unlink_idempotent` on the
        // daemon side. Emitting Unlink here too would race the file
        // path's ts ordering and break the planner's
        // reverse-chronological invariant (smoke-surfaced bug:
        // RestoreContent ran before RecreatePath when dir-diff's
        // Unlink got a lower ts than FilePreImage).
        //
        // W08: cross-dir `rename(2)` doesn't fire NOTE_DELETE on the
        // file's fd (the inode isn't unlinked, just reparented) and
        // NOTE_RENAME is currently a no-op in `handle_vnode`. The
        // source half of an intra-watch `mv` is therefore silent,
        // and the planner cannot pair it with the destination Create
        // to emit a Rename inverse. Documented as W06 territory —
        // the same cwd-watch-scope expansion that closes `make
        // install` closes the rename-source-half capture too.
        // W09.16.1.ci-fix — emit SymlinkRemoved for symlinks that
        // were in baseline but disappeared from current. Symlinks
        // aren't fd-tracked entries (register_subtree's open follows
        // the symlink target, not the symlink itself), so their
        // unlink does not raise NOTE_DELETE on a tracked fd. The dir's
        // NOTE_WRITE is the only signal we get.
        //
        // On FreeBSD 14.2 ZFS, `ln -sf newtarget link` produces TWO
        // NOTE_WRITE events: one when the old link is unlinked
        // (current has no `link` entry), one when the new link is
        // created (current has `link` with a new inode + new target).
        // Without this branch, the first event clobbered baseline.entries
        // with the entry-missing snapshot, so the second event saw
        // prev=None for `link` and emitted only a Create (no
        // SymlinkRemoved), losing the OLD target. On 14.4 the two
        // operations apparently coalesce into one event so the gap
        // never showed; 14.2 surfaced it.
        for (name, prev_entry) in &baseline.entries {
            if current.contains_key(name) {
                continue;
            }
            let Some(old_target) = &prev_entry.symlink_target else {
                continue;
            };
            let child = dir_path.join(name);
            events.push(shit_proto::TreeOpWire::SymlinkRemoved {
                target: old_target.clone(),
                path: path_to_string(&child),
            });
        }
        let _ = &baseline.entries; // kept for the diff above (Create emit)
        // Refresh baseline so subsequent diffs are relative to the
        // post-change state.
        baseline.entries = current;

        // S29.2 — register fresh fds for each new regular file. Mutate
        // both the watch's subtree (so add_path's bookkeeping is
        // visible) and our `fd_to_command` index (so when the new
        // fd's NOTE_WRITE/NOTE_DELETE fires later, the file branch in
        // `handle_vnode` resolves it correctly).
        for new_path in new_files_to_watch {
            if let Some(new_fd) = ws.subtree.add_path(&self.kq, &new_path) {
                self.fd_to_command.insert(new_fd, command);
                // S29.3 — seed the metadata baseline for the new fd so
                // a subsequent NOTE_ATTRIB has something to compare to.
                if let Some(m) = fstat_meta(new_fd) {
                    ws.meta_baselines.insert(new_fd, m);
                }
                tracing::info!(
                    %command.session,
                    seq = command.seq,
                    path = %new_path.display(),
                    new_fd,
                    "auto-added new file to subtree watch",
                );
            }
        }

        // W03.B — same as above for new directories, plus seed an
        // EMPTY dir_baseline + queue the new dir's fd for an
        // immediate rescan. The empty baseline makes the next
        // scan_dir_emit_and_watch_children call treat everything
        // currently inside the dir as a fresh addition (which it is
        // — cp may have already populated it before our watch
        // installed). The queue iteration is what propagates the
        // walk deep into a `cp -r` tree.
        for (new_path, birth, id) in new_dirs_to_watch {
            if let Some(new_fd) = ws.subtree.add_path(&self.kq, &new_path) {
                self.fd_to_command.insert(new_fd, command);
                // Only a directory proven created in the command has a
                // complete (empty) seed listing. One that may have been
                // moved in from outside the walk holds entries no listing
                // saw, so it counts as unwalked. A baseline directory
                // moved within the tree holds baseline entries.
                if birth == Birth::After {
                    ws.listed_dirs.insert(new_fd);
                } else if !ws.acct.is_baseline(id) {
                    ws.acct.note_unwalked_dir(id);
                }
                // S29.3 — meta baseline for the dir too (chmod on a
                // dir fires NOTE_ATTRIB on it).
                if let Some(m) = fstat_meta(new_fd) {
                    ws.meta_baselines.insert(new_fd, m);
                }
                // Seed empty dir baseline so the imminent rescan
                // surfaces every current child as a Create.
                ws.dir_baselines.insert(
                    new_fd,
                    DirBaseline {
                        path: new_path.clone(),
                        entries: BTreeMap::new(),
                    },
                );
                tracing::info!(
                    %command.session,
                    seq = command.seq,
                    path = %new_path.display(),
                    new_fd,
                    "auto-added new dir to subtree watch + queued rescan",
                );
                to_scan.push(new_fd);
            }
        }

        if events.is_empty() {
            tracing::trace!(fd, "dir Write produced no entry-set delta");
            return;
        }
        let now_nanos = now_unix_nanos() as u64;
        let mut failed = 0u32;
        for op in events {
            let resp = shit_proto::HelperResponse::TreeMutation {
                session: command.session,
                seq: command.seq,
                op,
                ts_unix_nanos: now_nanos,
            };
            if let Err(e) = self.conn.send_response(&resp) {
                tracing::warn!(error = %e, "send TreeMutation failed");
                failed = failed.saturating_add(1);
            }
        }
        if failed > 0
            && let Some(ws) = self.watches.get_mut(&command)
        {
            ws.send_failures = ws.send_failures.saturating_add(failed);
        }
    }

    /// S29.3 — handle `NOTE_ATTRIB` on a tracked fd. Diff the current
    /// fstat against the meta baseline; if mode/uid/gid/mtime/size
    /// changed, emit `CapturedMetadataChange` and update the baseline.
    /// `NOTE_ATTRIB` also fires for atime-only updates (e.g., a read)
    /// which we deliberately ignore — atime isn't a user-visible
    /// mutation worth journaling.
    fn handle_attrib(&mut self, fd: RawFd) {
        let Some(command) = self.fd_to_command.get(&fd).copied() else {
            tracing::trace!(fd, "NOTE_ATTRIB for untracked fd; dropping");
            return;
        };
        let Some(ws) = self.watches.get_mut(&command) else {
            return;
        };
        // Directories also fire NOTE_ATTRIB on chmod; we skip dir
        // attribs for now (the planner doesn't have a MetadataChange
        // executor for dirs that's distinct from regular files, and
        // the chmod-undo smoke targets files).
        let Some((dev, inode, ft, _)) = fstat_vnode(fd) else {
            tracing::warn!(fd, "fstat failed during attrib handling");
            return;
        };
        if ft != FileType::Regular {
            tracing::trace!(fd, ?ft, "attrib on non-regular; skipping");
            return;
        }
        ws.acct.note_written((dev, inode));
        let Some(after) = fstat_meta(fd) else {
            tracing::warn!(fd, "fstat_meta failed during attrib handling");
            ws.acct.note_missing(
                (dev, inode),
                false,
                ws.subtree.path_for_fd(fd).map(path_to_string),
                "attribute change could not be read",
            );
            return;
        };
        let before = match ws.meta_baselines.get(&fd).cloned() {
            Some(b) => b,
            None => {
                // No baseline (shouldn't happen post-attach; could
                // race with detach). Take the current as baseline and
                // skip emission — we have nothing to compare to.
                ws.meta_baselines.insert(fd, after);
                ws.acct.note_missing(
                    (dev, inode),
                    false,
                    ws.subtree.path_for_fd(fd).map(path_to_string),
                    "attribute change had no pre-change metadata",
                );
                return;
            }
        };
        if before == after {
            tracing::trace!(fd, "attrib fired but baseline matches; ignoring");
            return;
        }
        let path = ws.subtree.path_for_fd(fd).map(|p| p.to_path_buf());
        let now_nanos = now_unix_nanos() as u64;
        let resp = shit_proto::HelperResponse::CapturedMetadataChange {
            session: command.session,
            seq: command.seq,
            dev,
            inode,
            path: path.as_deref().map(path_to_string),
            before: before.to_wire(),
            after: after.to_wire(),
            ts_unix_nanos: now_nanos,
        };
        if let Err(e) = self.conn.send_response(&resp) {
            tracing::warn!(error = %e, "send CapturedMetadataChange failed");
            ws.send_failures = ws.send_failures.saturating_add(1);
            return;
        }
        ws.meta_baselines.insert(fd, after);
        tracing::info!(
            %command.session,
            seq = command.seq,
            dev,
            inode,
            "CapturedMetadataChange sent",
        );
    }
}

/// Read `mode` bits for a path. Used by the dir-diff path to populate
/// `TreeOpWire::Create.mode` so the undo executor's `RecreatePath` can
/// chmod to the original perms.
fn file_mode_for(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some(meta.mode())
}

fn tracked_fds(subtree: &TrackedSubtree) -> Vec<RawFd> {
    // Iterate the owned entries directly. Scanning an assumed fd range
    // lost every watch whose kernel-assigned descriptor was >= 1024,
    // making readiness untruthful for large trees or helpers that
    // already held many descriptors.
    subtree.iter_entries().map(|(fd, _)| fd).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileType {
    Regular,
    Directory,
    Other,
}

/// fstat that also returns the file kind. register_subtree opens both
/// directories and files; only Regular files are valid pre-image
/// capture targets (pread on a directory returns EISDIR).
// st_dev as u64 is a no-op only under the FreeBSD 12+ ABI (OpenBSD i32, DragonFly u32).
#[allow(clippy::unnecessary_cast)]
fn fstat_vnode(fd: RawFd) -> Option<(u64, u64, FileType, u64)> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is expected valid; st is writable.
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return None;
    }
    let kind = match (st.st_mode as libc::mode_t) & libc::S_IFMT {
        libc::S_IFREG => FileType::Regular,
        libc::S_IFDIR => FileType::Directory,
        _ => FileType::Other,
    };
    Some((st.st_dev as u64, st.st_ino, kind, st.st_nlink as u64))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StatMeta {
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime_unix_nanos: i128,
    /// User-namespace xattrs read at the same point as the stat. Empty
    /// when the filesystem has none or the read failed. (W09.21)
    xattrs: std::collections::BTreeMap<String, Vec<u8>>,
    /// BSD `st_flags` (chflags bitmap). 0 means no flags set.
    flags: u32,
}

impl StatMeta {
    /// Convert to the wire shape the daemon expects.
    fn to_wire(&self) -> shit_proto::FileMetadataWire {
        shit_proto::FileMetadataWire {
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            size: self.size,
            mtime_unix_nanos: self.mtime_unix_nanos,
            xattrs: self.xattrs.clone(),
            flags: self.flags,
        }
    }
}

fn fstat_meta(fd: RawFd) -> Option<StatMeta> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return None;
    }
    #[cfg(target_os = "freebsd")]
    let (msec, mnsec) = (st.st_mtime as i128, st.st_mtime_nsec as i128);
    #[cfg(not(target_os = "freebsd"))]
    let (msec, mnsec) = (st.st_mtime as i128, st.st_mtime_nsec as i128);
    let mtime = msec.saturating_mul(1_000_000_000).saturating_add(mnsec);
    Some(StatMeta {
        mode: st.st_mode as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        size: st.st_size as u64,
        mtime_unix_nanos: mtime,
        xattrs: crate::capture::xattr::read_user_xattrs(fd),
        // M03.x.SETATTR — BSD st_flags (chflags bitmap). libc::stat on
        // FreeBSD exposes st_flags directly.
        flags: st.st_flags,
    })
}

/// W02.B.live-baseline step 2b — walk the tracked subtree, ship a
/// BaselineCaptured message for every regular file, then a
/// BaselineWalkComplete to tell the daemon the cwd's cache is ready.
///
/// Reuses the fds the kqueue walker already opened (via
/// [`TrackedSubtree::iter_entries`]) — we don't re-open files, just
/// pread their content through the existing fd. Each regular file
/// gets staged into the SCM_RIGHTS staging dir, blake3-hashed, and
/// shipped to the daemon for ingestion into the LiveBaseline cache.
///
/// Returns `(file_count, partial)`. `partial == true` means at least
/// one regular file in the subtree was skipped (read error, stat
/// failure, staging error, send error). The daemon's promote path
/// falls back to layer 3 (post-write NOTE_WRITE read, S24.4) for
/// inodes the baseline missed.
fn baseline_walk_and_emit(
    subtree: &TrackedSubtree,
    conn: &Conn,
    staging_dir_fd: RawFd,
    session: uuid::Uuid,
    cwd_path: &Path,
) -> (u64, bool, HashSet<(u64, u64)>) {
    let mut count = 0u64;
    let mut partial = false;
    let mut shipped = HashSet::new();

    for (fd, path) in subtree.iter_entries() {
        let Some((dev, inode, kind, _)) = fstat_vnode(fd) else {
            partial = true;
            continue;
        };
        if kind != FileType::Regular {
            // Dirs are watched but not baselined — their content is
            // their entry list, captured separately via S29.1 diff.
            continue;
        }

        let meta = match fstat_meta(fd) {
            Some(m) => m,
            None => {
                tracing::debug!(fd, "baseline: fstat_meta failed; skipping");
                partial = true;
                continue;
            }
        };

        // W07.A.1: stream-copy directly from the tracked fd into a
        // staging file. No `Vec<u8>` buffer.
        let (staging_fd, blob_hash, stored_bytes) =
            match stream_copy_to_staging(fd, staging_dir_fd, STREAM_COPY_CAP) {
                Ok(t) => t,
                Err(e) => {
                    tracing::debug!(
                        fd,
                        error = %e,
                        path = %path.display(),
                        "baseline: stream_copy_to_staging failed; skipping"
                    );
                    partial = true;
                    continue;
                }
            };

        let resp = HelperResponse::BaselineCaptured {
            session,
            cwd: path_to_string(cwd_path),
            dev,
            inode,
            path: path_to_string(path),
            blob_hash,
            stored_bytes,
            mode: meta.mode,
            uid: meta.uid,
            gid: meta.gid,
            mtime_unix_nanos: meta.mtime_unix_nanos,
            xattrs: meta.xattrs.clone(),
            fd_sent_via_scm: true,
        };

        if let Err(e) = conn.send_response_with_fd(&resp, staging_fd.as_raw_fd()) {
            tracing::warn!(error = %e, "baseline: send_response_with_fd failed");
            partial = true;
            continue;
        }
        shipped.insert((dev, inode));
        count += 1;
    }

    // Walker done. Notify the daemon so it flips this cwd's
    // BaselineCacheEntry from Pending → Ready.
    let complete = HelperResponse::BaselineWalkComplete {
        session,
        cwd: path_to_string(cwd_path),
        file_count: count,
        partial,
    };
    let complete_sent = match conn.send_response(&complete) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "baseline: BaselineWalkComplete send failed");
            false
        }
    };

    (count, partial, baseline_shipped(shipped, complete_sent))
}

/// The files whose baseline pre-image the daemon can use. Without the
/// completion marker the daemon's cache for the cwd is never marked
/// ready, so none of them counts.
fn baseline_shipped(shipped: HashSet<(u64, u64)>, complete_sent: bool) -> HashSet<(u64, u64)> {
    if complete_sent {
        shipped
    } else {
        HashSet::new()
    }
}

/// blake3 of the whole file behind `fd`, read with `pread` so the
/// fd's offset is left alone.
fn hash_fd(fd: RawFd) -> std::io::Result<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut off: libc::off_t = 0;
    loop {
        // SAFETY: `buf` is valid for `buf.len()` bytes; `fd` is a
        // tracked fd the pump owns.
        let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), off) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            break;
        }
        h.update(&buf[..n as usize]);
        off += n as libc::off_t;
    }
    Ok(*h.finalize().as_bytes())
}

fn final_snapshot_hash(fd: RawFd) -> Result<[u8; 32], String> {
    let before = fstat_meta(fd).ok_or_else(|| "cannot stat snapshot write fd".to_string())?;
    let hash = hash_fd(fd).map_err(|e| e.to_string())?;
    let after = fstat_meta(fd).ok_or_else(|| "cannot stat hashed snapshot write fd".to_string())?;
    if before.mtime_unix_nanos != after.mtime_unix_nanos || before.size != after.size {
        return Err("file changed while finalizing snapshot write hash".to_string());
    }
    Ok(hash)
}

fn path_to_string(p: &Path) -> String {
    shit_proto::wire_path::encode(p)
}

#[cfg(test)]
thread_local! {
    /// Test hook: make the attach-time listing of this directory fail.
    /// Per thread, so tests that attach on their own thread do not race.
    static FAIL_LISTING_FOR_TEST: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// The attach-time listing of a tracked directory.
fn attach_listing(
    dir_fd: RawFd,
    #[allow(unused_variables)] dir_path: &Path,
) -> std::io::Result<BTreeMap<std::ffi::OsString, DirEntryBaseline>> {
    #[cfg(test)]
    if FAIL_LISTING_FOR_TEST.with(|f| f.borrow().as_deref() == Some(dir_path)) {
        return Err(std::io::Error::from_raw_os_error(libc::EACCES));
    }
    read_dir_entries(dir_fd)
}

/// Read a directory's immediate child entries via a tracked dir fd,
/// returning `name → (dev, inode)`. Symlinks recorded as their own
/// inode (not the link target's). Errors swallowed.
///
/// B05 Phase C: uses fdopendir + fstatat against `dir_fd` rather
/// than absolute-path `std::fs::read_dir`, so it works under
/// `cap_enter(2)`. The caller already holds `dir_fd` as a tracked
/// kqueue watch fd (we dup before fdopendir to avoid losing the
/// original reference).
// st_dev as u64 is a no-op only under the FreeBSD 12+ ABI (OpenBSD i32, DragonFly u32).
#[allow(clippy::unnecessary_cast)]
fn read_dir_entries(
    dir_fd: RawFd,
) -> std::io::Result<BTreeMap<std::ffi::OsString, DirEntryBaseline>> {
    let mut out = BTreeMap::new();
    // SAFETY: dir_fd is alive (caller holds the OwnedFd in
    // TrackedSubtree). dup returns a fresh fd we own; fdopendir
    // takes it under DIR* control.
    let dup_fd = unsafe { libc::dup(dir_fd) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dir = unsafe { libc::fdopendir(dup_fd) };
    if dir.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }
    // CRITICAL: dup(2) shares the open file description (including the
    // file offset) with the source fd. After the attach-time baseline
    // read, the dir_fd's offset is at EOF. Subsequent read_dir_entries
    // calls would start from EOF and return nothing — so dir-diff
    // would miss every new entry. rewinddir resets the shared offset
    // back to 0. Caught by the freebsd-smoke CI run (amd64) where
    // mkdir-undo + touch-edit-undo both failed at TreeOpCreate; arm64
    // shit-fbsd hides this because its fdopendir is more lenient.
    unsafe { libc::rewinddir(dir) };
    loop {
        let entry_ptr = unsafe { libc::readdir(dir) };
        if entry_ptr.is_null() {
            break;
        }
        let entry = unsafe { &*entry_ptr };
        let name_len = unsafe { libc::strlen(entry.d_name.as_ptr()) };
        let name_bytes =
            unsafe { std::slice::from_raw_parts(entry.d_name.as_ptr().cast::<u8>(), name_len) };
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        // fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW) to get dev+inode
        // without following symlinks. NOFOLLOW matches the
        // symlink_metadata semantics the absolute-path version had.
        let name_c = match std::ffi::CString::new(name_bytes) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc =
            unsafe { libc::fstatat(dir_fd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            continue;
        }
        let name_os = std::ffi::OsString::from(std::ffi::OsStr::from_bytes(name_bytes));
        // W09.16.1 — for symlinks, capture readlink target so dir-diff
        // can later detect `ln -sf newtarget link` (same-name +
        // different-inode + old-kind-was-symlink) and emit
        // SymlinkRemoved with the OLD target.
        let symlink_target = if (st.st_mode as libc::mode_t) & libc::S_IFMT == libc::S_IFLNK {
            readlink_at(dir_fd, &name_c)
        } else {
            None
        };
        out.insert(
            name_os,
            DirEntryBaseline {
                dev: st.st_dev as u64,
                inode: st.st_ino,
                symlink_target,
                is_dir: (st.st_mode as libc::mode_t) & libc::S_IFMT == libc::S_IFDIR,
                birth_ns: stat_birth_ns(&st),
                mtime_ns: (st.st_mtime as i128) * 1_000_000_000 + st.st_mtime_nsec as i128,
            },
        );
    }
    unsafe { libc::closedir(dir) };
    Ok(out)
}

/// W09.16.1 — read a symlink target via `readlinkat(2)`, which is
/// the fd-relative form (capsicum-compatible). Returns the target
/// string as the kernel returned it (no canonicalization or symlink
/// chasing), or `None` if the entry isn't a symlink or readlink
/// fails. Buffer sized to PATH_MAX (1024 on FreeBSD); longer
/// targets get truncated, which we accept — the smoke surfaces the
/// limit if it ever becomes a problem.
fn readlink_at(dir_fd: RawFd, name: &std::ffi::CStr) -> Option<String> {
    let mut buf = [0u8; libc::PATH_MAX as usize];
    let n = unsafe {
        libc::readlinkat(
            dir_fd,
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if n < 0 {
        return None;
    }
    let n = n as usize;
    if n == 0 || n > buf.len() {
        return None;
    }
    // readlinkat doesn't NUL-terminate; the n bytes are the target.
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// What an entry's birth time says about when it was created, relative
/// to the attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Birth {
    /// Created after the attach began: born in the command.
    After,
    /// Created well before the attach: pre-existing.
    Before,
    /// No birth time, one too close to the attach to call, or one that
    /// may have been backdated. Kernel timestamps may lag the wall clock
    /// by a tick (or a second with `vfs.timestamp_precision=0`), so a
    /// file created just after the attach can carry a time just before
    /// it. And `utimes(2)` with an mtime older than the birth time moves
    /// the birth time back to that mtime (FreeBSD `setutimes`), which is
    /// what `tar x`, `cp -p`, `rsync -t` and `unzip` do to files they
    /// create. A birth time equal to the mtime is therefore no evidence.
    Unknown,
}

/// Slack for [`Birth::Unknown`].
const BIRTH_SLACK_NS: i128 = 1_000_000_000;

fn birth_evidence(birth_ns: Option<i128>, mtime_ns: i128, attached_at_ns: i128) -> Birth {
    match birth_ns {
        Some(b) if b <= 0 => Birth::Unknown,
        Some(b) if b >= attached_at_ns => Birth::After,
        Some(b) if b == mtime_ns => Birth::Unknown,
        Some(b) if b < attached_at_ns - BIRTH_SLACK_NS => Birth::Before,
        _ => Birth::Unknown,
    }
}

/// Birth time from a `stat` in ns since the epoch. `None` where the
/// platform or file system has none.
fn stat_birth_ns(st: &libc::stat) -> Option<i128> {
    #[cfg(test)]
    if BIRTH_UNKNOWN_FOR_TEST.with(|f| f.get()) {
        return None;
    }
    #[cfg(target_os = "freebsd")]
    {
        Some((st.st_birthtime as i128) * 1_000_000_000 + st.st_birthtime_nsec as i128)
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = st;
        None
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook: report no birth time, as a file system without one
    /// would. The pump runs on its own thread, so tests that drive a
    /// `PumpState` directly set this on their own thread.
    static BIRTH_UNKNOWN_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn now_unix_nanos() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

/// Classify a directory child's `FileKind` for the wire via
/// `fstatat(dir_fd, name, AT_SYMLINK_NOFOLLOW)` — fd-relative ops
/// work under capsicum, unlike absolute-path `stat`. W03.B
/// surfaced this: under default-on cap_enter, an earlier
/// absolute-path version returned `ENOTCAPABLE`, fell through to
/// `Regular`, and caused S29.2 to treat new dirs as files (missing
/// every `cp -r` event under dst).
///
/// Recognize special files so they take the directory-diff path
/// without opening them as content sources.
fn file_kind_at(dir_fd: RawFd, name: &std::ffi::OsStr) -> shit_proto::FileKindWire {
    use shit_proto::FileKindWire as K;
    let name_c = match std::ffi::CString::new(name.as_bytes()) {
        Ok(c) => c,
        Err(_) => return K::Regular,
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: dir_fd is alive per caller (held in TrackedSubtree);
    // name_c is NUL-terminated; st is writable.
    let rc = unsafe { libc::fstatat(dir_fd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return K::Regular;
    }
    match (st.st_mode as libc::mode_t) & libc::S_IFMT {
        libc::S_IFDIR => K::Directory,
        libc::S_IFLNK => K::Symlink,
        libc::S_IFIFO => K::Fifo,
        libc::S_IFSOCK => K::Socket,
        libc::S_IFBLK => K::BlockDevice,
        libc::S_IFCHR => K::CharDevice,
        _ => K::Regular,
    }
}

/// Handle the request_loop holds. Cheaply cloneable.
#[derive(Clone)]
pub struct CaptureControl {
    tx: SyncSender<ControlMsg>,
}

impl CaptureControl {
    /// B05.10: caller provides `cwd_path` directly (forwarded from the
    /// shell hook via WatchTree). Empty string falls back to the
    /// legacy sysctl(KERN_PROC_CWD) resolver for the helper's-own-pid
    /// path; cross-pid resolves are blocked under cap_enter so that
    /// path effectively requires `cwd_path` to be non-empty.
    pub fn on_watch_tree(
        &self,
        session: Uuid,
        command_seq: u64,
        root_pid: u32,
        cwd_path: &str,
        snapshot: Option<shit_proto::ZfsSnapshotRef>,
    ) -> Result<(), CaptureAttachError> {
        let path = if !cwd_path.is_empty() {
            PathBuf::from(cwd_path)
        } else {
            match super::cwd::resolve_pid_cwd(root_pid) {
                Some(p) => p,
                None => {
                    return Err(CaptureAttachError::CwdUnavailable { root_pid });
                }
            }
        };
        let msg = ControlMsg::Attach {
            command: CommandId {
                session,
                seq: command_seq,
            },
            root_path: path,
            snapshot,
        };
        // Enqueue only. The pump performs registration and the baseline
        // walk and then sends WatchTreeReady or WatchTreeFailed itself, so
        // the request loop never blocks on a slow attach. The daemon's
        // WaitWatchReady timeout is the only time bound.
        self.tx.try_send(msg).map_err(|err| match err {
            TrySendError::Full(_) => CaptureAttachError::ControlChannelFull,
            TrySendError::Disconnected(_) => CaptureAttachError::ControlChannelClosed,
        })
    }

    /// Offer a detach to the pump. For `Queued` and `Deferred` the pump
    /// sends `UnwatchTreeFlushed` after handling it; for `PumpGone` the
    /// caller must.
    pub fn on_unwatch_tree(&self, session: Uuid, command_seq: u64) -> super::DetachOutcome {
        // AU16 — same logging treatment as on_watch_tree.
        let outcome = super::offer_detach(
            &self.tx,
            ControlMsg::Detach {
                command: CommandId {
                    session,
                    seq: command_seq,
                },
            },
        );
        if outcome != super::DetachOutcome::Queued {
            tracing::warn!(
                %session,
                command_seq,
                ?outcome,
                "bsd capture control channel full or closed at UnwatchTree"
            );
        }
        outcome
    }

    /// Signal the pump thread to exit. Best-effort: shutdown is
    /// called during teardown where the pump may already be gone;
    /// a silent drop here is the right semantics (matches the
    /// macOS sibling at capture/macos.rs:150-152).
    pub fn shutdown(&self) {
        let _ = self.tx.try_send(ControlMsg::Shutdown);
    }
}

/// Spawn the BSD capture pump. Returns a control handle for the
/// request loop to drive watches, plus the join handle so the
/// caller can wait for the pump to exit.
pub fn spawn(
    conn: Arc<Conn>,
    staging_dir: PathBuf,
    slash_fd: Option<Arc<OwnedFd>>,
) -> std::io::Result<(CaptureControl, JoinHandle<()>)> {
    std::fs::create_dir_all(&staging_dir)?;
    // B05 Phase C: pre-open the staging dir as O_DIRECTORY so
    // stream_copy_to_staging can use openat under cap_enter.
    let staging_dir_fd = {
        use std::os::fd::FromRawFd;
        let cpath = std::ffi::CString::new(staging_dir.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "staging path NUL")
        })?;
        let raw = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Arc::new(unsafe { OwnedFd::from_raw_fd(raw) })
    };
    // Single shared kqueue: the drain thread reads events, the pump
    // thread calls `register_subtree` to add new fd watches. Both
    // operations on the same fd are thread-safe at the kernel level.
    let kq = Arc::new(kqueue_init().map_err(std::io::Error::other)?);
    let drain_session = spawn_drain(Arc::clone(&kq), 4096).map_err(std::io::Error::other)?;
    let (ctrl_tx, ctrl_rx) = sync_channel::<ControlMsg>(64);
    let handle = std::thread::Builder::new()
        .name("shit-bsd-capture-pump".to_string())
        .spawn(move || pump(kq, drain_session, conn, staging_dir_fd, ctrl_rx, slash_fd))?;
    Ok((CaptureControl { tx: ctrl_tx }, handle))
}

/// Bound on handling a command's pending kqueue events at detach. A
/// pre-image read is the slow step, so this leaves room for a large tail
/// inside the daemon's 5 s close barrier.
const DETACH_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// Handle every event the kernel or the drain channel held when this was
/// called, then return. See [`crate::kqueue::DrainHandle::request_flush`]
/// for why the marker is behind all of them.
fn drain_pending_events(
    drain_session: &DrainSession,
    state: &mut PumpState,
    token: u32,
) -> Result<(), String> {
    drain_session
        .handle
        .request_flush(token)
        .map_err(|e| format!("kqueue flush request failed: {e}"))?;
    let deadline = std::time::Instant::now() + DETACH_FLUSH_TIMEOUT;
    drain_until_marker(&drain_session.events, token, deadline, |fd, kind| {
        state.handle_vnode(fd, kind);
    })
}

/// Hand vnode events to `on_vnode` until the marker for `token`, or until
/// `deadline`. The deadline is checked before each event, since a receive
/// with no time left still returns one that is queued, and a busy queue
/// would otherwise never time out.
fn drain_until_marker(
    events: &Receiver<DrainEvent>,
    token: u32,
    deadline: std::time::Instant,
    mut on_vnode: impl FnMut(RawFd, VnodeEventKind),
) -> Result<(), String> {
    loop {
        let wait = deadline.saturating_duration_since(std::time::Instant::now());
        if wait.is_zero() {
            return Err(format!(
                "kqueue flush timed out after {DETACH_FLUSH_TIMEOUT:?}"
            ));
        }
        match events.recv_timeout(wait) {
            Ok(DrainEvent::Vnode { fd, kind, .. }) => on_vnode(fd, kind),
            Ok(DrainEvent::Proc { .. }) => {}
            Ok(DrainEvent::Flushed { token: got }) if got == token => return Ok(()),
            Ok(DrainEvent::Flushed { .. }) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!(
                    "kqueue flush timed out after {DETACH_FLUSH_TIMEOUT:?}"
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("kqueue drain thread stopped".to_string());
            }
        }
    }
}

fn pump(
    kq: Arc<KqueueFd>,
    drain_session: DrainSession,
    conn: Arc<Conn>,
    staging_dir_fd: Arc<OwnedFd>,
    ctrl_rx: Receiver<ControlMsg>,
    slash_fd: Option<Arc<OwnedFd>>,
) {
    let mut state = PumpState::new(staging_dir_fd, conn, Arc::clone(&kq), slash_fd);
    let mut flush_token = 0u32;
    loop {
        // Try a control command first (low latency for watch/unwatch).
        match ctrl_rx.try_recv() {
            Ok(ControlMsg::Attach {
                command,
                root_path,
                snapshot,
            }) => {
                let result = state.attach(&kq, command, &root_path, snapshot);
                if let Err(e) = &result {
                    // Release anything a partial attach left behind
                    // before reporting failure (no-op when nothing was
                    // inserted).
                    state.detach(command);
                    tracing::error!(
                        err = %e,
                        %command.session,
                        seq = command.seq,
                        path = %root_path.display(),
                        "BSD watch attach failed"
                    );
                }
                let resp = attach_response(command, &result);
                if let Err(e) = state.conn.send_response(&resp) {
                    tracing::warn!(
                        err = %e,
                        %command.session,
                        seq = command.seq,
                        "attach outcome send failed; daemon wait will time out"
                    );
                }
                continue;
            }
            Ok(ControlMsg::Detach { command }) => {
                // Close barrier: handle what is pending while the fd
                // mappings still attribute it to this command. detach
                // clears them, so anything handled later would be lost.
                flush_token = flush_token.wrapping_add(1) & libc::NOTE_FFLAGSMASK;
                let snapshot = state
                    .watches
                    .get(&command)
                    .is_some_and(|ws| ws.snapshot.is_some());
                let drain_ok = match drain_pending_events(&drain_session, &mut state, flush_token) {
                    Ok(()) => true,
                    Err(detail) => {
                        tracing::warn!(
                            %command.session,
                            seq = command.seq,
                            %detail,
                            "bsd capture flush incomplete at detach"
                        );
                        let observation = HelperResponse::CaptureRefused {
                            session: command.session,
                            seq: command.seq,
                            path: None,
                            detail: format!("capture tail may be missing: {detail}"),
                        };
                        if let Err(e) = state.conn.send_response(&observation) {
                            tracing::warn!(err = %e, "CaptureRefused observation send failed");
                        }
                        false
                    }
                };
                let detached_complete = state.detach(command);
                if snapshot && (!drain_ok || !detached_complete) {
                    // A flush marker would clear the daemon's durable
                    // refusal. Lost observations must never permit that.
                    continue;
                }
                // After detach the pump attributes nothing more to this
                // command, and every response it sent for the command is
                // already on the wire ahead of this marker.
                let flushed = HelperResponse::UnwatchTreeFlushed {
                    session: command.session,
                    command_seq: command.seq,
                };
                if let Err(e) = state.conn.send_response(&flushed) {
                    tracing::warn!(
                        err = %e,
                        %command.session,
                        seq = command.seq,
                        "UnwatchTreeFlushed send failed; daemon close will time out"
                    );
                }
                continue;
            }
            Ok(ControlMsg::Shutdown) => {
                tracing::info!("bsd capture pump shutdown requested");
                drop(drain_session);
                return;
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                tracing::info!("control channel closed; pump exiting");
                drop(drain_session);
                return;
            }
        }
        // Then a drain event (block with a short timeout so control
        // commands stay responsive).
        match drain_session.events.recv_timeout(Duration::from_millis(50)) {
            Ok(DrainEvent::Vnode { fd, kind, .. }) => {
                state.handle_vnode(fd, kind);
            }
            Ok(DrainEvent::Proc { .. }) => {
                // S24.B doesn't act on proc events; S24's tree-tracking
                // story for descendants lands later.
            }
            // A marker whose flush already gave up.
            Ok(DrainEvent::Flushed { .. }) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                tracing::warn!("drain channel disconnected; pump exiting");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pump state driven by hand on the test thread, with the daemon
    /// end of its connection.
    fn hand_driven_state(dir: &Path) -> (PumpState, Arc<KqueueFd>, Conn) {
        use std::os::fd::FromRawFd;
        let (conn_a, conn_b) = crate::ipc::socketpair().expect("socketpair");
        let kq = Arc::new(crate::kqueue::init().expect("kqueue init"));
        let cpath = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        let raw = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        assert!(raw >= 0);
        let staging_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
        let state = PumpState::new(staging_fd, Arc::new(conn_a), Arc::clone(&kq), None);
        (state, kq, conn_b)
    }

    fn tracked_fd(state: &PumpState, cmd: CommandId, path: &Path) -> RawFd {
        state.watches[&cmd]
            .subtree
            .iter_entries()
            .find(|(_, p)| *p == path)
            .map(|(fd, _)| fd)
            .unwrap_or_else(|| panic!("{} is not tracked", path.display()))
    }

    /// Detach `cmd`, close the helper end, and return every
    /// CaptureRefused detail the daemon end received.
    fn refusals_at_detach(mut state: PumpState, cmd: CommandId, daemon: Conn) -> Vec<String> {
        state.detach(cmd);
        drop(state);
        let mut details = Vec::new();
        while let Ok((resp, _)) = daemon.recv_response_with_fd() {
            if let HelperResponse::CaptureRefused { detail, .. } = resp {
                details.push(detail);
            }
        }
        details
    }

    fn command(n: u128) -> CommandId {
        CommandId {
            session: Uuid::from_u128(n),
            seq: 1,
        }
    }

    #[test]
    fn directory_diff_recognizes_a_fifo_without_opening_it() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = std::ffi::CString::new(dir.path().join("pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        let fd = std::fs::File::open(dir.path()).unwrap();
        assert_eq!(
            file_kind_at(fd.as_raw_fd(), std::ffi::OsStr::new("pipe")),
            shit_proto::FileKindWire::Fifo
        );
    }

    /// R3 slice B review item 3. A directory whose attach-time listing
    /// failed has an empty baseline, so without a birth time a file
    /// found in it later cannot be told apart from one the listing
    /// missed. Writing such a file must leave strict mode a loss to
    /// report, not a birth.
    #[test]
    fn file_under_a_failed_listing_is_not_born() {
        BIRTH_UNKNOWN_FOR_TEST.with(|f| f.set(true));
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("old"), b"pre-existing").unwrap();
        let (mut state, kq, daemon) = hand_driven_state(dir.path());
        let cmd = command(78);
        FAIL_LISTING_FOR_TEST.with(|f| *f.borrow_mut() = Some(sub.clone()));
        state.attach(&kq, cmd, &root, None).unwrap();
        FAIL_LISTING_FOR_TEST.with(|f| *f.borrow_mut() = None);
        std::fs::write(sub.join("new"), b"").unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &sub));
        std::fs::write(sub.join("new"), b"written").unwrap();
        let new_fd = tracked_fd(&state, cmd, &sub.join("new"));
        state.handle_vnode(new_fd, VnodeEventKind::Write);
        let details = refusals_at_detach(state, cmd, daemon);
        BIRTH_UNKNOWN_FOR_TEST.with(|f| f.set(false));
        assert!(
            details.iter().any(|d| d.contains("not listed completely")),
            "a write under a failed listing was taken as a birth: {details:?}"
        );
    }

    /// B6: a write to a file the command's ZFS snapshot holds (same
    /// device, there at attach) is answered with `SnapshotPreImage`
    /// before the final write hash; a snapshot of another device
    /// leaves the read-time path in charge.
    #[test]
    fn write_to_a_snapshotted_file_sends_a_snapshot_pre_image() {
        use std::os::unix::fs::MetadataExt;
        for same_dev in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            std::fs::create_dir_all(&root).unwrap();
            let f = root.join("f");
            std::fs::write(&f, b"before").unwrap();
            let dev = std::fs::metadata(&root).unwrap().dev();
            let (mut state, kq, daemon) = hand_driven_state(dir.path());
            let cmd = command(90);
            let snap = shit_proto::ZfsSnapshotRef {
                dataset: "pool/w".into(),
                name: "shitd-x".into(),
                mountpoint: path_to_string(dir.path()),
                dev: if same_dev { dev } else { dev ^ 1 },
            };
            state.attach(&kq, cmd, &root, Some(snap)).unwrap();
            std::fs::write(&f, b"after").unwrap();
            let fd = tracked_fd(&state, cmd, &f);
            state.handle_vnode(fd, VnodeEventKind::Write);
            std::fs::write(&f, b"final contents").unwrap();
            state.handle_vnode(fd, VnodeEventKind::Write);
            assert!(state.detach(cmd));
            drop(state);
            let mut snapshot_pre = Vec::new();
            let mut final_hashes = Vec::new();
            let mut fd_pre = 0;
            let mut refusals = Vec::new();
            while let Ok((resp, _)) = daemon.recv_response_with_fd() {
                match resp {
                    HelperResponse::SnapshotPreImage {
                        path, is_delete, ..
                    } => snapshot_pre.push((path, is_delete)),
                    HelperResponse::SnapshotPostHash { hash, .. } => final_hashes.push(hash),
                    HelperResponse::CapturedPreImage { .. } => fd_pre += 1,
                    HelperResponse::CaptureRefused { detail, .. } => refusals.push(detail),
                    _ => {}
                }
            }
            if same_dev {
                assert_eq!(snapshot_pre, vec![(path_to_string(&f), false)]);
                assert_eq!(
                    final_hashes,
                    vec![*blake3::hash(b"final contents").as_bytes()]
                );
                assert_eq!(fd_pre, 0);
                assert!(refusals.is_empty(), "{refusals:?}");
            } else {
                assert!(snapshot_pre.is_empty(), "{snapshot_pre:?}");
                assert!(final_hashes.is_empty());
                assert_eq!(fd_pre, 1);
            }
        }
    }

    #[test]
    fn snapshot_write_through_a_new_alias_uses_its_original_name() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let a = root.join("a");
        let b = root.join("b");
        std::fs::write(&a, b"before").unwrap();
        let dev = a.metadata().unwrap().dev();

        let (mut state, kq, daemon) = hand_driven_state(dir.path());
        let cmd = command(91);
        state
            .attach(
                &kq,
                cmd,
                &root,
                Some(shit_proto::ZfsSnapshotRef {
                    dataset: "pool/w".into(),
                    name: "fixture".into(),
                    mountpoint: path_to_string(dir.path()),
                    dev,
                }),
            )
            .unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &root));
        std::fs::write(&b, b"edited").unwrap();
        state.handle_vnode(tracked_fd(&state, cmd, &b), VnodeEventKind::Write);
        assert!(state.detach(cmd));
        drop(state);

        let mut paths = Vec::new();
        while let Ok((response, _)) = daemon.recv_response_with_fd() {
            if let HelperResponse::SnapshotPreImage {
                path,
                is_delete: false,
                ..
            } = response
            {
                paths.push(path);
            }
        }
        assert_eq!(paths, vec![path_to_string(&a)]);
    }

    #[test]
    fn snapshot_delete_after_rename_uses_the_original_name_once() {
        use std::os::unix::fs::MetadataExt;
        for original_first in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("root");
            std::fs::create_dir(&root).unwrap();
            let original = root.join("original");
            let renamed = root.join("renamed");
            std::fs::write(&original, b"before").unwrap();
            let meta = original.metadata().unwrap();
            let (mut state, kq, daemon) = hand_driven_state(dir.path());
            let cmd = command(92);
            state
                .attach(
                    &kq,
                    cmd,
                    &root,
                    Some(shit_proto::ZfsSnapshotRef {
                        dataset: "pool/w".into(),
                        name: "fixture".into(),
                        mountpoint: path_to_string(dir.path()),
                        dev: meta.dev(),
                    }),
                )
                .unwrap();
            let original_fd = tracked_fd(&state, cmd, &original);
            std::fs::rename(&original, &renamed).unwrap();
            state.handle_dir_change(cmd, tracked_fd(&state, cmd, &root));
            let renamed_fd = tracked_fd(&state, cmd, &renamed);
            std::fs::remove_file(&renamed).unwrap();
            let fds = if original_first {
                [original_fd, renamed_fd]
            } else {
                [renamed_fd, original_fd]
            };
            for fd in fds {
                state.handle_vnode(fd, VnodeEventKind::Delete);
            }
            assert!(
                state.detach(cmd),
                "the renamed file has a snapshot pre-image"
            );
            drop(state);

            let mut deletes = Vec::new();
            while let Ok((response, _)) = daemon.recv_response_with_fd() {
                if let HelperResponse::SnapshotPreImage {
                    path,
                    inode,
                    is_delete: true,
                    ..
                } = response
                {
                    deletes.push((path, inode));
                }
            }
            assert_eq!(deletes, vec![(path_to_string(&original), meta.ino())]);
        }
    }

    /// With a birth time, a file created after the attach is born even
    /// in a directory whose listing failed.
    #[cfg(target_os = "freebsd")]
    #[test]
    fn file_born_after_the_attach_is_born_under_a_failed_listing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let (mut state, kq, daemon) = hand_driven_state(dir.path());
        let cmd = command(80);
        FAIL_LISTING_FOR_TEST.with(|f| *f.borrow_mut() = Some(sub.clone()));
        state.attach(&kq, cmd, &root, None).unwrap();
        FAIL_LISTING_FOR_TEST.with(|f| *f.borrow_mut() = None);
        std::fs::write(sub.join("new"), b"").unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &sub));
        std::fs::write(sub.join("new"), b"written").unwrap();
        let new_fd = tracked_fd(&state, cmd, &sub.join("new"));
        state.handle_vnode(new_fd, VnodeEventKind::Write);
        let details = refusals_at_detach(state, cmd, daemon);
        assert!(details.is_empty(), "{details:?}");
    }

    /// #234 item 2. A pre-existing file renamed in from outside the
    /// watched tree shows up in a listed directory's diff. It was not
    /// born, and writing it loses its old content.
    #[cfg(target_os = "freebsd")]
    #[test]
    fn file_moved_in_from_outside_the_tree_is_not_born() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("f"), b"").unwrap();
        // Written after its birth, so its birth time is not its mtime
        // (which is what a utimes backdate would leave).
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(outside.join("f"), b"old content").unwrap();
        let (mut state, kq, daemon) = hand_driven_state(dir.path());
        let cmd = command(81);
        state.attach(&kq, cmd, &root, None).unwrap();
        // The file predates the attach by more than the slack.
        state.watches.get_mut(&cmd).unwrap().attached_at_ns += 2 * BIRTH_SLACK_NS;
        std::fs::rename(outside.join("f"), root.join("f")).unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &root));
        std::fs::write(root.join("f"), b"new content").unwrap();
        let f_fd = tracked_fd(&state, cmd, &root.join("f"));
        state.handle_vnode(f_fd, VnodeEventKind::Write);
        let details = refusals_at_detach(state, cmd, daemon);
        assert!(
            details.iter().any(|d| d.contains("rename")),
            "a file moved in from outside was taken as a birth: {details:?}"
        );
    }

    /// #234 item 1. `register_subtree` stops at the depth limit, so a
    /// directory below it is listed by its parent but never walked.
    /// Absence from a listing then proves nothing: a file moved up from
    /// below the limit into a listed directory was not born.
    #[test]
    fn directory_past_the_depth_limit_is_unwalked() {
        BIRTH_UNKNOWN_FOR_TEST.with(|f| f.set(true));
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let mut deep = root.clone();
        for i in 1..=DEFAULT_DEPTH + 1 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f"), b"old content").unwrap();
        let (mut state, kq, daemon) = hand_driven_state(dir.path());
        let cmd = command(82);
        state.attach(&kq, cmd, &root, None).unwrap();
        assert!(!state.watches[&cmd].acct.listing_complete());
        std::fs::rename(deep.join("f"), root.join("f")).unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &root));
        std::fs::write(root.join("f"), b"new content").unwrap();
        let f_fd = tracked_fd(&state, cmd, &root.join("f"));
        state.handle_vnode(f_fd, VnodeEventKind::Write);
        let details = refusals_at_detach(state, cmd, daemon);
        BIRTH_UNKNOWN_FOR_TEST.with(|f| f.set(false));
        assert!(
            details.iter().any(|d| d.contains("not listed completely")),
            "a file from below the depth limit was taken as a birth: {details:?}"
        );
    }

    /// A directory that may have been moved in from outside the walk
    /// (no birth evidence) is not a complete listing, even in a listed
    /// parent: a pre-existing file inside it written in the command is
    /// loss, not a birth.
    #[test]
    fn directory_moved_in_without_birth_evidence_is_not_listed() {
        BIRTH_UNKNOWN_FOR_TEST.with(|f| f.set(true));
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(outside.join("d")).unwrap();
        std::fs::write(outside.join("d/f"), b"old content").unwrap();
        let (mut state, kq, daemon) = hand_driven_state(dir.path());
        let cmd = command(83);
        state.attach(&kq, cmd, &root, None).unwrap();
        assert!(state.watches[&cmd].acct.listing_complete());
        std::fs::rename(outside.join("d"), root.join("d")).unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &root));
        let d_fd = tracked_fd(&state, cmd, &root.join("d"));
        assert!(!state.watches[&cmd].listed_dirs.contains(&d_fd));
        std::fs::write(root.join("d/f"), b"new content").unwrap();
        let f_fd = tracked_fd(&state, cmd, &root.join("d/f"));
        state.handle_vnode(f_fd, VnodeEventKind::Write);
        let details = refusals_at_detach(state, cmd, daemon);
        BIRTH_UNKNOWN_FOR_TEST.with(|f| f.set(false));
        assert!(
            details.iter().any(|d| d.contains("not listed completely")),
            "a file inside a moved-in directory was taken as a birth: {details:?}"
        );
    }

    /// A directory created in the command is a complete listing.
    #[cfg(target_os = "freebsd")]
    #[test]
    fn directory_born_in_the_command_is_listed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let (mut state, kq, _daemon) = hand_driven_state(dir.path());
        let cmd = command(84);
        state.attach(&kq, cmd, &root, None).unwrap();
        std::fs::create_dir(root.join("d")).unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &root));
        let d_fd = tracked_fd(&state, cmd, &root.join("d"));
        assert!(state.watches[&cmd].listed_dirs.contains(&d_fd));
        assert!(state.watches[&cmd].acct.listing_complete());
    }

    /// `tar x` and `cp -p` backdate the birth time of files they create
    /// to the archived mtime. Such a file is not counted as arriving
    /// from outside the walk, and absence from the complete listing
    /// proves its birth.
    #[cfg(target_os = "freebsd")]
    #[test]
    fn backdated_new_file_is_not_a_rename_in() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let (mut state, kq, daemon) = hand_driven_state(dir.path());
        let cmd = command(85);
        state.attach(&kq, cmd, &root, None).unwrap();
        let f = root.join("f");
        std::fs::write(&f, b"extracted").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(86_400);
        std::fs::File::options()
            .write(true)
            .open(&f)
            .unwrap()
            .set_modified(old)
            .unwrap();
        state.handle_dir_change(cmd, tracked_fd(&state, cmd, &root));
        // A later write with no evidence: born, so not loss.
        std::fs::write(&f, b"appended").unwrap();
        state.handle_vnode(tracked_fd(&state, cmd, &f), VnodeEventKind::Write);
        let details = refusals_at_detach(state, cmd, daemon);
        assert!(details.is_empty(), "{details:?}");
    }

    #[test]
    fn birth_time_is_judged_against_the_attach_with_slack() {
        let at = 100 * BIRTH_SLACK_NS;
        let m = at + 5; // written after its birth
        assert_eq!(birth_evidence(Some(at), m, at), Birth::After);
        assert_eq!(birth_evidence(Some(at + 1), m, at), Birth::After);
        assert_eq!(birth_evidence(Some(at - 1), m, at), Birth::Unknown);
        assert_eq!(
            birth_evidence(Some(at - BIRTH_SLACK_NS), m, at),
            Birth::Unknown
        );
        let old = at - BIRTH_SLACK_NS - 1;
        assert_eq!(birth_evidence(Some(old), m, at), Birth::Before);
        // utimes backdates the birth to the mtime: no evidence either way.
        assert_eq!(birth_evidence(Some(old), old, at), Birth::Unknown);
        assert_eq!(birth_evidence(None, m, at), Birth::Unknown);
        assert_eq!(birth_evidence(Some(0), m, at), Birth::Unknown);
        assert_eq!(birth_evidence(Some(-1), m, at), Birth::Unknown);
    }

    #[test]
    fn drain_times_out_while_events_keep_arriving() {
        let (tx, rx) = sync_channel::<DrainEvent>(16);
        let feeder = std::thread::spawn(move || {
            while tx
                .send(DrainEvent::Vnode {
                    fd: 3,
                    kind: VnodeEventKind::Write,
                    fflags: 0,
                })
                .is_ok()
            {}
        });
        let deadline = std::time::Instant::now() + Duration::from_millis(50);
        let mut handled = 0u64;
        let result = drain_until_marker(&rx, 1, deadline, |_, _| handled += 1);
        assert!(result.unwrap_err().contains("timed out"));
        assert!(handled > 0);
        drop(rx);
        feeder.join().unwrap();
    }

    #[test]
    fn full_channel_defers_the_detach_so_the_watch_still_ends() {
        use super::super::DetachOutcome;
        let (tx, rx) = sync_channel::<ControlMsg>(1);
        let control = CaptureControl { tx };
        let session = Uuid::nil();
        assert_eq!(control.on_unwatch_tree(session, 1), DetachOutcome::Queued);
        assert_eq!(control.on_unwatch_tree(session, 2), DetachOutcome::Deferred);
        let mut seqs = Vec::new();
        for _ in 0..2 {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                ControlMsg::Detach { command } => seqs.push(command.seq),
                _ => panic!("expected detach"),
            }
        }
        seqs.sort_unstable();
        assert_eq!(seqs, [1, 2]);
        drop(rx);
        assert_eq!(control.on_unwatch_tree(session, 3), DetachOutcome::PumpGone);
    }

    /// The close barrier's contract: every capture for a command is on
    /// the wire ahead of its `UnwatchTreeFlushed`. Deletes land in the
    /// kqueue, then the detach arrives while they are still queued.
    #[test]
    fn detach_journals_queued_tail_before_the_flushed_marker() {
        const FILES: usize = 64;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        for i in 0..FILES {
            std::fs::write(root.join(format!("f{i}")), b"payload").unwrap();
        }
        let (helper, daemon) = crate::ipc::socketpair().unwrap();
        let (control, _pump) = spawn(Arc::new(helper), dir.path().join("staging"), None).unwrap();
        let session = Uuid::from_u128(77);
        control
            .on_watch_tree(session, 1, std::process::id(), root.to_str().unwrap(), None)
            .unwrap();
        // The attach streams baseline responses ahead of its outcome.
        loop {
            match daemon.recv_response_with_fd().unwrap().0 {
                HelperResponse::WatchTreeReady { .. } => break,
                HelperResponse::WatchTreeFailed { reason, .. } => panic!("attach: {reason}"),
                _ => {}
            }
        }
        for i in 0..FILES {
            std::fs::remove_file(root.join(format!("f{i}"))).unwrap();
        }
        assert_eq!(
            control.on_unwatch_tree(session, 1),
            super::super::DetachOutcome::Queued
        );
        let mut captured = std::collections::BTreeSet::new();
        loop {
            let (resp, _fd) = daemon.recv_response_with_fd().unwrap();
            match resp {
                HelperResponse::UnwatchTreeFlushed { .. } => break,
                HelperResponse::CapturedPreImage { inode, .. } => {
                    captured.insert(inode);
                }
                _ => {}
            }
        }
        assert_eq!(
            captured.len(),
            FILES,
            "the marker overtook the tail: {captured:?}"
        );
    }

    #[test]
    fn watch_tree_enqueues_and_returns_without_waiting() {
        let (tx, rx) = sync_channel::<ControlMsg>(1);
        let control = CaptureControl { tx };
        let session = Uuid::nil();

        // Returns immediately even though nothing has consumed the Attach.
        control
            .on_watch_tree(session, 17, 4242, "/tmp/capture-root", None)
            .expect("enqueue should not wait for the pump");

        let ControlMsg::Attach {
            command, root_path, ..
        } = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("capture pump should receive attach")
        else {
            panic!("expected attach control message");
        };
        assert_eq!(command.session, session);
        assert_eq!(command.seq, 17);
        assert_eq!(root_path, PathBuf::from("/tmp/capture-root"));
    }

    #[test]
    fn watch_tree_reports_a_full_control_channel() {
        let (tx, _rx) = sync_channel::<ControlMsg>(1);
        let control = CaptureControl { tx };
        control
            .on_watch_tree(Uuid::nil(), 1, 1, "/tmp/a", None)
            .expect("first enqueue");
        let second = control.on_watch_tree(Uuid::nil(), 2, 1, "/tmp/b", None);
        assert!(matches!(
            second,
            Err(CaptureAttachError::ControlChannelFull)
        ));
    }

    #[test]
    fn attach_success_is_reported_as_watch_tree_ready() {
        let command = CommandId {
            session: Uuid::nil(),
            seq: 31,
        };
        assert_eq!(
            attach_response(command, &Ok(())),
            HelperResponse::WatchTreeReady {
                session: Uuid::nil(),
                command_seq: 31,
            }
        );
    }

    #[test]
    fn attach_failure_is_reported_as_watch_tree_failed() {
        let command = CommandId {
            session: Uuid::nil(),
            seq: 23,
        };
        let err = CaptureAttachError::RegisterSubtree {
            root_path: PathBuf::from("/missing/capture-root"),
            source: KqueueError::NotImplemented("test attach failure"),
        };
        match attach_response(command, &Err(err)) {
            HelperResponse::WatchTreeFailed {
                session,
                command_seq,
                reason,
            } => {
                assert_eq!(session, Uuid::nil());
                assert_eq!(command_seq, 23);
                assert!(reason.contains("/missing/capture-root"), "{reason}");
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn watch_tree_reports_a_closed_control_channel() {
        let (tx, rx) = sync_channel::<ControlMsg>(1);
        drop(rx);
        let control = CaptureControl { tx };

        let result = control.on_watch_tree(Uuid::nil(), 29, 6262, "/tmp/capture-root", None);
        assert!(matches!(
            result,
            Err(CaptureAttachError::ControlChannelClosed)
        ));
    }

    #[test]
    fn fstat_returns_regular_for_open_file_and_directory_for_open_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probe");
        std::fs::write(&path, b"x").unwrap();
        let f = std::fs::File::open(&path).unwrap();
        let (dev, inode, kind, _) = fstat_vnode(f.as_raw_fd()).expect("fstat ok");
        assert!(dev > 0 || inode > 0);
        assert_eq!(kind, FileType::Regular);
        let d = std::fs::File::open(dir.path()).unwrap();
        let (_, _, dir_kind, _) = fstat_vnode(d.as_raw_fd()).expect("fstat ok");
        assert_eq!(dir_kind, FileType::Directory);
    }

    #[test]
    fn dedupe_first_write_wins() {
        let mut map: HashMap<(u64, u64), DedupeEntry> = HashMap::new();
        let key = (1u64, 42u64);
        // First write: empty map → should capture.
        assert!(should_capture_dedupe(&map, key));
        // Record the capture (not invalidated — was a Write/Extend).
        map.insert(key, DedupeEntry { invalidated: false });
        // Second write to the same inode: dedupe hit → skip.
        assert!(!should_capture_dedupe(&map, key));
        // Different inode in the same watch: independent dedupe.
        assert!(should_capture_dedupe(&map, (1, 43)));
    }

    #[test]
    fn delete_invalidates_then_recaptures() {
        let mut map: HashMap<(u64, u64), DedupeEntry> = HashMap::new();
        let key = (2u64, 100u64);
        // Initial write captures.
        assert!(should_capture_dedupe(&map, key));
        map.insert(key, DedupeEntry { invalidated: false });
        // Subsequent write: skipped.
        assert!(!should_capture_dedupe(&map, key));
        // NOTE_DELETE flips the entry — simulates the helper's
        // post-Delete bookkeeping.
        map.insert(key, DedupeEntry { invalidated: true });
        // Next write (inode reuse or recreate-with-same-key): captures.
        assert!(should_capture_dedupe(&map, key));
    }

    #[test]
    fn late_event_after_unwatch_dropped() {
        // After detach, the PumpState's watches map no longer contains
        // the command; handle_vnode short-circuits at the
        // `self.watches.get_mut(&command)` lookup. We simulate the
        // "fd is registered but watch is gone" race by populating
        // fd_to_command without an entry in watches and asserting the
        // code path returns cleanly.
        let (conn_a, _conn_b) = crate::ipc::socketpair().expect("socketpair");
        let dir = tempfile::tempdir().unwrap();
        let kq = Arc::new(crate::kqueue::init().expect("kqueue init"));
        // Open staging dir for the fd. Test only needs it to exist;
        // handle_vnode-ghost-fd path doesn't actually write.
        let staging_fd = {
            use std::os::fd::FromRawFd;
            let cpath = std::ffi::CString::new(dir.path().as_os_str().as_bytes()).unwrap();
            let raw = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            assert!(raw >= 0);
            Arc::new(unsafe { OwnedFd::from_raw_fd(raw) })
        };
        let mut state = PumpState::new(staging_fd, Arc::new(conn_a), Arc::clone(&kq), None);
        let ghost = CommandId {
            session: Uuid::nil(),
            seq: 0,
        };
        state.fd_to_command.insert(999, ghost);
        // Must not panic; must not send.
        state.handle_vnode(999, VnodeEventKind::Write);
        assert!(state.watches.is_empty(), "watches must still be empty");
        drop(kq);
    }

    /// R3 slice B review round 2, item 3: a dir-diff TreeMutation that
    /// never reaches the daemon is a send failure for the command.
    #[test]
    fn failed_tree_mutation_send_is_counted() {
        let (conn_a, conn_b) = crate::ipc::socketpair().expect("socketpair");
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let kq = Arc::new(crate::kqueue::init().expect("kqueue init"));
        let staging_fd = {
            use std::os::fd::FromRawFd;
            let cpath = std::ffi::CString::new(dir.path().as_os_str().as_bytes()).unwrap();
            let raw = unsafe {
                libc::open(
                    cpath.as_ptr(),
                    libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            assert!(raw >= 0);
            Arc::new(unsafe { OwnedFd::from_raw_fd(raw) })
        };
        let mut state = PumpState::new(staging_fd, Arc::new(conn_a), Arc::clone(&kq), None);
        let cmd = CommandId {
            session: Uuid::from_u128(79),
            seq: 1,
        };
        state.attach(&kq, cmd, &root, None).unwrap();
        drop(conn_b);
        std::fs::write(root.join("new"), b"").unwrap();
        let root_fd = *state.watches[&cmd].dir_baselines.keys().next().unwrap();
        state.handle_dir_change(cmd, root_fd);
        assert!(
            state.watches[&cmd].send_failures > 0,
            "the lost Create was not counted"
        );
    }

    #[test]
    fn baseline_counts_nothing_when_its_completion_marker_is_lost() {
        let shipped: HashSet<(u64, u64)> = [(1, 2), (1, 3)].into_iter().collect();
        assert_eq!(baseline_shipped(shipped.clone(), true), shipped);
        assert!(baseline_shipped(shipped, false).is_empty());
    }
}
