// SPDX-License-Identifier: AGPL-3.0-or-later

//! Control-socket listener. SEQPACKET preserves message boundaries; one
//! request → one reply per accepted connection. Concurrent clients are each
//! served on their own tokio task.

use crate::config::ResolvedConfig;
use crate::net_track::NetPreStash;
use crate::pkg::PkgPreStash;
use crate::proc_track::ProcPreStash;
use crate::stats::Stats;
use crate::svc_track::SvcPreStash;
use shit_proto::{
    ConflictPolicyWire, CtlRequest, CtlResponse, DaemonStatus, GcRequest, MAX_LARGE_FRAME_SIZE,
    NetEventReq, PkgEventReq, ProcEventReq, SvcEventReq, UndoReportWire, UndoRequest,
    decode_frame_large, encode_frame,
};
use shit_store::{BlobStore, Index};

/// Daemon-side state bundle threaded through the ctl handlers. Keeps
/// the `handle_client` signature manageable as more Pre-stash kinds
/// land.
#[derive(Clone)]
pub struct CtlState {
    pub stats: Arc<Stats>,
    pub shutdown: Arc<Notify>,
    pub index: Arc<Index>,
    pub blob_store: Arc<BlobStore>,
    pub pkg_stash: Arc<PkgPreStash>,
    pub svc_stash: Arc<SvcPreStash>,
    pub net_stash: Arc<NetPreStash>,
    pub proc_stash: Arc<ProcPreStash>,
    pub db_stash: Arc<crate::db_track::DbPreStash>,
    /// Issue #6 — queue into the hook-socket consumer (`server::serve`).
    /// `CtlRequest::Hook` frames are forwarded here so one task handles
    /// every hook frame, whichever socket it arrived on.
    pub hook_tx: tokio::sync::mpsc::UnboundedSender<crate::server::HookEnvelope>,
    pub active: Arc<crate::active_commands::ActiveCommands>,
    /// AR00.5 / task #105 — per-CommandId readiness rendezvous. Set
    /// to `None` when no helper is connected (degraded mode); the
    /// WaitWatchReady handler returns ready=false / "no helper"
    /// immediately so the shell hook doesn't block on a non-existent
    /// signal.
    pub watch_ready: Option<Arc<crate::watch_ready::WatchReadyMap>>,
    /// AU28 / DR-15 stage-1 — helper link for privileged-op routing.
    /// When `Some`, `handle_undo` wraps it in a
    /// `HelperLinkPrivilegedOpRouter` and threads it into the
    /// `FileExecutor`, so chown ops the daemon can't perform (no
    /// CAP_CHOWN) get dispatched to the helper. `None` in degraded
    /// mode — the FileExecutor falls back to `NoOpPrivilegedOpRouter`
    /// (every privileged op returns PermissionDenied; user sees the
    /// original EPERM).
    pub helper_link: Option<Arc<crate::helper_link::HelperLink>>,
    /// R3 close barrier. Undo and show wait for commands whose
    /// PostExec arrived but whose helper flush has not, so a command
    /// that just ended is visible to them.
    pub closing: Arc<crate::server::ClosingCommands>,
    /// Planner options from config (`[capture] strict`). Not read by
    /// the planner until the R3 planner slice lands.
    pub plan_options: shit_planner::PlanOptions,
}
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

/// Listen on `cfg.ctl_socket_path`, serving each connection on a task.
/// `shutdown` is notified to ask the main runtime to exit; the listener
/// itself does not exit until cancelled by the runtime stopping.
pub async fn serve(cfg: &ResolvedConfig, state: CtlState) -> anyhow::Result<()> {
    if let Some(parent) = cfg.ctl_socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if Path::new(&cfg.ctl_socket_path).exists() {
        let _ = std::fs::remove_file(&cfg.ctl_socket_path);
    }
    // tokio doesn't expose SEQPACKET directly; we use SOCK_STREAM here, which
    // is fine because we frame every message with the length prefix. SEQPACKET
    // would buy us boundary preservation we don't need.
    let listener = tokio::net::UnixListener::bind(&cfg.ctl_socket_path)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&cfg.ctl_socket_path, std::fs::Permissions::from_mode(0o600))?;
    info!(path = %cfg.ctl_socket_path.display(), "ctl listening");

    let cfg = cfg.clone();
    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let cfg = cfg.clone();
                let state = state.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, &cfg, state).await {
                        debug!(err = %e, "ctl client errored");
                    }
                });
            }
            Err(e) => {
                warn!(err = %e, "ctl accept failed");
            }
        }
    }
}

async fn handle_client(
    mut stream: UnixStream,
    cfg: &ResolvedConfig,
    state: CtlState,
) -> anyhow::Result<()> {
    let CtlState {
        stats,
        shutdown,
        index,
        blob_store,
        pkg_stash,
        svc_stash,
        net_stash,
        proc_stash,
        db_stash,
        hook_tx,
        active,
        watch_ready,
        helper_link,
        closing,
        plan_options,
    } = state;
    // Length-prefix-first read so we can grow the buffer up to
    // MAX_LARGE_FRAME_SIZE only when a large payload (ContainerEvent
    // tarball, AR03 PR-B) lands. Standard requests stay bounded by
    // MAX_FRAME_SIZE; the per-connection memory cost only blows up
    // for the genuine large-frame path.
    let mut header = [0u8; 4];
    if let Err(e) = stream.read_exact(&mut header).await {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            return Ok(());
        }
        return Err(e.into());
    }
    let body_len = u32::from_be_bytes(header) as usize;
    let total_len = 4 + body_len;
    if total_len > MAX_LARGE_FRAME_SIZE {
        let frame = encode_frame(&CtlResponse::Error(format!(
            "frame too large: {total_len} bytes"
        )))?;
        stream.write_all(&frame).await?;
        return Ok(());
    }
    let mut buf = vec![0u8; total_len];
    buf[..4].copy_from_slice(&header);
    if let Err(e) = stream.read_exact(&mut buf[4..]).await {
        let frame = encode_frame(&CtlResponse::Error(format!("read body: {e}")))?;
        stream.write_all(&frame).await?;
        return Ok(());
    }
    let req: CtlRequest = match decode_frame_large(&buf) {
        Ok(r) => r,
        Err(e) => {
            let frame = encode_frame(&CtlResponse::Error(format!("decode: {e}")))?;
            stream.write_all(&frame).await?;
            return Ok(());
        }
    };

    let resp = match req {
        CtlRequest::Ping => CtlResponse::Pong,
        CtlRequest::Status => CtlResponse::Status(snapshot(cfg, &stats)),
        CtlRequest::Shutdown => {
            shutdown.notify_one();
            CtlResponse::ShutdownAcked
        }
        CtlRequest::Gc(req) => handle_gc(req, index, blob_store).await,
        CtlRequest::Pin(req) => handle_pin(req, index),
        CtlRequest::Forget { id, yes: _ } => handle_forget(id, index),
        CtlRequest::PinList => handle_pin_list(index),
        CtlRequest::Bookmark(req) => handle_bookmark(req, index),
        CtlRequest::BookmarkRemove { id, yes: _ } => handle_bookmark_remove(id, index),
        CtlRequest::BookmarkList => handle_bookmark_list(index),
        CtlRequest::ContainerStashesList => handle_container_stashes_list(index),
        CtlRequest::ContainerStashesPrune { older_than_secs } => {
            handle_container_stashes_prune(older_than_secs, index)
        }
        CtlRequest::PkgEvent(req) => handle_pkg_event(req, &pkg_stash, &active, &index),
        CtlRequest::SvcEvent(req) => handle_svc_event(req, &svc_stash, &active, &index),
        CtlRequest::NetEvent(req) => handle_net_event(req, &net_stash, &active, &index),
        CtlRequest::ProcEvent(req) => handle_proc_event(req, &proc_stash, &active, &index),
        CtlRequest::DbEvent(req) => handle_db_event(req, &db_stash, &active, &index),
        CtlRequest::ContainerEvent(req) => handle_container_event(
            req,
            &active,
            &index,
            &blob_store,
            plan_options.strict_capture,
        ),
        CtlRequest::CloudEvent(req) => handle_cloud_event(req, &active, &index),
        CtlRequest::Hook(msg) => {
            debug!(kind = msg.kind(), session = %msg.session(), "hook frame via ctl");
            match hook_tx.send((msg, 0)) {
                Ok(()) => CtlResponse::HookAck,
                Err(_) => CtlResponse::Error("hook queue closed".into()),
            }
        }
        CtlRequest::Metrics => CtlResponse::Metrics(metrics_snapshot(&stats, &index)),
        request @ (CtlRequest::Undo(_) | CtlRequest::UndoPartial(_)) => {
            let (req, allow_partial) = match request {
                CtlRequest::Undo(req) => (req, false),
                CtlRequest::UndoPartial(req) => (req, true),
                _ => unreachable!(),
            };
            // AU22 — handle_undo blocks on HelperLinkPrivilegedOpRouter's
            // synchronous mpsc::recv_timeout when a Fifo/Socket mknod
            // restore lands. Daemon's tokio runtime is single-threaded
            // (`new_current_thread`); running handle_undo on the worker
            // would block the dispatch_loop async task and the helper's
            // PrivilegedOpResult response would sit in the kernel
            // socket buffer for the full priv-op timeout (5s) — even
            // though the helper applied the mknod in milliseconds.
            //
            // Move handle_undo to spawn_blocking so the runtime worker
            // stays free to poll dispatch_loop, which routes the
            // response back to the router's waiter inside the timeout.
            wait_for_closing_commands(&closing, "undo").await;
            debug!(strict_capture = plan_options.strict_capture, "undo");
            let index = Arc::clone(&index);
            let blob_store = Arc::clone(&blob_store);
            let helper_link = helper_link.as_ref().map(Arc::clone);
            match tokio::task::spawn_blocking(move || {
                handle_undo(req, allow_partial, &index, &blob_store, helper_link)
            })
            .await
            {
                Ok(resp) => resp,
                Err(e) => CtlResponse::Error(format!("undo spawn_blocking panic: {e}")),
            }
        }
        CtlRequest::ConfirmCheckpointReady {
            session,
            command_seq,
        } => {
            let cmd = shit_planner::CommandId {
                session,
                seq: command_seq,
            };
            if watch_ready
                .as_ref()
                .is_some_and(|map| map.confirm_checkpoint(cmd))
            {
                CtlResponse::HookAck
            } else {
                CtlResponse::Error("folder checkpoint readiness expired".into())
            }
        }
        CtlRequest::WaitWatchReady {
            session,
            command_seq,
            timeout_ms,
        } => {
            handle_wait_watch_ready(session, command_seq, timeout_ms, watch_ready.as_deref()).await
        }
        CtlRequest::PreStashRedirects {
            session,
            command_seq,
            targets,
        } => crate::redirect_track::handle(
            session,
            command_seq,
            targets,
            &active,
            &index,
            &blob_store,
            plan_options.strict_capture,
        ),
        CtlRequest::CmdDetail { id, events_limit } => {
            // AU30 — same tokio lesson as the AU22 fix above:
            // handle_cmd_detail does sync sqlite work (load record,
            // load events, build UndoPlan) which would block the
            // current-thread runtime worker. Move to spawn_blocking
            // so dispatch_loop + other tasks stay live.
            wait_for_closing_commands(&closing, "show").await;
            let index = Arc::clone(&index);
            let blob_store = Arc::clone(&blob_store);
            match tokio::task::spawn_blocking(move || {
                handle_cmd_detail(id, events_limit, &index, &blob_store)
            })
            .await
            {
                Ok(resp) => resp,
                Err(e) => CtlResponse::Error(format!("cmd-detail spawn_blocking panic: {e}")),
            }
        }
    };
    let frame = encode_frame(&resp)?;
    stream.write_all(&frame).await?;
    Ok(())
}

/// Wait (bounded) for commands that are still closing, so a command whose
/// PostExec already arrived is listed with its end time and its full
/// capture tail. On timeout the caller proceeds with what is journaled.
async fn wait_for_closing_commands(closing: &crate::server::ClosingCommands, what: &str) {
    let remaining = closing
        .wait_for_drain(crate::server::UNWATCH_FLUSH_TIMEOUT)
        .await;
    if remaining > 0 {
        warn!(
            remaining,
            what, "commands still closing after the flush timeout; proceeding"
        );
    }
}

/// Trigger a one-shot GC pass. Runs in `spawn_blocking` because
/// `shit_store::gc::run_pass` does sync sqlite work that can hold a
/// connection across the entire pass.
async fn handle_gc(req: GcRequest, index: Arc<Index>, blob_store: Arc<BlobStore>) -> CtlResponse {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut config = shit_store::GcConfig::default();
    if let Some(s) = req.size_cap_bytes {
        config.size_cap_bytes = Some(s);
    }
    if let Some(a) = req.age_cap_logical {
        config.age_threshold_logical = a;
    }
    // Aggressive mode is induced by passing an effectively-infinite
    // age threshold, since the algorithm already enters aggressive on
    // size-cap breach. Forcing the cutoff is the cleanest way to
    // route `--aggressive`.
    if req.aggressive {
        config.age_threshold_logical = 0;
    }
    if req.dry_run {
        // Dry-run: enumerate candidates without mutating. We don't
        // have a "dry-run mode" inside run_pass yet (it'd be a
        // helpful S13 follow-up). For stage 1, dry-run returns a
        // zeros report — accurate-enough for users wanting "did GC
        // run?" status.
        return CtlResponse::GcReport(shit_proto::GcReport {
            dry_run: true,
            aggressive_mode_used: false,
            commands_dropped: 0,
            events_dropped: 0,
            blobs_swept: 0,
            bytes_reclaimed: 0,
            paths_compacted: 0,
            vacuumed: false,
            duration_ms: 0,
        });
    }
    let join = tokio::task::spawn_blocking(move || {
        shit_store::run_pass(&index, &blob_store, &config, cancel, 1)
    })
    .await;
    match join {
        Ok(Ok(r)) => CtlResponse::GcReport(shit_proto::GcReport {
            dry_run: false,
            aggressive_mode_used: r.aggressive_mode_used,
            commands_dropped: r.commands_dropped as u64,
            events_dropped: r.events_dropped as u64,
            blobs_swept: r.blobs_swept as u64,
            bytes_reclaimed: r.bytes_reclaimed,
            paths_compacted: r.paths_compacted as u64,
            vacuumed: r.vacuumed,
            duration_ms: r.duration.as_millis() as u64,
        }),
        Ok(Err(e)) => CtlResponse::Error(format!("gc: {e}")),
        Err(e) => CtlResponse::Error(format!("gc spawn_blocking panic: {e}")),
    }
}

fn handle_pin(req: shit_proto::PinRequest, index: Arc<Index>) -> CtlResponse {
    let (session, seq) = match parse_command_id(&req.id) {
        Ok(p) => p,
        Err(e) => return CtlResponse::Error(format!("pin: {e}")),
    };
    let id = shit_planner::CommandId { session, seq };
    // Stage 1: pinned_logical uses the pin-table size + 1 as a
    // synthetic monotonic counter. When the daemon's real logical
    // clock lands (capture-runtime), swap this for the live value.
    let pinned_logical = index.pin_count().map(|n| n + 1).unwrap_or(1);
    // expires_logical: stage 1 doesn't parse the duration string yet
    // (S13.8 lands that on the CLI side); leaving None means no
    // expiry, which is the documented default.
    let _ = &req.expire;
    match index.pin_command(id, req.name.as_deref(), pinned_logical, None) {
        Ok(()) => CtlResponse::PinAck,
        Err(e) => CtlResponse::Error(format!("pin: {e}")),
    }
}

fn handle_forget(id: String, index: Arc<Index>) -> CtlResponse {
    let (session, seq) = match parse_command_id(&id) {
        Ok(p) => p,
        Err(e) => return CtlResponse::Error(format!("forget: {e}")),
    };
    let cmd_id = shit_planner::CommandId { session, seq };
    // The reaper uses the same path as the GC pass — same TOCTOU
    // protection on pins, same transactional semantics. If the
    // command was pinned, this is a no-op; `shit forget --force`
    // (when we add it) will unpin first.
    match shit_store::reap_commands(&index, std::slice::from_ref(&cmd_id)) {
        Ok(summary) if summary.checkpoint_protected > 0 => CtlResponse::Error(
            "forget: folder checkpoint is still open or needed to refuse undo of older history"
                .into(),
        ),
        Ok(_) => CtlResponse::PinAck,
        Err(e) => CtlResponse::Error(format!("forget: {e}")),
    }
}

fn handle_pin_list(index: Arc<Index>) -> CtlResponse {
    match index.list_pins() {
        Ok(rows) => {
            let summaries = rows
                .into_iter()
                .map(
                    |(session, seq, name, pinned, expires)| shit_proto::PinSummary {
                        id: format!("{session}:{seq}"),
                        name,
                        pinned_logical: pinned,
                        expires_logical: expires,
                    },
                )
                .collect();
            CtlResponse::Pins(summaries)
        }
        Err(e) => CtlResponse::Error(format!("pin list: {e}")),
    }
}

fn handle_bookmark(req: shit_proto::BookmarkRequest, index: Arc<Index>) -> CtlResponse {
    let (session, seq) = match parse_command_id(&req.id) {
        Ok(p) => p,
        Err(e) => return CtlResponse::Error(format!("bookmark: {e}")),
    };
    let cmd = shit_planner::CommandId { session, seq };
    // Stage 1: synthetic monotonic logical counter, same approach as
    // `handle_pin`. When the daemon's real logical clock lands, replace.
    let created_logical = index.pin_count().map(|n| n + 1).unwrap_or(1);
    match shit_store::bookmarks::create(&index, cmd, created_logical, req.note.as_deref()) {
        Ok(()) => CtlResponse::BookmarkAck,
        Err(e) => CtlResponse::Error(format!("bookmark: {e}")),
    }
}

fn handle_bookmark_remove(id: String, index: Arc<Index>) -> CtlResponse {
    let (session, seq) = match parse_command_id(&id) {
        Ok(p) => p,
        Err(e) => return CtlResponse::Error(format!("bookmark-remove: {e}")),
    };
    let cmd = shit_planner::CommandId { session, seq };
    match shit_store::bookmarks::remove(&index, cmd) {
        Ok(true) => CtlResponse::BookmarkAck,
        Ok(false) => CtlResponse::Error(format!("bookmark-remove: no bookmark for {id}")),
        Err(e) => CtlResponse::Error(format!("bookmark-remove: {e}")),
    }
}

fn handle_bookmark_list(index: Arc<Index>) -> CtlResponse {
    match shit_store::bookmarks::list_all(&index) {
        Ok(rows) => {
            let summaries = rows
                .into_iter()
                .map(|b| shit_proto::BookmarkSummary {
                    id: format!("{}:{}", b.command.session, b.command.seq),
                    created_logical: b.created_logical,
                    note: b.note,
                })
                .collect();
            CtlResponse::Bookmarks(summaries)
        }
        Err(e) => CtlResponse::Error(format!("bookmark list: {e}")),
    }
}

/// C04.7: enumerate container-runtime stashes.
fn handle_container_stashes_list(index: Arc<Index>) -> CtlResponse {
    match shit_store::container_stash::list_all(&index) {
        Ok(rows) => {
            let summaries = rows
                .into_iter()
                .map(|s| shit_proto::ContainerStashSummary {
                    blob_hash: hex_encode(&s.blob_hash),
                    kind: s.kind.as_str().to_string(),
                    runtime: s.runtime,
                    name: s.name,
                    size_bytes: s.size_bytes,
                    created_unix_secs: s.created_unix_secs,
                    command: s.command.map(|c| format!("{}:{}", c.session, c.seq)),
                    note: s.note,
                })
                .collect();
            CtlResponse::ContainerStashes(summaries)
        }
        Err(e) => CtlResponse::Error(format!("container-stashes list: {e}")),
    }
}

/// Hex-encode a 32-byte hash. Lowercase, no separators. Avoids
/// pulling in the `hex` crate for one call site.
fn hex_encode(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// C04.7: prune container stashes older than `older_than_secs`.
fn handle_container_stashes_prune(older_than_secs: u64, index: Arc<Index>) -> CtlResponse {
    // Fetch sizes BEFORE the prune so we can report bytes freed.
    let by_hash: std::collections::HashMap<[u8; 32], u64> =
        match shit_store::container_stash::list_all(&index) {
            Ok(rows) => rows
                .into_iter()
                .map(|s| (s.blob_hash, s.size_bytes))
                .collect(),
            Err(e) => {
                return CtlResponse::Error(format!("container-stashes prune (pre-scan): {e}"));
            }
        };
    match shit_store::container_stash::prune_older_than(&index, older_than_secs) {
        Ok(pruned) => {
            let bytes_freed: u64 = pruned.iter().filter_map(|h| by_hash.get(h)).sum();
            CtlResponse::ContainerStashPruneReport {
                pruned_count: pruned.len() as u64,
                bytes_freed,
            }
        }
        Err(e) => CtlResponse::Error(format!("container-stashes prune: {e}")),
    }
}

/// Parse `<session-uuid>:<seq>` into the underlying parts.
fn parse_command_id(s: &str) -> Result<(uuid::Uuid, u64), String> {
    let (uuid_part, seq_part) = s
        .split_once(':')
        .ok_or_else(|| format!("expected `<uuid>:<seq>`, got `{s}`"))?;
    let uuid = uuid::Uuid::parse_str(uuid_part).map_err(|e| format!("bad uuid: {e}"))?;
    let seq: u64 = seq_part.parse().map_err(|e| format!("bad seq: {e}"))?;
    Ok((uuid, seq))
}

fn snapshot(cfg: &ResolvedConfig, stats: &Stats) -> DaemonStatus {
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_string(),
        commit: env!("VERGEN_GIT_SHA").to_string(),
        // SAFETY: getpid always succeeds.
        pid: unsafe { libc::getpid() } as u32,
        uptime_secs: stats.started_at.elapsed().as_secs(),
        idle_for_secs: stats.idle_for().as_secs(),
        idle_timeout_secs: cfg.idle_timeout_secs,
        hook_socket_path: cfg.hook_socket_path.display().to_string(),
        ctl_socket_path: cfg.ctl_socket_path.display().to_string(),
        hook_messages_received: stats.hook_msgs.load(std::sync::atomic::Ordering::Relaxed),
        hook_decode_errors: stats
            .hook_decode_errors
            .load(std::sync::atomic::Ordering::Relaxed),
    }
}

/// Build a [`MetricsSnapshot`] (S21.4) by combining the in-memory
/// `Stats` with point-in-time store gauges. The store queries are
/// cheap (sqlite count/sum) but we tolerate failure: a gauge that
/// can't be read renders as 0 rather than failing the snapshot.
fn metrics_snapshot(stats: &Stats, index: &Arc<Index>) -> shit_proto::MetricsSnapshot {
    // SAFETY: getpid always succeeds.
    let pid = unsafe { libc::getpid() } as u32;
    let store_size_bytes = index.total_blob_size().unwrap_or(0);
    let store_blob_count = index.blob_count().unwrap_or(0);
    let store_command_count = index.command_count().unwrap_or(0);
    stats.snapshot(pid, store_size_bytes, store_blob_count, store_command_count)
}

/// Handle one package-manager hook event (S14.9). Pre events are
/// stashed; Post events pair, diff, and (stage 1) tracing-log. The
/// journal-write to `events` table under (session, seq) is DR-25 —
/// it requires the open-command-window lookup that lands together
/// with the capture-runtime pipeline.
fn handle_pkg_event(
    req: PkgEventReq,
    pkg_stash: &PkgPreStash,
    active: &crate::active_commands::ActiveCommands,
    index: &Index,
) -> CtlResponse {
    let _ = crate::pkg::handle(pkg_stash, req, active, index);
    CtlResponse::PkgEventAck
}

/// Handle one service-manager hook event (S16.6). Pre stashes a
/// parsed `ServiceState`; Post pairs by `(tool, pid, unit)` and
/// returns the before/after diff to the caller. The journal-write
/// under `(session, seq)` is DR-36 — gated on the same
/// command-window binding that DR-25 / DR-32 wait on.
fn handle_svc_event(
    req: SvcEventReq,
    svc_stash: &SvcPreStash,
    active: &crate::active_commands::ActiveCommands,
    index: &Index,
) -> CtlResponse {
    let _ = crate::svc_track::handle(svc_stash, req, active, index);
    CtlResponse::SvcEventAck
}

/// Handle one network-tool hook event (S17.9). Pre stashes the
/// raw state dump; Post pairs by `(tool, pid, scope_hint)` and
/// returns a byte-equality result. The journal-write under
/// `(session, seq)` is DR-41.
fn handle_net_event(
    req: NetEventReq,
    net_stash: &NetPreStash,
    active: &crate::active_commands::ActiveCommands,
    index: &Index,
) -> CtlResponse {
    let _ = crate::net_track::handle(net_stash, req, active, index);
    CtlResponse::NetEventAck
}

/// Handle one process-lifecycle hook event (S18.6). Pre stashes
/// the captured target snapshots; Post diffs against the post-state
/// to classify each target as Killed or Survived. Journal-write
/// under `(session, seq)` is DR-53.
fn handle_proc_event(
    req: ProcEventReq,
    proc_stash: &ProcPreStash,
    active: &crate::active_commands::ActiveCommands,
    index: &Index,
) -> CtlResponse {
    let _ = crate::proc_track::handle(proc_stash, req, active, index);
    CtlResponse::ProcEventAck
}

/// Handle one DB CLI shim event (S19.5). Pre stashes the parsed
/// connection + filtered statements; Post correlates by
/// `(engine, pid, target)` and folds in the transaction-state hint.
/// Journal-write under `(session, seq)` is DR-58.
fn handle_db_event(
    req: shit_proto::DbEventReq,
    db_stash: &crate::db_track::DbPreStash,
    active: &crate::active_commands::ActiveCommands,
    index: &Index,
) -> CtlResponse {
    let _ = crate::db_track::handle(db_stash, req, active, index);
    CtlResponse::DbEventAck
}

/// Handle one container-event request (DR-CR-26). PR-B extension:
/// the request may carry tarball bytes inline (small-image fast
/// path); the handler writes them to the blob store + registers a
/// container_stash row BEFORE journaling the ContainerOp event.
/// Always acks regardless of journaling outcome (the warn-log from
/// container_track::handle is the operator's failure signal); the
/// shell-issued container command shouldn't be punished for shit's
/// downstream issues.
fn handle_container_event(
    req: shit_proto::ContainerEventReq,
    active: &crate::active_commands::ActiveCommands,
    index: &Index,
    blob_store: &BlobStore,
    strict: bool,
) -> CtlResponse {
    let _ = crate::container_track::handle(req, active, index, blob_store, strict);
    CtlResponse::ContainerEventAck
}

fn handle_cloud_event(
    req: shit_proto::CloudEventReq,
    active: &crate::active_commands::ActiveCommands,
    index: &Index,
) -> CtlResponse {
    let _ = crate::cloud_track::handle(req, active, index);
    CtlResponse::CloudEventAck
}

/// Adapt `BlobStore::get` into the planner's `BlobReader` trait.
struct BlobReaderShim<'a> {
    blob_store: &'a BlobStore,
}

impl shit_planner::BlobReader for BlobReaderShim<'_> {
    fn read(&self, hash: &shit_planner::BlobHash) -> Result<Vec<u8>, shit_planner::BlobReadError> {
        self.blob_store
            .get(*hash)
            .map_err(|e| shit_planner::BlobReadError::NotFound(format!("{hash:?}: {e}")))
    }

    fn verify(&self, hash: &shit_planner::BlobHash) -> Result<(), shit_planner::BlobReadError> {
        self.blob_store
            .stat(hash)
            .map_err(|e| shit_planner::BlobReadError::NotFound(format!("{hash:?}: {e}")))?
            .ok_or_else(|| shit_planner::BlobReadError::NotFound(hash.to_string()))?;
        Ok(())
    }
}

/// Multi-tier dispatcher used by `handle_undo`. The Orchestrator
/// takes one `InverseOpExecutor`; in production we need to route ops
/// to the file tier OR the package tier (and, future sprints, env /
/// service / network / proc tiers). Each tier's executor declares
/// which `InverseOp` variants it supports; we route by that.
///
/// Why not a planner-side composite executor: dispatch is daemon
/// policy, not planner logic. The planner doesn't know which tiers
/// the operator wants enabled (a hardened deployment might disable
/// PackageExecutor to refuse pkg rollbacks entirely).
struct MultiTierExecutor<'a> {
    file_executor:
        shit_planner::FileExecutor<'a, BlobReaderShim<'a>, crate::priv_op_router::EitherRouter>,
    package_executor: shit_planner::executors::PackageExecutor<PrivilegedPkgRunner>,
    service_executor: shit_planner::executors::ServiceExecutor<PrivilegedSvcRunner>,
    network_executor: shit_planner::executors::NetworkExecutor<PrivilegedNetRunner>,
    container_executor: shit_planner::executors::ContainerExecutor<DaemonContainerRunner<'a>>,
    terraform_executor:
        shit_planner::executors::terraform::TerraformExecutor<DaemonTerraformRunner>,
    kubectl_executor: shit_planner::executors::kubectl::KubectlExecutor<DaemonKubectlRunner>,
    gh_executor: shit_planner::executors::gh::GhExecutor<DaemonGhRunner>,
    /// AR06.1 — shell-state restore. Always present; informational
    /// by default (prints the snippet); `apply_shell_state` flips
    /// it into precmd-queue mode at handle_undo time via a fresh
    /// constructor (not mutable here because we want one
    /// MultiTierExecutor per command-undone with the right
    /// session UUID wired).
    shell_state_executor: shit_planner::executors::shell_state::ShellStateExecutor<
        shit_planner::executors::shell_state::SystemShellStateRunner,
    >,
}

/// AR04.4: gh runner used by the daemon-side GhExecutor. Shells out
/// with `SHIT_DURING_UNDO=1` so the gh-wrapper short-circuits on
/// re-entry. `gh release create --notes-file -` is the canonical
/// reverse for release-delete, hence the stdin path.
struct DaemonGhRunner;

impl shit_planner::executors::gh::GhRunner for DaemonGhRunner {
    fn run(&self, argv: &[String]) -> Result<(), String> {
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let status = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .status()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }

    fn run_with_stdin(&self, argv: &[String], stdin_bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let mut child = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_bytes)
                .map_err(|e| format!("write stdin to {cmd}: {e}"))?;
        }
        let status = child.wait().map_err(|e| format!("wait {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }
}

/// AR04.3: kubectl runner used by the daemon-side KubectlExecutor.
/// Shells out with `SHIT_DURING_UNDO=1` so the kubectl-wrapper
/// short-circuits on re-entry. The reverse path pipes captured
/// YAML to `kubectl apply -f -` via run_with_stdin.
struct DaemonKubectlRunner;

impl shit_planner::executors::kubectl::KubectlRunner for DaemonKubectlRunner {
    fn run(&self, argv: &[String]) -> Result<(), String> {
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let status = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .status()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }

    fn run_with_stdin(&self, argv: &[String], stdin_bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let mut child = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_bytes)
                .map_err(|e| format!("write stdin to {cmd}: {e}"))?;
        }
        let status = child.wait().map_err(|e| format!("wait {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }

    fn capture(&self, argv: &[String]) -> Result<Vec<u8>, String> {
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let out = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .output()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if !out.status.success() {
            return Err(format!("{cmd} exited {:?}", out.status.code()));
        }
        Ok(out.stdout)
    }
}

/// AR04 PR-A: terraform runner used by the daemon-side
/// TerraformExecutor. Shells out to the real `terraform` binary with
/// `SHIT_DURING_UNDO=1` (the wrapper short-circuits on re-entry) and
/// stages the captured `terraform state pull` bytes to a tempfile
/// the executor passes to `terraform state push`. The tempfile path
/// lives under the workdir's `.terraform/` if writeable, otherwise
/// `/tmp/` — terraform's state-push API needs a file path, not a
/// pipe.
struct DaemonTerraformRunner;

impl shit_planner::executors::terraform::TerraformRunner for DaemonTerraformRunner {
    fn run(&self, argv: &[String], workdir: &std::path::Path) -> Result<(), String> {
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let status = std::process::Command::new(cmd)
            .args(args)
            .current_dir(workdir)
            .env("SHIT_DURING_UNDO", "1")
            .status()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }

    fn stash_bytes(
        &self,
        bytes: &[u8],
        workdir: &std::path::Path,
    ) -> Result<std::path::PathBuf, String> {
        use std::io::Write;
        // Prefer workdir's .terraform/ if it exists + is writable (so
        // the tempfile sits alongside the real state and any side-
        // effects stay contained); fall back to /tmp.
        let dir = {
            let tf_subdir = workdir.join(".terraform");
            if tf_subdir.is_dir() {
                tf_subdir
            } else {
                std::env::temp_dir()
            }
        };
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!("shit-tf-prior-{ts}.tfstate"));
        let mut f = std::fs::File::create(&path).map_err(|e| format!("create {path:?}: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("write {path:?}: {e}"))?;
        f.sync_all().map_err(|e| format!("fsync {path:?}: {e}"))?;
        Ok(path)
    }
}

/// Container runner used by the daemon-side ContainerExecutor.
/// Identical to [`shit_planner::SystemContainerRunner`] for the
/// `docker run` / `docker load` / capture paths (shell out to the
/// real binary with `SHIT_DURING_UNDO=1`), but `load_stash_tarball`
/// resolves through the daemon's blob store rather than returning
/// `None` (the SystemContainerRunner's stub behavior gated on
/// DR-CR-26's wiring, now landed). Built per-undo-request and
/// captures a borrow of the blob store.
struct DaemonContainerRunner<'a> {
    blob_store: &'a BlobStore,
}

impl shit_planner::executors::ContainerRunner for DaemonContainerRunner<'_> {
    fn run(&self, argv: &[String]) -> Result<(), String> {
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let status = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .status()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }
    fn run_with_stdin(&self, argv: &[String], stdin_bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let mut child = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_bytes)
                .map_err(|e| format!("write stdin to {cmd}: {e}"))?;
        }
        let status = child.wait().map_err(|e| format!("wait {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }
    fn capture(&self, argv: &[String]) -> Result<Vec<u8>, String> {
        let (cmd, args) = argv.split_first().ok_or_else(|| "empty argv".to_string())?;
        let out = std::process::Command::new(cmd)
            .args(args)
            .env("SHIT_DURING_UNDO", "1")
            .output()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if !out.status.success() {
            return Err(format!("{cmd} exited {:?}", out.status.code()));
        }
        Ok(out.stdout)
    }
    fn load_stash_tarball(&self, hash: &shit_planner::BlobHash) -> Option<Vec<u8>> {
        // AR03 PR-B (DR-CR-26): resolve the stash through the
        // daemon's blob store. `container_track::handle` already
        // ingested + content-addressed the tarball at capture time,
        // so the bytes are sitting under this blake3 key.
        self.blob_store.get(*hash).ok()
    }
}

/// PkgRunner that prefixes `doas` on non-Linux platforms where the
/// daemon runs unprivileged but pkg(8)/apt(8)/etc need root. On
/// Linux we expect `shit-helper` to hold the cap; here on BSD the
/// per-tool wrappers are the standard path. `SHIT_DURING_UNDO=1` is
/// set so the `pkg-event` hook short-circuits on re-entry.
struct PrivilegedPkgRunner;

impl shit_planner::executors::PkgRunner for PrivilegedPkgRunner {
    fn run(&self, argv: &[String]) -> Result<(), String> {
        let (cmd, args) = match argv.split_first() {
            Some(v) => v,
            None => return Err("empty argv".into()),
        };
        // M05 — `brew` on macOS runs as the unprivileged invoking user
        // (Homebrew installs under the user-writable prefix), so we
        // MUST NOT prepend sudo for it. Asking for sudo in a daemon
        // context where no TTY is attached fails with "a terminal is
        // required to read the password" and the brew uninstall never
        // runs. Other package managers (apt/dnf/pacman/pkg) need root.
        let needs_elevation = cmd != "brew";
        let escalator = if needs_elevation {
            // Look up doas / sudo at runtime; fall through to direct
            // invocation if neither exists (works when shitd happens
            // to be root or operator deliberately runs the daemon
            // as root).
            [
                "/usr/local/bin/doas",
                "/usr/local/bin/sudo",
                "/usr/bin/sudo",
            ]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file())
        } else {
            None
        };
        let mut command = match escalator {
            Some(e) => {
                let mut c = std::process::Command::new(e);
                c.arg(cmd);
                c.args(args);
                c
            }
            None => {
                // Run directly — either we're not elevating (brew) or
                // there's no escalator available + shitd happens to be
                // root. Tests on the dev box go through here.
                let mut c = std::process::Command::new(cmd);
                c.args(args);
                c
            }
        };
        let status = command
            .env("SHIT_DURING_UNDO", "1")
            .status()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }
}

/// Same shape as [`PrivilegedPkgRunner`] for `service(8)` invocations on
/// FreeBSD. Looks up `doas`/`sudo` at runtime; falls back to a direct
/// invocation if neither is present (works when shitd happens to be
/// root). `SHIT_DURING_UNDO=1` short-circuits the helper's svc-event
/// hook on re-entry.
struct PrivilegedSvcRunner;

impl shit_planner::executors::SvcRunner for PrivilegedSvcRunner {
    fn run(&self, argv: &[String]) -> Result<(), String> {
        let (cmd, args) = match argv.split_first() {
            Some(v) => v,
            None => return Err("empty argv".into()),
        };
        // M05.2 — `launchctl` against a `gui/<uid>` target on macOS
        // is unprivileged (the user manages their own LaunchAgents).
        // Asking for sudo in a daemon context with no TTY fails with
        // "a terminal is required" and the bootout never runs.
        // System-domain (`system/<label>`) launchctl ops DO need
        // root; the planner emits `system/...` targets in that case
        // and the bare launchctl call below fails with a clear EACCES
        // for the user to re-run as `sudo shit undo`. That failure
        // mode is louder + more accurate than today's
        // "sudo asks for password" silently broken state.
        //
        // Service tools other than launchctl (FreeBSD service(8),
        // systemctl) still need root; keep the escalator for them.
        let needs_elevation = cmd != "launchctl";
        let escalator = if needs_elevation {
            [
                "/usr/local/bin/doas",
                "/usr/local/bin/sudo",
                "/usr/bin/sudo",
            ]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file())
        } else {
            None
        };
        let mut command = match escalator {
            Some(e) => {
                let mut c = std::process::Command::new(e);
                c.arg(cmd);
                c.args(args);
                c
            }
            None => {
                let mut c = std::process::Command::new(cmd);
                c.args(args);
                c
            }
        };
        let status = command
            .env("SHIT_DURING_UNDO", "1")
            .status()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }
}

/// Same shape as [`PrivilegedSvcRunner`] for `pfctl`/`iptables`/`nft`
/// /`ufw` etc. The wrappers in `packaging/net-hooks/` intercept the
/// user's invocation and ship a `net-event` to the daemon; on undo
/// the daemon shells out via this runner to restore the prior state.
/// On BSD/macOS that requires root (pfctl needs CAP_NET_ADMIN on
/// Linux; pf-equivalent on BSD); doas/sudo is the privilege bridge.
struct PrivilegedNetRunner;

impl shit_planner::executors::NetRunner for PrivilegedNetRunner {
    fn run(&self, argv: &[String]) -> Result<(), String> {
        let (cmd, args) = match argv.split_first() {
            Some(v) => v,
            None => return Err("empty argv".into()),
        };
        let escalator = [
            "/usr/local/bin/doas",
            "/usr/local/bin/sudo",
            "/usr/bin/sudo",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file());
        let mut command = match escalator {
            Some(e) => {
                let mut c = std::process::Command::new(e);
                c.arg(cmd);
                c.args(args);
                c
            }
            None => {
                let mut c = std::process::Command::new(cmd);
                c.args(args);
                c
            }
        };
        let status = command
            .env("SHIT_DURING_UNDO", "1")
            .status()
            .map_err(|e| format!("spawn {cmd}: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} exited {:?}", status.code()))
        }
    }
    fn stash_bytes(&self, bytes: &[u8]) -> Result<std::path::PathBuf, String> {
        // No privilege needed — write to the daemon's temp dir.
        // The escalated tool (doas pfctl …) reads the file as root
        // and the daemon-owned tempfile is world-readable enough
        // for that path (mode 0644 by default). We set 0644
        // explicitly to be sure.
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let mut path = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        path.push(format!("shit-net-{pid}-{nanos}.dump"));
        let mut f = std::fs::File::create(&path).map_err(|e| format!("create tmp: {e}"))?;
        f.write_all(bytes).map_err(|e| format!("write tmp: {e}"))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("chmod tmp: {e}"))?;
        Ok(path)
    }
}

impl shit_planner::executor::InverseOpExecutor for MultiTierExecutor<'_> {
    fn supports(&self, op: &shit_planner::InverseOp) -> bool {
        self.file_executor.supports(op)
            || self.package_executor.supports(op)
            || self.service_executor.supports(op)
            || self.network_executor.supports(op)
            || self.container_executor.supports(op)
            || self.terraform_executor.supports(op)
            || self.kubectl_executor.supports(op)
            || self.gh_executor.supports(op)
            || self.shell_state_executor.supports(op)
    }

    fn verify_sources(&self, op: &shit_planner::InverseOp) -> Result<(), String> {
        self.file_executor.verify_sources(op)
    }

    fn execute_in_request(
        &self,
        op: &shit_planner::InverseOp,
        dry_run: bool,
        policy: shit_planner::ConflictPolicy,
        staging: &shit_planner::executors::file::StagingDirectories,
    ) -> (
        shit_planner::ExecutionOutcome,
        Option<shit_planner::InodeRef>,
    ) {
        if self.file_executor.supports(op) {
            self.file_executor
                .execute_in_request(op, dry_run, policy, staging)
        } else {
            (self.execute(op, dry_run, policy), None)
        }
    }

    fn execute(
        &self,
        op: &shit_planner::InverseOp,
        dry_run: bool,
        policy: shit_planner::ConflictPolicy,
    ) -> shit_planner::ExecutionOutcome {
        if self.file_executor.supports(op) {
            self.file_executor.execute(op, dry_run, policy)
        } else if self.package_executor.supports(op) {
            self.package_executor.execute(op, dry_run, policy)
        } else if self.service_executor.supports(op) {
            self.service_executor.execute(op, dry_run, policy)
        } else if self.network_executor.supports(op) {
            self.network_executor.execute(op, dry_run, policy)
        } else if self.container_executor.supports(op) {
            self.container_executor.execute(op, dry_run, policy)
        } else if self.terraform_executor.supports(op) {
            self.terraform_executor.execute(op, dry_run, policy)
        } else if self.kubectl_executor.supports(op) {
            self.kubectl_executor.execute(op, dry_run, policy)
        } else if self.gh_executor.supports(op) {
            self.gh_executor.execute(op, dry_run, policy)
        } else if self.shell_state_executor.supports(op) {
            self.shell_state_executor.execute(op, dry_run, policy)
        } else {
            shit_planner::ExecutionOutcome::Failed {
                err: format!("no executor wired for tier {:?}", op.tier()),
            }
        }
    }
}

/// AR00.5 / task #105 — handler for `CtlRequest::WaitWatchReady`.
///
/// Blocks the calling ctl client (typically `shit hook-send pre-exec`
/// from a shell PreExec hook) until the helper has signaled
/// `HelperResponse::WatchTreeReady` for the specified (session,
/// command_seq) -- which means kernel-tier capture is genuinely set
/// up and the user's command can safely run without racing the
/// helper's watch_tree handling.
///
/// Returns:
/// - `WatchReady { ready: true, reason: None }` on success.
/// - `WatchReady { ready: false, reason: Some("no helper") }` when
///   no helper is connected (degraded mode); returned immediately
///   so we don't punish the shell for a degraded daemon.
/// - `WatchReady { ready: false, reason: Some("timeout") }` when the
///   caller's `timeout_ms` expires before readiness arrives.
async fn handle_wait_watch_ready(
    session: uuid::Uuid,
    command_seq: u64,
    timeout_ms: u32,
    watch_ready: Option<&crate::watch_ready::WatchReadyMap>,
) -> CtlResponse {
    let Some(map) = watch_ready else {
        return CtlResponse::WatchReady {
            ready: false,
            checkpoint: false,
            reason: Some("no helper".to_string()),
        };
    };
    let cmd = shit_planner::events::CommandId {
        session,
        seq: command_seq,
    };
    let rx = map.await_ready(cmd);
    let timeout = std::time::Duration::from_millis(u64::from(timeout_ms));
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(())) => {
            let deadline = map.checkpoint_deadline(cmd);
            if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                return CtlResponse::WatchReady {
                    ready: false,
                    checkpoint: false,
                    reason: Some("checkpoint-deadline".into()),
                };
            }
            map.note_wait_succeeded(cmd);
            CtlResponse::WatchReady {
                ready: true,
                checkpoint: deadline.is_some(),
                reason: None,
            }
        }
        Ok(Err(_canceled)) => CtlResponse::WatchReady {
            ready: false,
            checkpoint: false,
            reason: Some(
                map.failure_reason(cmd)
                    .map(|reason| format!("capture attach failed: {reason}"))
                    .unwrap_or_else(|| "canceled".to_string()),
            ),
        },
        Err(_) => CtlResponse::WatchReady {
            ready: false,
            checkpoint: false,
            reason: Some("timeout".to_string()),
        },
    }
}

/// AU30 — `shit show <id>` backend. Resolves the id (or bookmark
/// name) to a `CommandId`, loads the captured `CommandRecord` +
/// events, builds an UndoPlan for the plan-summary, and serializes
/// the lot into [`CmdDetailBody`]. CLI consumes via `cmd::show`.
///
/// Runs under `spawn_blocking` (see dispatch site above) because
/// `plan()` is synchronous + sqlite-heavy.
fn handle_cmd_detail(
    id: String,
    events_limit: Option<usize>,
    index: &Index,
    blob_store: &BlobStore,
) -> CtlResponse {
    use shit_planner::{LiveStateProbe, PlannerStore, plan};

    // Bookmark-name aware id resolution. Try literal `<uuid>:<seq>`
    // first; on parse miss, route through the bookmark list.
    let (session, seq) = match parse_command_id(&id) {
        Ok(p) => p,
        Err(_) => match resolve_bookmark_name_to_command(&id, index) {
            Some(p) => p,
            None => {
                return CtlResponse::CmdNotFound { id };
            }
        },
    };
    let command_id = shit_planner::CommandId { session, seq };

    let record = match index.command_by_id(command_id) {
        Some(r) => r,
        None => return CtlResponse::CmdNotFound { id },
    };
    let all_events = command_events_with_checkpoint_gap(index, &record);
    let events_total = all_events.len();
    let checkpoint_scope = folder_checkpoint_scope(&all_events);

    // Build the plan from the FULL event set (truncating events
    // would skew the plan-summary's tier counts). Reusing the
    // existing planner entry point keeps the summary honest about
    // what `shit undo` would do.
    let probe = LiveStateProbe::new();
    let undo_plan = plan(record.clone(), &all_events, &probe, index);

    let mut tier_counts: std::collections::BTreeMap<String, usize> = Default::default();
    let mut has_refused = false;
    for node in &undo_plan.nodes {
        let tier = tier_label(node.op.tier());
        *tier_counts.entry(tier.to_string()).or_insert(0) += 1;
        if matches!(node.op.tier(), shit_planner::InverseTier::Refuse) {
            has_refused = true;
        }
    }
    // UndoPlan exposes a top-level helper; mirrors what handle_undo
    // checks before dispatching.
    let has_blocking_conflicts = undo_plan.has_blocking_conflicts();
    let total_nodes = undo_plan.nodes.len();

    let _ = blob_store; // Reserved for future per-event blob preview rendering.
    let mut detail = shit_proto::CmdDetailBody {
        session: record.command.session,
        seq: record.command.seq,
        cmd_string: record.cmd_string,
        cwd: record.cwd.to_string_lossy().into_owned(),
        pid: record.pid,
        shell_kind: record.shell_kind,
        exit_code: record.exit_code,
        started_at_unix_nanos: time_point_to_unix_nanos(record.started_at),
        ended_at_unix_nanos: record.ended_at.map(time_point_to_unix_nanos),
        events: Vec::new(),
        events_total,
        truncated_at: Some(0),
        checkpoint_scope,
        plan_summary: shit_proto::CmdDetailPlanSummary {
            total_nodes,
            tier_counts,
            has_blocking_conflicts,
            has_refused,
        },
    };

    // Encoding individual details gives a conservative frame budget
    // because each measurement includes its own frame header.
    let Ok(base) = encode_frame(&CtlResponse::CmdDetail(detail.clone())) else {
        return CtlResponse::Error("command summary is too large".into());
    };
    let mut bytes = base.len().saturating_add(16);
    for event in all_events.iter().take(events_limit.unwrap_or(events_total)) {
        let wire = event_to_wire(event);
        let Ok(encoded) = encode_frame(&wire) else {
            break;
        };
        bytes = bytes.saturating_add(encoded.len());
        if bytes > shit_proto::MAX_FRAME_SIZE {
            break;
        }
        detail.events.push(wire);
    }
    detail.truncated_at = (detail.events.len() < events_total).then_some(detail.events.len());
    CtlResponse::CmdDetail(detail)
}

/// AU30 — serialize one `CaptureEvent` to its wire form for the
/// detail response. `kind_label` lets the CLI dispatch to a
/// pretty-renderer; `kind_json` is the variant BODY only (the
/// outer externally-tagged wrapper `{"VariantName": ...}` that
/// serde emits by default is stripped here so the renderers can
/// treat `kind_json` as `{...inner...}` uniformly). New variants
/// just need a `capture_event_kind_label` entry — no per-variant
/// serialization code.
fn event_to_wire(event: &shit_planner::events::CaptureEvent) -> shit_proto::CmdDetailEventWire {
    let kind_json = serialize_kind_body(&event.kind);
    shit_proto::CmdDetailEventWire {
        id: event.id.0,
        ts_unix_nanos: time_point_to_unix_nanos(event.ts),
        kind_label: capture_event_kind_label(&event.kind).to_string(),
        kind_json,
        partial: event.partial,
    }
}

/// AU30 helper: emit the variant body as JSON, stripping the
/// externally-tagged wrapper that serde puts on enum values by
/// default. For struct variants (`FilePreImage { ... }`) the
/// wrapper is `{"FilePreImage": {...}}` — we return the inner
/// `{...}`. For tuple variants (`TreeOp(TreeOp)`) the wrapper is
/// `{"TreeOp": {"Create": {...}}}` — we return the inner
/// `{"Create": {...}}` which the renderer handles. For unit
/// variants (none today) the serde output would be the bare
/// string `"VariantName"`; we return `"null"` so the renderer's
/// JSON fallback can still parse cleanly.
fn serialize_kind_body(kind: &shit_planner::events::CaptureEventKind) -> String {
    let full = match serde_json::to_value(kind) {
        Ok(v) => v,
        Err(_) => return "null".into(),
    };
    let body = match full {
        serde_json::Value::Object(map) if map.len() == 1 => {
            // Externally-tagged enum: take the one (key, value)
            // pair via into_iter and ship the value.
            map.into_iter()
                .next()
                .map(|(_, v)| v)
                .unwrap_or(serde_json::Value::Null)
        }
        // Unit variants serialize as a bare string — no body to
        // ship; the renderer's kind_label dispatch carries enough
        // info on its own.
        serde_json::Value::String(_) => serde_json::Value::Null,
        other => other,
    };
    serde_json::to_string(&body).unwrap_or_else(|_| "null".into())
}

/// AU30 — stable string tag for each `CaptureEventKind` variant.
/// Used by the CLI as the dispatch key for pretty-rendering. New
/// variants must be added here too — the unit test
/// `capture_event_kind_label_covers_every_variant` guards against
/// drift.
fn capture_event_kind_label(kind: &shit_planner::events::CaptureEventKind) -> &'static str {
    use shit_planner::events::CaptureEventKind as K;
    match kind {
        K::FilePreImage { .. } => "FilePreImage",
        K::FileAppendPreStash { .. } => "FileAppendPreStash",
        K::TreeOp(_) => "TreeOp",
        K::MetadataChange { .. } => "MetadataChange",
        K::EnvDiff { .. } => "EnvDiff",
        K::ShellStateDiff { .. } => "ShellStateDiff",
        K::PackageOp { .. } => "PackageOp",
        K::SystemdOp { .. } => "SystemdOp",
        K::NetworkOp { .. } => "NetworkOp",
        K::ProcessOp { .. } => "ProcessOp",
        K::DbOp { .. } => "DbOp",
        K::ContainerOp { .. } => "ContainerOp",
        K::TerraformOp { .. } => "TerraformOp",
        K::KubectlOp { .. } => "KubectlOp",
        K::GhOp { .. } => "GhOp",
        K::CaptureRefused { .. } => "CaptureRefused",
        K::RenameCall { .. } => "RenameCall",
        K::RenameOutcome { .. } => "RenameOutcome",
        K::EntryEvidence(_) => "EntryEvidence",
        K::FolderCheckpoint { .. } => "FolderCheckpoint",
        K::FilePreImageObservation { .. } => "FilePreImageObservation",
    }
}

/// AU30 — stable string tag for each `InverseTier` variant.
/// Mirrors the planner enum; kept in sync via the unit test
/// `tier_label_covers_every_variant`.
fn tier_label(tier: shit_planner::InverseTier) -> &'static str {
    use shit_planner::InverseTier as T;
    match tier {
        T::Files => "Files",
        T::Env => "Env",
        T::Packages => "Packages",
        T::Network => "Network",
        T::Services => "Services",
        T::Processes => "Processes",
        T::Descriptor => "Descriptor",
        T::Cloud => "Cloud",
        T::Container => "Container",
        T::ShellState => "ShellState",
        T::Database => "Database",
        T::Refuse => "Refuse",
    }
}

/// AU30 — bookmark-name fallback for `shit show <name>`. Lists
/// every bookmark + matches by note (the user-typed name). On
/// no-match returns None so the caller emits CmdNotFound. Linear
/// scan — the bookmarks table is typically small (< 100 rows)
/// and this code path is interactive.
fn resolve_bookmark_name_to_command(name: &str, index: &Index) -> Option<(uuid::Uuid, u64)> {
    let rows = shit_store::bookmarks::list_all(index).ok()?;
    rows.into_iter()
        .find(|b| b.note.as_deref() == Some(name))
        .map(|b| (b.command.session, b.command.seq))
}

fn time_point_to_unix_nanos(tp: shit_planner::TimePoint) -> i64 {
    // TimePoint carries a u64 wallclock_unix_nanos; cast to i64 for
    // the wire. The `min(i64::MAX)` guard keeps us safe on the
    // pathological case where the daemon's wallclock disagreed with
    // Unix-epoch reality during ingest. The wire's signed i64
    // covers ±292 years from 1970 — comfortably wider than shit's
    // audit window.
    tp.wallclock_unix_nanos.min(i64::MAX as u64) as i64
}

/// S24.C — execute an UndoPlan derived from the most recent N completed
/// commands. Returns a wire-friendly report; the CLI prints it as-is.
fn folder_checkpoint_scope(events: &[shit_planner::events::CaptureEvent]) -> Option<String> {
    use shit_planner::events::CaptureEventKind;
    events.iter().find_map(|row| {
        let CaptureEventKind::FolderCheckpoint { root, .. } = &row.kind else {
            return None;
        };
        Some(format!(
            "Folder checkpoint for {} covers direct children only. Changes by other processes in the folder during the command are included. Changes elsewhere by programs without the preload library were not observed.",
            root.display(),
        ))
    })
}

fn command_events_with_checkpoint_gap(
    index: &Index,
    command: &shit_planner::CommandRecord,
) -> Vec<shit_planner::events::CaptureEvent> {
    use shit_planner::events::{COMMAND_CAPTURE_GAP, CaptureEvent, CaptureEventKind, EventId};
    let gap = |detail| CaptureEvent {
        id: EventId(0),
        command: command.command,
        ts: command.started_at,
        partial: false,
        kind: CaptureEventKind::CaptureRefused {
            class: COMMAND_CAPTURE_GAP.into(),
            path: command.cwd.clone(),
            detail,
        },
    };
    let mut events = match index.checked_events_for_command(command.command) {
        Ok(events) => events,
        Err(err) => return vec![gap(format!("cannot read command events: {err}"))],
    };
    if command.ended_at.is_none()
        && !events.iter().any(|event| {
            matches!(
                &event.kind,
                CaptureEventKind::CaptureRefused { class, .. } if class == COMMAND_CAPTURE_GAP
            )
        })
    {
        match index.checkpoint_state(command.command) {
            Ok((true, false)) => events.push(gap(
                "checkpoint-journal: no durable folder checkpoint evidence at close".into(),
            )),
            Ok(_) => {}
            Err(err) => events.push(gap(format!("cannot read command checkpoint state: {err}"))),
        }
    }
    events
}

fn handle_undo(
    req: UndoRequest,
    allow_partial: bool,
    index: &Index,
    blob_store: &BlobStore,
    helper_link: Option<Arc<crate::helper_link::HelperLink>>,
) -> CtlResponse {
    use shit_planner::orchestrator::{UndoOptions, run_undo_request};
    use shit_planner::{ConflictPolicy, FileExecutor, LiveStateProbe, OutcomeKind};

    let policy = match req.on_conflict {
        ConflictPolicyWire::Abort => ConflictPolicy::Abort,
        ConflictPolicyWire::Skip => ConflictPolicy::Skip,
        ConflictPolicyWire::Force => ConflictPolicy::Force,
    };

    let paths_filter = match shit_planner::compile_paths_filter(&req.paths) {
        Ok(set) => set,
        Err(e) => {
            return CtlResponse::Error(format!("undo: bad --paths filter: {e}"));
        }
    };

    let commands = match index.list_recent_commands(req.steps.max(1)) {
        Ok(v) => v,
        Err(e) => {
            return CtlResponse::Error(format!("undo: list_recent_commands: {e}"));
        }
    };
    if commands.is_empty() {
        return CtlResponse::UndoReport(UndoReportWire {
            commands_attempted: 0,
            ops_applied: 0,
            ops_skipped: 0,
            ops_failed: 0,
            ops_conflicted: 0,
            ops_refused: 0,
            dry_run: req.dry_run,
            summary: "no completed commands recorded; nothing to undo".to_string(),
            detail_lines: Vec::new(),
            refusal_lines: Vec::new(),
        });
    }

    let probe = LiveStateProbe::new();
    let reader = BlobReaderShim { blob_store };

    let commands_attempted = commands.len() as u32;
    let mut ops_applied = 0u32;
    let mut ops_skipped = 0u32;
    let mut ops_failed = 0u32;
    let mut ops_conflicted = 0u32;
    let mut ops_refused = 0u32;
    let mut detail_lines: Vec<String> = Vec::new();
    let mut refusal_lines: Vec<String> = Vec::new();

    let executor_for = |cmd: &shit_planner::CommandRecord| {
        // AR06.1: per-command executor so the shell-state runner
        // can be wired with the session-specific precmd-queue
        // path. Other tier executors are cheap stateless wrappers
        // (PrivilegedXxxRunner = unit struct), so rebuilding every
        // iteration is no measurable cost.
        let mut shell_state_exec = shit_planner::executors::shell_state::ShellStateExecutor::new(
            shit_planner::executors::shell_state::SystemShellStateRunner::new()
                .with_session(cmd.command.session.to_string()),
        );
        if req.apply_shell_state {
            // AR06.6 — pick the snippet target by session shell.
            // Before this, the daemon always handed the bash
            // snippet to the precmd-queue regardless of the user's
            // shell — fine when only bash had a hook, broken once
            // zsh ships its own.
            use shit_planner::executors::shell_state::ShellTarget;
            let target = match cmd.shell_kind {
                shit_proto::ShellKind::Bash => ShellTarget::Bash,
                shit_proto::ShellKind::Zsh => ShellTarget::Zsh,
                shit_proto::ShellKind::Fish => ShellTarget::Fish,
                shit_proto::ShellKind::Unknown => ShellTarget::Bash,
            };
            shell_state_exec = shell_state_exec.with_apply(target);
        }
        // AU28 — when a helper link is alive, wrap it in the
        // privileged-op router so FileExecutor can dispatch chown
        // (and post-AU22, mknod) requests to the helper. In
        // degraded mode (no helper), fall back to NoOp — the
        // executor surfaces the original EPERM as Failed{...}.
        let priv_router = crate::priv_op_router::EitherRouter::from_optional_link(
            helper_link.as_ref().map(Arc::clone),
        );
        MultiTierExecutor {
            file_executor: FileExecutor::with_privileged_router(&reader, priv_router),
            package_executor: shit_planner::executors::PackageExecutor::new(PrivilegedPkgRunner),
            service_executor: shit_planner::executors::ServiceExecutor::new(PrivilegedSvcRunner),
            network_executor: shit_planner::executors::NetworkExecutor::new(PrivilegedNetRunner),
            container_executor: shit_planner::executors::ContainerExecutor::new(
                DaemonContainerRunner { blob_store },
            ),
            terraform_executor: shit_planner::executors::terraform::TerraformExecutor::new(
                DaemonTerraformRunner,
            ),
            kubectl_executor: shit_planner::executors::kubectl::KubectlExecutor::new(
                DaemonKubectlRunner,
            ),
            gh_executor: shit_planner::executors::gh::GhExecutor::new(DaemonGhRunner),
            shell_state_executor: shell_state_exec,
        }
    };

    let commands = commands.into_iter().map(|cmd| {
        let events = command_events_with_checkpoint_gap(index, &cmd);
        if let Some(scope) = folder_checkpoint_scope(&events) {
            detail_lines.push(scope);
        }
        (cmd, events)
    });
    let reports = run_undo_request(
        commands,
        index,
        &reader,
        &probe,
        executor_for,
        &UndoOptions {
            dry_run: req.dry_run,
            policy,
            paths_filter,
            allow_partial,
        },
    );
    for report in reports {
        detail_lines.extend(
            report
                .plan_summary
                .notes
                .iter()
                .map(|note| format!("note: {note}")),
        );
        for rec in &report.records {
            match rec.outcome_kind {
                OutcomeKind::Applied | OutcomeKind::WouldApply => {
                    ops_applied += 1;
                    if let Some(d) = rec.detail.as_deref() {
                        detail_lines.push(format!("note: {d}"));
                    }
                }
                OutcomeKind::Skipped => {
                    // AR07.2: separate refuse-list short-circuits
                    // from generic skip (filtered-by-path, conflict-
                    // skip). The orchestrator stamped the detail
                    // string with the catalog class + reason +
                    // remediation; surface it under refusal_lines
                    // so the CLI can render it under its own
                    // "Refused:" header.
                    //
                    // AR07.4: prepend the command-string so the user
                    // can correlate the refusal back to what they
                    // ran. Without this, multi-command undo (`shit
                    // undo --steps N` with N > 1) shows N refusal
                    // lines and the user can't tell which command
                    // triggered which.
                    if matches!(rec.op, shit_planner::InverseOp::Refuse { .. }) {
                        ops_refused += 1;
                        if let Some(d) = rec.detail.as_deref() {
                            let cmd_str = report
                                .plan_summary
                                .cmd_string
                                .as_deref()
                                .unwrap_or("<unknown command>");
                            refusal_lines.push(format!("`{cmd_str}` -> {d}"));
                        }
                    } else {
                        ops_skipped += 1;
                        // AR06.6 — surface shell-state informational
                        // bodies (fish snippets, default no-apply
                        // mode) so the user actually sees what to
                        // copy-paste. Other skip categories (filtered
                        // by --paths, conflict-skip) stay silent here
                        // — their detail is either obvious from
                        // context or already surfaced elsewhere.
                        if let Some(d) = rec.detail.as_deref() {
                            match rec.op {
                                _ if allow_partial => {
                                    detail_lines.push(format!("left undone: {:?} — {d}", rec.op));
                                }
                                shit_planner::InverseOp::ShellStateRestore { .. } => {
                                    detail_lines.push(format!("shell-state: {d}"));
                                }
                                shit_planner::InverseOp::RemoveBornDir { .. } => {
                                    detail_lines.push(format!("directory cleanup skipped: {d}"));
                                }
                                _ => {}
                            }
                        }
                    }
                }
                OutcomeKind::Failed => {
                    ops_failed += 1;
                    detail_lines.push(format!(
                        "failed: {:?} — {}",
                        rec.tier,
                        rec.detail.as_deref().unwrap_or("(no detail)")
                    ));
                }
                OutcomeKind::ConflictSoft
                | OutcomeKind::ConflictHard
                | OutcomeKind::ConflictMissing
                | OutcomeKind::ConflictPhantom => {
                    ops_conflicted += 1;
                    detail_lines.push(format!(
                        "conflict ({:?}): {}",
                        rec.outcome_kind,
                        rec.detail.as_deref().unwrap_or("(no detail)")
                    ));
                }
            }
        }
    }

    let summary = format!(
        "undo report: commands={commands_attempted} applied={ops_applied} \
         skipped={ops_skipped} refused={ops_refused} failed={ops_failed} \
         conflicts={ops_conflicted} dry_run={}",
        req.dry_run,
    );
    CtlResponse::UndoReport(UndoReportWire {
        commands_attempted,
        ops_applied,
        ops_skipped,
        ops_failed,
        ops_conflicted,
        ops_refused,
        dry_run: req.dry_run,
        summary,
        detail_lines,
        refusal_lines,
    })
}

#[cfg(test)]
mod cmd_detail_helpers_tests {
    use super::*;
    use shit_planner::events::CaptureEventKind;

    #[test]
    fn time_point_round_trips_under_i64_max() {
        let tp = shit_planner::TimePoint::new(7, 1_700_000_000_000_000_000);
        assert_eq!(time_point_to_unix_nanos(tp), 1_700_000_000_000_000_000);
    }

    #[test]
    fn time_point_saturates_at_i64_max() {
        let tp = shit_planner::TimePoint::new(0, u64::MAX);
        assert_eq!(time_point_to_unix_nanos(tp), i64::MAX);
    }

    #[test]
    fn tier_label_is_stable_for_every_variant() {
        // The match in `tier_label` is exhaustive by language rule,
        // so missing a new variant compile-fails. This test pins
        // the *strings* so any rename in the renderer's dispatch
        // surface is intentional + reviewable.
        use shit_planner::InverseTier as T;
        for (tier, want) in [
            (T::Files, "Files"),
            (T::Env, "Env"),
            (T::Packages, "Packages"),
            (T::Network, "Network"),
            (T::Services, "Services"),
            (T::Processes, "Processes"),
            (T::Descriptor, "Descriptor"),
            (T::Cloud, "Cloud"),
            (T::Container, "Container"),
            (T::ShellState, "ShellState"),
            (T::Database, "Database"),
            (T::Refuse, "Refuse"),
        ] {
            assert_eq!(tier_label(tier), want);
        }
    }

    #[test]
    fn serialize_kind_body_strips_external_tag_for_struct_variant() {
        // AU30 + AU23 regression — without the wrapper strip,
        // ContainerOp serializes as
        //   {"ContainerOp": {"runtime": "Docker", "op": ...}}
        // and the renderer's `obj.get("runtime")` returns None.
        // After strip, the body is `{"runtime": "Docker", "op": ...}`
        // which is what render_container_op consumes.
        use shit_planner::inverse::{ContainerOp, ContainerRuntime};
        let ev = CaptureEventKind::ContainerOp {
            runtime: ContainerRuntime::Docker,
            op: ContainerOp::Pull {
                image: "alpine:latest".into(),
                resolved_id: Some("sha256:abc123".into()),
            },
            captured_config: vec![],
            stash_image: None,
            stash_tarball: None,
        };
        let body = serialize_kind_body(&ev);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let obj = v.as_object().expect("body should be a JSON object");
        assert_eq!(obj.get("runtime").and_then(|v| v.as_str()), Some("Docker"));
        assert!(
            obj.contains_key("op"),
            "body should expose `op` at top level (stripped wrapper)"
        );
        let op = obj.get("op").and_then(|v| v.as_object()).unwrap();
        let pull = op.get("Pull").and_then(|v| v.as_object()).unwrap();
        assert_eq!(
            pull.get("image").and_then(|v| v.as_str()),
            Some("alpine:latest")
        );
        assert_eq!(
            pull.get("resolved_id").and_then(|v| v.as_str()),
            Some("sha256:abc123")
        );
    }

    #[test]
    fn capture_event_kind_label_matches_capture_refused() {
        // Lightweight smoke that the dispatch labels match what
        // the renderer expects. Constructing every variant is
        // heavy; the compiler enforces exhaustive matching, so a
        // single representative + the renderer's tests cover the
        // round-trip.
        let ev = CaptureEventKind::CaptureRefused {
            class: "remote-push".into(),
            path: std::path::PathBuf::from("/dev/null"),
            detail: "AU15 refuse".into(),
        };
        assert_eq!(capture_event_kind_label(&ev), "CaptureRefused");
    }
}
