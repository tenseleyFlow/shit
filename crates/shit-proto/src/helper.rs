// SPDX-License-Identifier: AGPL-3.0-or-later

//! Helper IPC protocol — the surface between `shitd` and `shit-helper`.
//!
//! Transport: SOCK_SEQPACKET UDS with [`crate::frame`] framing on each
//! datagram. Each `HelperFrame` carries a single message; fds are
//! attached via `SCM_RIGHTS` out-of-band (see `shit-helper` / `shitd`
//! `helper_link` for the sendmsg/recvmsg plumbing).
//!
//! Wire-version negotiation is the first thing on every connection;
//! every message after `Handshake` is tagged with the same wire version
//! as the framing layer carries in its header byte.
//!
//! See `.docs/audits/helper-protocol.md` for the threat model and
//! mitigation map.

use crate::ShellKind;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum helper frame size. Larger than the shell-hook frame
/// (`MAX_FRAME_SIZE = 4 KiB`) because AuthEvent path_hints can be up to
/// `PATH_MAX`. Helper messages travel over SEQPACKET; we still enforce
/// a hard cap on the decode side to defeat resource exhaustion.
pub const MAX_HELPER_FRAME_SIZE: usize = 8 * 1024;

/// Hard cap for `path_hint` strings. Slightly below PATH_MAX so we can
/// fit the rest of the message comfortably under [`MAX_HELPER_FRAME_SIZE`].
pub const HELPER_PATH_HINT_MAX: usize = 4000;

/// Helper protocol version negotiated at handshake. We bump this whenever
/// the message catalog changes incompatibly. Match-or-fail: helper and
/// daemon must agree exactly; cross-version connections refuse.
///
/// **Version 2 (S24.A):** added `HelperResponse::CapturedPreImage` for
/// the kqueue post-hoc capture path; daemon learns to recvmsg with a
/// cmsg buffer to extract the SCM_RIGHTS-attached staging fd.
///
/// **Version 5 (R3 slice A):** added `HelperResponse::CaptureRefused`
/// (an observation that capture for a command is incomplete) and
/// `HelperResponse::UnwatchTreeFlushed` (the close barrier for
/// `UnwatchTree`).
///
/// **Version 6 (L4/L4b):** `CapturedPreImage` gained `rdev` and
/// `device_token`; `ApplyMknod` carries `DeviceEvidence`;
/// `PrivilegedOpOutcome` gained `Conflict` and `Refused`.
///
/// **Version 7 (L6, #227):** `ApplyChown` carries `OwnerEvidence`; the
/// Linux helper refuses a chown without a token it issued for that file.
///
/// **Version 8 (B6):** `WatchTree` carries `zfs_snapshot`, the snapshot
/// the daemon took for the command; the BSD helper answers writes and
/// deletes of files that snapshot holds with `SnapshotPreImage`.
///
/// **Version 9 (B6r):** snapshot writes report their final content hash
/// at the close barrier. Snapshot xattrs come from the daemon's fd.
pub const HELPER_PROTOCOL_VERSION: u16 = 9;

/// Capabilities the daemon expects the helper to expose. Helper replies
/// with the subset it can actually provide given the current platform
/// and privilege level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HelperCaps {
    /// Tracks a process subtree and reports descendant write-intent syscalls.
    pub watch_tree: bool,
    /// Subscribes to per-syscall auth events (ES / fanotify-perm / eBPF-LSM).
    pub auth_subscribe: bool,
    /// Installs package-manager native hooks (apt/pacman/dnf/brew/pkg).
    pub package_hook: bool,
}

impl HelperCaps {
    pub const fn full() -> Self {
        Self {
            watch_tree: true,
            auth_subscribe: true,
            package_hook: true,
        }
    }

    pub const fn degraded() -> Self {
        Self {
            watch_tree: false,
            auth_subscribe: false,
            package_hook: false,
        }
    }

    pub fn intersect(self, other: Self) -> Self {
        Self {
            watch_tree: self.watch_tree && other.watch_tree,
            auth_subscribe: self.auth_subscribe && other.auth_subscribe,
            package_hook: self.package_hook && other.package_hook,
        }
    }
}

/// Code-signature kind reported by the helper at startup
/// (M07.C.1). macOS-specific today; other platforms send
/// `SignatureKind::NotApplicable` via the `SelfVerifyReport`
/// wire shape and the daemon ignores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureKind {
    /// Ad-hoc signed (no team identifier). Local dev builds,
    /// SIP-disabled power-user installs.
    AdHoc,
    /// Signed with a Developer ID Application certificate.
    /// Production release artifacts (post-M04 with paperwork).
    DeveloperIdApplication,
    /// Signed but with an unrecognized authority chain.
    /// Suspicious; daemon logs at WARN.
    UnknownAuthority,
    /// Unsigned binary. Pre-M04 dev builds AND tampered
    /// binaries both land here; the daemon discriminates via
    /// the platform's expected state.
    Unsigned,
    /// Reported on non-macOS platforms — `SelfVerifyReport` is
    /// always populated on the wire for forward-compat but
    /// non-macOS helpers carry this sentinel.
    NotApplicable,
}

/// Self-verification report sent on the handshake (M07.C.3).
/// macOS helper runs `codesign --verify --strict --deep` on
/// itself + extracts metadata via `codesign -d --verbose=4`.
/// Other platforms populate it with `NotApplicable` so the
/// wire shape stays the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfVerifyReport {
    /// True if the verify call succeeded. Daemon refuses the
    /// helper handshake on `ok=false` (macOS) and logs at
    /// ERROR; on other platforms the field is informational.
    pub ok: bool,
    /// When `ok=false`, the platform-specific failure detail
    /// (e.g. `"codesign --verify: code object is not signed at all"`).
    pub reason: Option<String>,
    /// Apple Team Identifier (10-char string) extracted from
    /// `codesign -d --verbose=4`. `None` for ad-hoc / unsigned
    /// / non-macOS.
    pub team_id: Option<String>,
    /// Signature shape. Daemon logs at INFO; informational.
    pub signature_kind: SignatureKind,
}

impl SelfVerifyReport {
    /// Sentinel for platforms that don't run the codesign
    /// check. Used by Linux + FreeBSD helpers so the field is
    /// populated end-to-end without per-platform optionality
    /// at the call site.
    pub fn not_applicable() -> Self {
        Self {
            ok: true,
            reason: None,
            team_id: None,
            signature_kind: SignatureKind::NotApplicable,
        }
    }
}

/// Kind of kernel auth event surfaced by the helper. Mirrors the
/// per-platform event taxonomy at a portable level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthEventKind {
    /// File about to be opened for writing.
    OpenForWrite,
    /// File about to be renamed.
    Rename,
    /// File about to be unlinked.
    Unlink,
    /// File about to be mmap'd with PROT_WRITE | MAP_SHARED.
    MmapWrite,
    /// File about to be truncated.
    Truncate,
}

impl AuthEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenForWrite => "open-for-write",
            Self::Rename => "rename",
            Self::Unlink => "unlink",
            Self::MmapWrite => "mmap-write",
            Self::Truncate => "truncate",
        }
    }
}

/// Daemon → helper message catalog. The daemon initiates: handshake,
/// scope watches, decide on pending auth events, ping, shutdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelperRequest {
    /// First message on a fresh connection.
    Handshake {
        daemon_pid: u32,
        daemon_uid: u32,
        protocol_version: u16,
        capability_request: HelperCaps,
    },
    WatchTree {
        root_pid: u32,
        descendants_too: bool,
        session: Uuid,
        command_seq: u64,
        shell_kind: ShellKind,
        /// Absolute cwd path that the helper should watch. B05:
        /// daemon forwards this from `HookMessage::PreExec::cwd_path`.
        /// Under Capsicum capability mode the helper can't resolve cwd
        /// from `root_pid` via sysctl (KERN_PROC_CWD isn't whitelisted),
        /// so the path arrives pre-resolved.
        cwd_path: String,
        /// B6 - the ZFS snapshot the daemon took of the cwd's dataset
        /// before this command ran. `None` when the cwd is not on ZFS
        /// or the daemon may not snapshot it.
        zfs_snapshot: Option<ZfsSnapshotRef>,
    },
    UnwatchTree {
        session: Uuid,
        command_seq: u64,
    },
    /// Daemon's decision on a pending `AuthEvent`. Helper unblocks the
    /// kernel syscall after applying.
    AuthDecision {
        session: Uuid,
        seq: u64,
        decision: AuthDecision,
    },
    Ping {
        nonce: u64,
    },
    /// Tell the helper to exit cleanly. `reason` lands in the helper's
    /// shutdown log line — useful for debugging.
    Shutdown {
        reason: String,
    },
    /// DR-15 privileged-op routing: ask the helper to chown a path
    /// the daemon's unprivileged FileExecutor couldn't touch (target
    /// uid/gid differs from the daemon's effective uid, kernel
    /// returned EPERM).
    ///
    /// #227 / D-28: the Linux helper acts only with `owner` evidence, a
    /// token this helper process issued for the file at `path` with this
    /// `(dev, inode)` and this `uid`/`gid` as its owner. It opens the
    /// parent without following symlinks, requires the entry to still
    /// be that inode on that device, and changes it through the held
    /// fd. Anything else is refused. The macOS and FreeBSD helpers issue
    /// no capture tokens yet; they ignore `owner` and chown the path as
    /// before.
    ApplyChown {
        session: Uuid,
        command_seq: u64,
        path: String,
        uid: u32,
        gid: u32,
        /// `true` = change the entry itself, not a symlink's target.
        /// The Linux helper never follows a symlink: with `false` and a
        /// symlink at `path`, it refuses.
        no_dereference: bool,
        /// #227 - the capture evidence for this ownership change.
        owner: Option<OwnerEvidence>,
    },
    /// DR-15 privileged-op routing: mknod for character/block special
    /// files and FIFOs. Same audit shape as ApplyChown — helper
    /// rejects when the path escapes the watched scope.
    ApplyMknod {
        session: Uuid,
        command_seq: u64,
        path: String,
        /// `S_IFCHR | S_IFBLK | S_IFIFO` plus the permission bits.
        mode: u32,
        /// Major + minor packed via libc::makedev. Ignored when
        /// `mode` indicates a FIFO.
        dev: u64,
        /// L4b - the capture evidence for a block/char node: the
        /// token the helper issued when it saw the node unlinked, and
        /// the fields that token covers beyond `path`, `mode` and
        /// `dev`. The helper refuses a device mknod without it, or when
        /// the token does not verify against every requested field.
        device: Option<DeviceEvidence>,
    },
}

/// L4b - opaque proof that this helper process observed a device node
/// being unlinked. `helper` names the helper process that issued it (a
/// random id chosen at helper start, so a restarted helper can say why
/// it refuses); `mac` is HMAC-SHA256 under a key that never leaves that
/// process. The daemon stores and returns both; it cannot mint one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureToken {
    pub helper: [u8; 16],
    pub mac: [u8; 32],
}

/// L4b - why the helper would not vouch for a device-node capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UntrustedSource {
    /// The source filesystem is mounted `nodev`.
    Nodev,
    /// `fstatvfs` on the held node failed, so the helper does not know.
    Unknown,
}

/// L4b - the captured identity of a device node, sent back with an
/// `ApplyMknod` so the helper can check its token. `session` and
/// `command_seq` are those of the command that removed the node, not of
/// the undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEvidence {
    pub uid: u32,
    pub gid: u32,
    /// `(st_dev, st_ino)` of the removed node.
    pub dev: u64,
    pub inode: u64,
    pub session: Uuid,
    pub command_seq: u64,
    pub token: CaptureToken,
}

/// #227 - the captured identity of a file whose owner an `ApplyChown`
/// gives back. The token covers `(dev, inode)`, the request's `path`,
/// `uid` and `gid`, and the command that changed the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerEvidence {
    /// `(st_dev, st_ino)` of the file at capture.
    pub dev: u64,
    pub inode: u64,
    pub session: Uuid,
    pub command_seq: u64,
    pub token: CaptureToken,
}

/// Helper → daemon message catalog. The helper reports its capabilities,
/// surfaces kernel events, and replies to pings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelperResponse {
    /// Helper's reply to `HelperRequest::Handshake`.
    HandshakeAck {
        helper_pid: u32,
        helper_uid: u32,
        protocol_version: u16,
        granted: HelperCaps,
        /// Free-form helper version string (e.g. `"shit-helper 0.1.0 (commit abc123)"`).
        helper_version: String,
        /// Capture tier classifier the helper is actually running on
        /// (DR-66). Examples: `"endpoint-security"`, `"fanotify"`,
        /// `"ebpf-lsm"`, `"kqueue"`, `"preload-shim"`, `"degraded"`.
        /// Daemon stashes this in `Stats::kernel_tier` so
        /// `shit metrics` surfaces what's actually active.
        kernel_tier: String,
        /// M03.x.POWER-USER.3 — when `kernel_tier != "endpoint-security"`
        /// on macOS, names the SPECIFIC reason ES isn't running
        /// (e.g. `"NotEntitled: SIP+AuthRoot+AMFI bypass needed"`,
        /// `"NotPrivileged: helper not running as root"`,
        /// `"NotSupportedOnThisOs"`). `None` when the tier is the
        /// intended one or the platform doesn't have a degraded ES
        /// path. The doctor reads this to drive its
        /// `shit setup-es-mode` remediation surface.
        ///
        /// serde-default so pre-3 helpers' acks deserialize cleanly
        /// (they emit no `degraded_reason` field; daemon sees
        /// `None`, behavior unchanged from pre-3 baseline).
        #[serde(default)]
        degraded_reason: Option<String>,
        /// M07.C.3 — code-signature self-verification result.
        /// macOS helpers run `codesign --verify --strict --deep`
        /// on themselves at startup and ship the result here.
        /// Other platforms populate `SelfVerifyReport::not_applicable()`.
        ///
        /// serde-default with `not_applicable()` shape so
        /// pre-M07.C helpers' acks deserialize cleanly (daemon
        /// observes the sentinel and treats them as it would
        /// any non-macOS platform).
        #[serde(default = "SelfVerifyReport::not_applicable")]
        self_verify: SelfVerifyReport,
    },
    /// One pending auth event awaiting daemon's `AuthDecision`. The
    /// content fd (when needed) is attached via SCM_RIGHTS — never
    /// inline.
    AuthEvent {
        session: Uuid,
        seq: u64,
        kind: AuthEventKind,
        /// True when the corresponding sendmsg included a writable fd
        /// in `SCM_RIGHTS`. Decoders must recvmsg with a cmsg buffer.
        fd_sent_via_scm: bool,
        /// Optional path hint for telemetry. Bounded by
        /// [`HELPER_PATH_HINT_MAX`]; the authoritative reference is the
        /// fd, not this string.
        path_hint: Option<String>,
        dev: u64,
        inode: u64,
        requesting_pid: u32,
    },
    /// One post-hoc captured pre-image (S24.A, kqueue-tier producer).
    /// The bytes themselves arrive out-of-band via `SCM_RIGHTS` — the
    /// helper opens a staging file (or `memfd_create` on Linux,
    /// `shm_open(SHM_ANON)` on FreeBSD), writes the pre-image, and
    /// attaches the fd to the sendmsg. Daemon recvmsg's with a cmsg
    /// buffer to recover the fd, then reads, hashes (verify against
    /// `blob_hash`), and ingests into the canonical blob store.
    ///
    /// One-way: no daemon decision needed (unlike `AuthEvent`) because
    /// the kqueue path is post-hoc — the user's syscall has already
    /// completed by the time we emit this.
    CapturedPreImage {
        session: Uuid,
        seq: u64,
        /// Inode identity at capture time. Raw `(dev, inode)` rather
        /// than `shit_planner::InodeRef` to keep `shit-proto` free of
        /// the planner dep; daemon converts on ingest.
        dev: u64,
        inode: u64,
        /// Path the helper resolved the fd to at capture time. Bounded
        /// by [`HELPER_PATH_HINT_MAX`]. `None` when path recovery
        /// failed (e.g. inode-only access after unlink + dir close).
        path: Option<String>,
        /// blake3 hash the helper claims over the staging file's bytes.
        /// Daemon recomputes on ingest and refuses on mismatch — this
        /// is the integrity check that justifies the helper writing
        /// blobs the daemon trusts.
        blob_hash: [u8; 32],
        /// Size of the blob the helper claims it wrote. Daemon sizes
        /// its read buffer to this and refuses if the actual read
        /// length disagrees.
        stored_bytes: u64,
        /// Hash of the file's content immediately after the user's
        /// mutation (helper reads the post-state when reachable).
        /// `None` when the file was unlinked (the user `rm`'d it) and
        /// there is no post-state on disk to hash.
        post_content_hash: Option<[u8; 32]>,
        /// Stat-style metadata at capture time. Daemon converts to
        /// `shit_planner::FileMetadata` for `CaptureEvent::FilePreImage`.
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_unix_nanos: i128,
        /// User-namespace xattrs at capture time (W09.21). Empty when
        /// the FS has none or the read failed.
        xattrs: std::collections::BTreeMap<String, Vec<u8>>,
        /// True when this capture was triggered by `NOTE_DELETE`. The
        /// daemon journals a paired `TreeOp::Unlink` so `shit undo`
        /// knows to recreate the file at `path`, not just restore the
        /// blob content to a now-deleted path.
        is_delete: bool,
        /// True when the corresponding sendmsg included the staging
        /// fd via `SCM_RIGHTS`. Decoders must recvmsg with a cmsg
        /// buffer to extract the fd.
        fd_sent_via_scm: bool,
        /// M03.x.SETATTR — BSD/macOS st_flags at capture time. 0 on
        /// Linux (no chflags concept) and on captures pre-dating
        /// M03.x.SETATTR; `#[serde(default)]` keeps those decodable.
        #[serde(default)]
        flags: u32,
        /// L4 — `st_rdev` of a block/char node being unlinked, from the
        /// held fd's fstat. 0 for every other capture. Only meaningful
        /// with `is_delete` and a device `mode`.
        #[serde(default)]
        rdev: u64,
        /// L4b - set only for a block/char node the helper saw being
        /// unlinked through a held fd: its proof of the capture, which
        /// a later `ApplyMknod` must present. See [`CaptureToken`].
        #[serde(default)]
        device_token: Option<CaptureToken>,
        /// L4b - set when the helper issued no token because it could not
        /// trust the source filesystem: mounted `nodev` (FUSE always is;
        /// such a filesystem can report any rdev), or its flags could not
        /// be read. Undo refuses with the matching reason.
        #[serde(default)]
        device_untrusted: Option<UntrustedSource>,
    },
    /// W02.B.live-baseline — one regular file's content snapshot,
    /// captured at session-open by the helper-side baseline walker
    /// BEFORE any user command runs in this cwd.
    ///
    /// Same on-wire shape as `CapturedPreImage` (blob delivered
    /// out-of-band via SCM_RIGHTS staging fd; this message carries
    /// the metadata + integrity hash). The semantic difference is
    /// daemon-side: instead of inserting a `FilePreImage` event into
    /// the journal immediately, the daemon stores this in the
    /// per-cwd `LiveBaseline` cache. On the first subsequent
    /// `NOTE_WRITE` for this inode within a command, the daemon
    /// promotes the cached blob into a real `FilePreImage` event
    /// tied to that command's `CommandId`.
    ///
    /// Not tied to a `seq` — baselines pre-date any command. The
    /// `session` field is the session that triggered the walker;
    /// the `cwd` field is the path the LiveBaseline cache keys on.
    BaselineCaptured {
        session: Uuid,
        /// Absolute cwd whose baseline this entry belongs to. Daemon
        /// uses this to find the LiveBaseline cache slot.
        cwd: String,
        /// Inode identity at baseline time. Becomes the cache key.
        dev: u64,
        inode: u64,
        /// Absolute path of the file at baseline time.
        path: String,
        /// blake3 hash claimed for the staged content. Daemon
        /// recomputes on ingest and refuses on mismatch — same
        /// integrity-check contract as `CapturedPreImage`.
        blob_hash: [u8; 32],
        /// Bytes the helper wrote to the staging fd.
        stored_bytes: u64,
        /// Metadata at baseline time.
        mode: u32,
        uid: u32,
        gid: u32,
        mtime_unix_nanos: i128,
        /// User-namespace xattrs at baseline time (W09.21). Empty when
        /// the FS has none or the read failed.
        xattrs: std::collections::BTreeMap<String, Vec<u8>>,
        /// Always `true` when this variant is sent — the staging fd
        /// is attached via SCM_RIGHTS. Mirrors `CapturedPreImage`'s
        /// flag for decoder symmetry.
        fd_sent_via_scm: bool,
    },
    /// W02.B.live-baseline — helper has finished walking the watched
    /// cwd's subtree. Daemon flips the `LiveBaseline` cache entry
    /// for `cwd` from `Pending` to `Ready`. Pre-image promotions
    /// arriving after this are guaranteed to find their inode in
    /// the cache (if it existed at session-open).
    BaselineWalkComplete {
        session: Uuid,
        cwd: String,
        /// Number of `BaselineCaptured` messages emitted during
        /// the walk. Daemon can sanity-check against its received
        /// count.
        file_count: u64,
        /// `true` when the walker hit a recoverable error mid-walk
        /// (permission, size cap, depth limit short-circuit). The
        /// baseline is still usable for the files it did capture;
        /// promotions for un-baselined inodes fall through to
        /// layer 3.
        partial: bool,
    },
    /// S29.1 — tree-mutation observation (mkdir/rmdir/rename/symlink/link).
    /// One-way: no blob attached; the daemon converts to
    /// `CaptureEventKind::TreeOp(...)` and journals.
    TreeMutation {
        session: Uuid,
        seq: u64,
        op: TreeOpWire,
        ts_unix_nanos: u64,
    },
    /// S29.3 — metadata mutation observation (chmod/chown/touch).
    /// `before` is the snapshot captured at fd-registration time (or
    /// after the last MetadataChange event for this fd); `after` is
    /// the current `fstat` reading. Daemon converts to
    /// `CaptureEventKind::MetadataChange { ... }`.
    CapturedMetadataChange {
        session: Uuid,
        seq: u64,
        dev: u64,
        inode: u64,
        path: Option<String>,
        before: FileMetadataWire,
        after: FileMetadataWire,
        ts_unix_nanos: u64,
    },
    /// DR-15 result of `ApplyChown` / `ApplyMknod`. Helper either
    /// applied the op or refused with a category.
    PrivilegedOpResult {
        session: Uuid,
        command_seq: u64,
        outcome: PrivilegedOpOutcome,
    },
    Pong {
        nonce: u64,
    },
    /// AR00.5 / task #105 — helper has finished handling
    /// `HelperRequest::WatchTree` for this (session, command_seq).
    /// Specifically:
    ///   - the kernel-tier reader(s) for this watch are live (BPF
    ///     programs attached + ringbuf readers spawned on Linux LSM
    ///     tier, fanotify mark installed on the fanotify-perm tier),
    ///   - the watch root has been snapshotted into per-CommandId
    ///     pre-image state (Linux pre_open_tree / BSD register_subtree).
    ///
    /// The daemon uses this as the "capture is genuinely live"
    /// signal to release any shell-hook PreExec callers waiting on
    /// `CtlRequest::WaitWatchReady`. Without this, the daemon would
    /// have to ack PreExec optimistically and the shell would race
    /// the helper's setup on every cold-start command.
    WatchTreeReady {
        session: Uuid,
        command_seq: u64,
    },
    /// Helper is about to exit; no further messages will arrive after this.
    ShutdownAck {
        reason: String,
    },
    /// Helper saw something it couldn't handle. Includes a short reason
    /// for the daemon's logs. Helper does *not* exit on this; the daemon
    /// decides what to do.
    Error {
        message: String,
    },
    /// Helper could not attach capture for this (session, command_seq)
    /// (cwd unavailable, subtree registration refused, attach timeout).
    /// The daemon releases any `WaitWatchReady` caller immediately with
    /// ready=false instead of letting it run to its timeout. Capture is
    /// still not claimed for the command.
    WatchTreeFailed {
        session: Uuid,
        command_seq: u64,
        reason: String,
    },
    /// The helper observed that capture for this command is incomplete
    /// (no kernel tier, a reader flush that timed out, and so on). This
    /// is an observation, not a verdict: the daemon journals it as a
    /// `CaptureRefused` event only in strict capture mode and logs it
    /// otherwise. It never changes the command's readiness state.
    CaptureRefused {
        session: Uuid,
        seq: u64,
        /// Display path. `None` for command-scoped observations; the
        /// daemon then uses the command's cwd.
        path: Option<String>,
        detail: String,
    },
    /// Ordered completion marker for `HelperRequest::UnwatchTree`. The
    /// helper sends it on every `UnwatchTree`, degraded tiers included,
    /// after every capture response for the command that it will ever
    /// send. Responses are dispatched in wire order, so once the daemon
    /// sees this marker the command's capture events are journaled.
    UnwatchTreeFlushed {
        session: Uuid,
        command_seq: u64,
    },
    /// B6 - a write or delete of a file that the command's ZFS snapshot
    /// holds (see `WatchTree::zfs_snapshot`). The helper sends no bytes:
    /// the daemon reads the pre-image from the snapshot, which predates
    /// the command, and checks that the snapshot's file is this inode.
    SnapshotPreImage {
        session: Uuid,
        seq: u64,
        dev: u64,
        inode: u64,
        /// The file's path at the event. Bounded by
        /// [`HELPER_PATH_HINT_MAX`].
        path: String,
        is_delete: bool,
    },
    /// Final content hash of a snapshot-backed write, emitted after
    /// draining vnode notifications and before UnwatchTreeFlushed.
    SnapshotPostHash {
        session: Uuid,
        seq: u64,
        dev: u64,
        inode: u64,
        hash: [u8; 32],
    },
}

/// B6 - a snapshot of one ZFS dataset, taken by the daemon at PreExec.
/// Files on the dataset (`st_dev == dev`) that existed when the command
/// started are in it, under `mountpoint`/.zfs/snapshot/`name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZfsSnapshotRef {
    pub dataset: String,
    /// Snapshot name, the part after `@`.
    pub name: String,
    /// The dataset's mountpoint, in wire form.
    pub mountpoint: String,
    /// `st_dev` of files on the dataset.
    pub dev: u64,
}

/// DR-15 helper-applied result for a privileged-op request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegedOpOutcome {
    /// Helper applied the op.
    Applied,
    /// Helper refused: target path escaped the session's watched
    /// scope. Likely an executor or planner bug — surfaces as a
    /// clear error rather than silent success.
    OutOfScope,
    /// Helper attempted the op but the kernel still refused (e.g.,
    /// helper isn't running as root and the target uid still
    /// requires CAP_CHOWN). Caller surfaces as a Conflict.
    PermissionDenied,
    /// Path no longer exists. Race between capture and undo.
    NotFound,
    /// L4b - something already at the path differs from what was
    /// captured; the helper left it alone.
    Conflict { detail: String },
    /// L4b - the helper will not do this on the evidence it has (no or
    /// bad capture token, an owner it cannot give, a path it cannot
    /// reach without following a symlink). Nothing was changed.
    Refused { reason: String },
    /// Any other helper-side failure.
    Failed { err: String },
}

fn default_unlink_kind_wire() -> FileKindWire {
    FileKindWire::Regular
}
fn default_unlink_mode_wire() -> u32 {
    0o100644
}

/// Wire-side mirror of `shit_planner::TreeOp`. Kept duplicated here
/// rather than imported so `shit-proto` stays free of the planner
/// dep. The daemon converts on ingest (`shitd::helper_link::handle_tree_mutation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TreeOpWire {
    Create {
        dev: u64,
        inode: u64,
        path: String,
        kind: FileKindWire,
        mode: u32,
    },
    Unlink {
        dev: u64,
        inode: u64,
        path: String,
        /// G02 — kind + mode of the entry being unlinked, captured
        /// by the helper via fstat-on-held-fd before the unlink
        /// commits. Lets the planner emit a typed RecreatePath
        /// (Directory vs Regular, with the original mode bits)
        /// instead of hard-coding Regular/0o644. Real-world
        /// trigger: `git clean -fd` removes untracked directories
        /// — without kind here we'd emit RecreatePath{Regular}
        /// for a path that's actually a directory, and the
        /// undo restore would either fail or create a regular
        /// file where a dir belonged.
        ///
        /// serde-default both fields so journals written by
        /// pre-G02 helpers (or BSD's kqueue tier, which still
        /// emits via a different path) decode cleanly. The
        /// defaults conservatively say "regular file, 0o644"
        /// which matches the pre-G02 hard-coded behavior.
        #[serde(default = "default_unlink_kind_wire")]
        kind: FileKindWire,
        #[serde(default = "default_unlink_mode_wire")]
        mode: u32,
    },
    Rename {
        from: String,
        to: String,
        dev: u64,
        inode: u64,
    },
    Link {
        source_dev: u64,
        source_inode: u64,
        target: String,
    },
    Symlink {
        /// Symlink target as the kernel returns (`readlink` output).
        target: String,
        /// Path of the symlink itself.
        path: String,
    },
    /// W09.16.1 — a pre-existing symlink was atomically replaced
    /// (e.g. by `ln -sf newtarget existing_link`, which internally
    /// does `unlink(existing_link); symlink(newtarget, existing_link)`).
    /// Carries the OLD target so undo can restore it; the NEW symlink
    /// is reported separately as `Create { kind: Symlink, .. }` by the
    /// dir-diff in the same handler call. Planner inverts this as
    /// `CreateSymlink { target: old_target, path }` — after the
    /// new-symlink's Unlink inverse has executed, the old symlink
    /// gets recreated at the same path.
    SymlinkRemoved {
        /// The OLD symlink's target (`readlink` value pre-replacement).
        target: String,
        /// Path of the symlink that was removed.
        path: String,
    },
}

/// Wire mirror of a subset of `shit_planner::FileMetadata`. xattrs and
/// ACL are omitted — neither is currently captured by the BSD producer.
/// When kqueue gains an xattr-change signal (it doesn't have one in
/// the base API), the field gets added here without changing the
/// existing wire shape (postcard handles backward-compatible enums but
/// not struct field additions; we'd version the struct then).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataWire {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime_unix_nanos: i128,
    /// User-namespace extended attributes (W09.21). Keys are the
    /// namespace-stripped name — FreeBSD lists EXTATTR_NAMESPACE_USER
    /// names as-is, Linux strips the `user.` prefix on the way in.
    /// Empty when the filesystem has none, the xattr read failed, or
    /// the platform doesn't support xattrs.
    pub xattrs: std::collections::BTreeMap<String, Vec<u8>>,
    /// M03.x.SETATTR — BSD/macOS `st_flags` bitmap (UF_IMMUTABLE,
    /// UF_HIDDEN, SF_NOUNLINK, etc). Always 0 on Linux. `#[serde(default)]`
    /// keeps pre-M03.x.SETATTR captures decodable: postcard treats a
    /// missing trailing field as the default when the deserializer
    /// reaches EOF.
    #[serde(default)]
    pub flags: u32,
}

/// Wire mirror of `shit_planner::FileKind`. Same enum shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileKindWire {
    Regular,
    Directory,
    Symlink,
    Fifo,
    Socket,
    BlockDevice,
    CharDevice,
}

/// Daemon's verdict on a pending kernel auth event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthDecision {
    /// Let the kernel syscall proceed without capture.
    Allow,
    /// Block the syscall (e.g., file already captured, shouldn't re-capture).
    Deny,
    /// Daemon has captured the pre-image and stored it; helper records
    /// the inode→blob mapping in its short-lived table (so a daemon
    /// restart mid-command can resume) and unblocks the syscall.
    AllowWithCapture {
        /// `blake3` hash of the captured pre-image.
        blob_hash: [u8; 32],
    },
}

/// Sanity-check a `HelperResponse` before sending. Returns an error if
/// the message would be obviously wrong on the wire — e.g. an
/// over-long `path_hint`.
pub fn validate_outgoing(resp: &HelperResponse) -> Result<(), HelperProtoError> {
    match resp {
        HelperResponse::AuthEvent { path_hint, .. } => {
            if let Some(p) = path_hint
                && p.len() > HELPER_PATH_HINT_MAX
            {
                return Err(HelperProtoError::PathHintTooLong {
                    got: p.len(),
                    max: HELPER_PATH_HINT_MAX,
                });
            }
        }
        HelperResponse::CapturedPreImage { path, .. } => {
            if let Some(p) = path
                && p.len() > HELPER_PATH_HINT_MAX
            {
                return Err(HelperProtoError::PathHintTooLong {
                    got: p.len(),
                    max: HELPER_PATH_HINT_MAX,
                });
            }
        }
        HelperResponse::SnapshotPreImage { path, .. } => {
            if path.len() > HELPER_PATH_HINT_MAX {
                return Err(HelperProtoError::PathHintTooLong {
                    got: path.len(),
                    max: HELPER_PATH_HINT_MAX,
                });
            }
        }
        HelperResponse::CaptureRefused { path, .. } => {
            if let Some(p) = path
                && p.len() > HELPER_PATH_HINT_MAX
            {
                return Err(HelperProtoError::PathHintTooLong {
                    got: p.len(),
                    max: HELPER_PATH_HINT_MAX,
                });
            }
        }
        HelperResponse::TreeMutation { op, .. } => {
            // Validate every path field in the op variant.
            let longest = match op {
                TreeOpWire::Create { path, .. } | TreeOpWire::Unlink { path, .. } => path.len(),
                TreeOpWire::Rename { from, to, .. } => from.len().max(to.len()),
                TreeOpWire::Link { target, .. } => target.len(),
                TreeOpWire::Symlink { target, path }
                | TreeOpWire::SymlinkRemoved { target, path } => target.len().max(path.len()),
            };
            if longest > HELPER_PATH_HINT_MAX {
                return Err(HelperProtoError::PathHintTooLong {
                    got: longest,
                    max: HELPER_PATH_HINT_MAX,
                });
            }
        }
        HelperResponse::CapturedMetadataChange { path, .. } => {
            if let Some(p) = path
                && p.len() > HELPER_PATH_HINT_MAX
            {
                return Err(HelperProtoError::PathHintTooLong {
                    got: p.len(),
                    max: HELPER_PATH_HINT_MAX,
                });
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum HelperProtoError {
    #[error("path_hint too long: got {got}, max {max}")]
    PathHintTooLong { got: usize, max: usize },
    #[error("protocol version mismatch: helper {helper}, daemon {daemon}")]
    VersionMismatch { helper: u16, daemon: u16 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{decode_frame, encode_frame};

    #[test]
    fn handshake_round_trip() {
        let req = HelperRequest::Handshake {
            daemon_pid: 4242,
            daemon_uid: 501,
            protocol_version: HELPER_PROTOCOL_VERSION,
            capability_request: HelperCaps::full(),
        };
        let bytes = encode_frame(&req).unwrap();
        let decoded: HelperRequest = decode_frame(&bytes).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn handshake_ack_round_trip() {
        let ack = HelperResponse::HandshakeAck {
            helper_pid: 9000,
            helper_uid: 501,
            protocol_version: HELPER_PROTOCOL_VERSION,
            granted: HelperCaps {
                watch_tree: true,
                auth_subscribe: false,
                package_hook: true,
            },
            helper_version: "shit-helper 0.1.0 (commit deadbeef)".into(),
            kernel_tier: "fanotify".into(),
            degraded_reason: None,
            self_verify: SelfVerifyReport::not_applicable(),
        };
        let bytes = encode_frame(&ack).unwrap();
        let decoded: HelperResponse = decode_frame(&bytes).unwrap();
        assert_eq!(ack, decoded);
    }

    #[test]
    fn auth_event_round_trip() {
        let ev = HelperResponse::AuthEvent {
            session: Uuid::nil(),
            seq: 42,
            kind: AuthEventKind::OpenForWrite,
            fd_sent_via_scm: true,
            path_hint: Some("/etc/sample".into()),
            dev: 16,
            inode: 12345,
            requesting_pid: 1337,
        };
        let bytes = encode_frame(&ev).unwrap();
        let decoded: HelperResponse = decode_frame(&bytes).unwrap();
        assert_eq!(ev, decoded);
    }

    #[test]
    fn auth_decision_capture_round_trip() {
        let decision = HelperRequest::AuthDecision {
            session: Uuid::nil(),
            seq: 7,
            decision: AuthDecision::AllowWithCapture {
                blob_hash: [0xAB; 32],
            },
        };
        let bytes = encode_frame(&decision).unwrap();
        let decoded: HelperRequest = decode_frame(&bytes).unwrap();
        assert_eq!(decision, decoded);
    }

    #[test]
    fn caps_intersect_is_min() {
        let a = HelperCaps {
            watch_tree: true,
            auth_subscribe: true,
            package_hook: false,
        };
        let b = HelperCaps {
            watch_tree: true,
            auth_subscribe: false,
            package_hook: true,
        };
        assert_eq!(
            a.intersect(b),
            HelperCaps {
                watch_tree: true,
                auth_subscribe: false,
                package_hook: false,
            }
        );
    }

    #[test]
    fn validate_outgoing_rejects_over_long_path_hint() {
        let too_long = "/".repeat(HELPER_PATH_HINT_MAX + 1);
        let ev = HelperResponse::AuthEvent {
            session: Uuid::nil(),
            seq: 0,
            kind: AuthEventKind::OpenForWrite,
            fd_sent_via_scm: false,
            path_hint: Some(too_long),
            dev: 0,
            inode: 0,
            requesting_pid: 1,
        };
        let err = validate_outgoing(&ev).unwrap_err();
        assert!(matches!(err, HelperProtoError::PathHintTooLong { .. }));
    }

    #[test]
    fn validate_outgoing_ok_for_normal_path() {
        let ev = HelperResponse::AuthEvent {
            session: Uuid::nil(),
            seq: 0,
            kind: AuthEventKind::OpenForWrite,
            fd_sent_via_scm: false,
            path_hint: Some("/home/user/file.txt".into()),
            dev: 0,
            inode: 0,
            requesting_pid: 1,
        };
        validate_outgoing(&ev).unwrap();
    }

    #[test]
    fn shutdown_round_trip() {
        let req = HelperRequest::Shutdown {
            reason: "daemon exiting".into(),
        };
        let bytes = encode_frame(&req).unwrap();
        let decoded: HelperRequest = decode_frame(&bytes).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn ping_pong_round_trip() {
        let req = HelperRequest::Ping { nonce: 1234 };
        let bytes = encode_frame(&req).unwrap();
        let decoded: HelperRequest = decode_frame(&bytes).unwrap();
        assert_eq!(req, decoded);

        let resp = HelperResponse::Pong { nonce: 1234 };
        let bytes = encode_frame(&resp).unwrap();
        let decoded: HelperResponse = decode_frame(&bytes).unwrap();
        assert_eq!(resp, decoded);
    }

    #[test]
    fn protocol_version_constant_is_five() {
        // Bumping this is intentional and should be paired with an
        // explicit migration plan; this test catches accidental bumps.
        //   Version 2 (S24.A) added `HelperResponse::CapturedPreImage`
        //     for the kqueue post-hoc capture path.
        //   Version 3 (S29.1) added `HelperResponse::TreeMutation`
        //     for mkdir/rmdir/rename/symlink/link observations.
        //   Version 4 (S29.3) added `HelperResponse::CapturedMetadataChange`
        //     for chmod/chown/touch (NOTE_ATTRIB).
        //   Version 5 (R3 slice A) added `CaptureRefused` and
        //     `UnwatchTreeFlushed`.
        //   Version 6 (L4/L4b) added device rdev, capture tokens and
        //     the Conflict/Refused privileged-op outcomes.
        //   Version 7 (L6) added owner evidence to `ApplyChown`.
        //   Version 8 (B6) added the ZFS snapshot to `WatchTree` and
        //     `SnapshotPreImage`.
        //   Version 9 (B6r) sends snapshot post hashes at close and
        //     reads snapshot xattrs in the daemon.
        assert_eq!(HELPER_PROTOCOL_VERSION, 9);
    }

    #[test]
    fn capture_refused_and_unwatch_flushed_round_trip() {
        let msgs = [
            HelperResponse::CaptureRefused {
                session: Uuid::from_u128(7),
                seq: 3,
                path: Some("/tmp/w".into()),
                detail: "no Linux capture tier is active".into(),
            },
            HelperResponse::CaptureRefused {
                session: Uuid::nil(),
                seq: 4,
                path: None,
                detail: "flush timed out".into(),
            },
            HelperResponse::UnwatchTreeFlushed {
                session: Uuid::from_u128(7),
                command_seq: 3,
            },
        ];
        for m in msgs {
            let bytes = encode_frame(&m).unwrap();
            let decoded: HelperResponse = decode_frame(&bytes).unwrap();
            assert_eq!(m, decoded);
        }
    }

    #[test]
    fn validate_outgoing_rejects_over_long_capture_refused_path() {
        let resp = HelperResponse::CaptureRefused {
            session: Uuid::nil(),
            seq: 1,
            path: Some("/".repeat(HELPER_PATH_HINT_MAX + 1)),
            detail: String::new(),
        };
        assert!(validate_outgoing(&resp).is_err());
    }

    #[test]
    fn captured_metadata_change_round_trip() {
        let ev = HelperResponse::CapturedMetadataChange {
            session: Uuid::nil(),
            seq: 7,
            dev: 64,
            inode: 1042,
            path: Some("/tmp/scratch/probe".into()),
            before: FileMetadataWire {
                mode: 0o100644,
                uid: 1000,
                gid: 1000,
                size: 100,
                mtime_unix_nanos: 1_700_000_000_000_000_000,
                xattrs: std::collections::BTreeMap::new(),
                flags: 0,
            },
            after: FileMetadataWire {
                mode: 0o100755,
                uid: 1000,
                gid: 1000,
                size: 100,
                mtime_unix_nanos: 1_700_000_000_100_000_000,
                xattrs: std::collections::BTreeMap::new(),
                flags: 0,
            },
            ts_unix_nanos: 1_700_000_000_200_000_000,
        };
        let encoded = crate::frame::encode_frame(&ev).expect("encode");
        let decoded: HelperResponse = crate::frame::decode_frame(&encoded).expect("decode");
        assert_eq!(decoded, ev);
    }

    #[test]
    fn tree_mutation_round_trip() {
        let ev = HelperResponse::TreeMutation {
            session: Uuid::nil(),
            seq: 17,
            op: TreeOpWire::Create {
                dev: 1,
                inode: 42,
                path: "/tmp/foo/bar".into(),
                kind: FileKindWire::Directory,
                mode: 0o40755,
            },
            ts_unix_nanos: 1_700_000_000_000_000_000,
        };
        let encoded = crate::frame::encode_frame(&ev).expect("encode");
        let decoded: HelperResponse = crate::frame::decode_frame(&encoded).expect("decode");
        assert_eq!(decoded, ev);
    }

    #[test]
    fn captured_pre_image_round_trip() {
        let ev = HelperResponse::CapturedPreImage {
            session: Uuid::nil(),
            seq: 17,
            dev: 64,
            inode: 999,
            path: Some("/tmp/shit-vm-test/foo".into()),
            blob_hash: [0xCD; 32],
            stored_bytes: 1024,
            post_content_hash: None,
            mode: 0o100644,
            uid: 1001,
            gid: 1001,
            mtime_unix_nanos: 1_700_000_000_000_000_000,
            xattrs: {
                let mut m = std::collections::BTreeMap::new();
                m.insert("shit.test".to_string(), b"v".to_vec());
                m
            },
            is_delete: true,
            fd_sent_via_scm: true,
            flags: 0,
            rdev: 0,
            device_token: None,
            device_untrusted: None,
        };
        let bytes = encode_frame(&ev).unwrap();
        let decoded: HelperResponse = decode_frame(&bytes).unwrap();
        assert_eq!(ev, decoded);
    }

    #[test]
    fn validate_outgoing_rejects_over_long_captured_pre_image_path() {
        let too_long = "/".repeat(HELPER_PATH_HINT_MAX + 1);
        let ev = HelperResponse::CapturedPreImage {
            session: Uuid::nil(),
            seq: 0,
            dev: 0,
            inode: 0,
            path: Some(too_long),
            blob_hash: [0; 32],
            stored_bytes: 0,
            post_content_hash: None,
            mode: 0o100644,
            uid: 0,
            gid: 0,
            mtime_unix_nanos: 0,
            xattrs: std::collections::BTreeMap::new(),
            flags: 0,
            is_delete: false,
            fd_sent_via_scm: true,
            rdev: 0,
            device_token: None,
            device_untrusted: None,
        };
        let err = validate_outgoing(&ev).unwrap_err();
        assert!(matches!(err, HelperProtoError::PathHintTooLong { .. }));
    }
}
