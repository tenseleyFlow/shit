// SPDX-License-Identifier: AGPL-3.0-or-later

use shit_proto::FileKindWire;
use shit_proto::entry_evidence::{
    Clock, Endpoint, Id, Identity, Observation, Operation, Phase, State, Tier,
};
use std::fs::{File, Metadata, symlink_metadata};
use std::mem::ManuallyDrop;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) fn wire_path(path: *const libc::c_char) -> String {
    use std::os::unix::ffi::OsStrExt;
    if path.is_null() {
        return String::new();
    }
    // SAFETY: the wrapped libc call requires a NUL-terminated path.
    let bytes = unsafe { std::ffi::CStr::from_ptr(path) }.to_bytes();
    shit_proto::wire_path::encode(std::ffi::OsStr::from_bytes(bytes))
}

pub(super) fn monotonic_ns() -> Option<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: initialized writable storage for clock_gettime.
    (unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } == 0)
        .then(|| now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64)
}

pub(super) fn clock() -> Clock {
    if cfg!(target_os = "linux") {
        Clock::KernelMonotonic
    } else {
        Clock::HostMonotonic
    }
}

fn producer_instance(pid: u32) -> u64 {
    static INSTANCE: AtomicU64 = AtomicU64::new(0);
    let mut instance = INSTANCE.load(Ordering::Relaxed);
    while instance >> 32 != u64::from(pid) {
        let seed = monotonic_ns().unwrap_or(1) & u64::from(u32::MAX);
        let current = (u64::from(pid) << 32) | seed;
        match INSTANCE.compare_exchange(instance, current, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return current,
            Err(value) => instance = value,
        }
    }
    instance
}

pub(super) fn observation(
    op: Operation,
    phase: Phase,
    begin_ns: Option<u64>,
    end_ns: Option<u64>,
    call_id: Option<u64>,
    flags: u64,
) -> Observation<String> {
    static SERIAL: AtomicU64 = AtomicU64::new(1);
    // SAFETY: getpid and pthread_self have no arguments and return this caller's identifiers.
    let pid = unsafe { libc::getpid() } as u32;
    #[cfg(target_os = "linux")]
    // SAFETY: gettid has no arguments and returns this caller's thread ID.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u64;
    #[cfg(not(target_os = "linux"))]
    let tid = unsafe { libc::pthread_self() } as u64;
    Observation {
        tier: if cfg!(target_os = "macos") {
            Tier::Dyld
        } else {
            Tier::Preload
        },
        instance: producer_instance(pid),
        stream: 0,
        serial: SERIAL.fetch_add(1, Ordering::Relaxed),
        pid: Some(pid),
        tid: Some(tid),
        call_id,
        clock: clock(),
        begin_ns,
        end_ns,
        native_id: None,
        op,
        phase,
        errno: None,
        flags,
        from: None,
        to: None,
        fields: 0,
    }
}

fn stat_id(meta: &Metadata) -> Id {
    Id {
        dev: meta.dev(),
        inode: meta.ino(),
    }
}

fn identity(meta: &Metadata) -> Identity {
    use std::os::unix::fs::FileTypeExt;
    let file = meta.file_type();
    let kind = if file.is_file() {
        Some(FileKindWire::Regular)
    } else if file.is_dir() {
        Some(FileKindWire::Directory)
    } else if file.is_symlink() {
        Some(FileKindWire::Symlink)
    } else if file.is_fifo() {
        Some(FileKindWire::Fifo)
    } else if file.is_socket() {
        Some(FileKindWire::Socket)
    } else if file.is_block_device() {
        Some(FileKindWire::BlockDevice)
    } else if file.is_char_device() {
        Some(FileKindWire::CharDevice)
    } else {
        None
    };
    Identity {
        id: Some(stat_id(meta)),
        kind,
        links: Some(meta.nlink()),
    }
}

pub(super) fn parent_at(path: &Path) -> Option<Id> {
    let meta = symlink_metadata(path.parent()?).ok()?;
    meta.is_dir().then(|| stat_id(&meta))
}

pub(super) fn lookup(path: &str) -> Option<Endpoint<String>> {
    let decoded = shit_proto::wire_path::decode(path);
    if !decoded.is_absolute() {
        return None;
    }
    let parent = parent_at(&decoded)?;
    let before = match symlink_metadata(&decoded) {
        Ok(meta) => State::Present(identity(&meta)),
        Err(err) if err.raw_os_error() == Some(libc::ENOENT) => State::Absent,
        Err(_) => State::Unknown,
    };
    (parent_at(&decoded) == Some(parent)).then(|| Endpoint {
        path: shit_proto::wire_path::encode(decoded),
        parent: Some(parent),
        before,
        after: State::Unknown,
    })
}

pub(super) fn fd_identity(fd: RawFd) -> Option<Identity> {
    // SAFETY: a successful open returned this live fd. ManuallyDrop leaves
    // ownership with the caller, which has not yet received the descriptor.
    let file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
    file.metadata().ok().map(|meta| identity(&meta))
}

pub(super) fn finish_birth(
    op: Operation,
    mut endpoint: Endpoint<String>,
    opened: Option<Identity>,
    begin_ns: Option<u64>,
    end_ns: Option<u64>,
    flags: u64,
) -> Option<Observation<String>> {
    let current = lookup(&endpoint.path)?;
    let State::Present(created) = current.before else {
        return None;
    };
    if endpoint.before != State::Absent
        || endpoint.parent != current.parent
        || (op == Operation::Create
            && (opened != Some(created) || created.kind != Some(FileKindWire::Regular)))
        || (op == Operation::Mkdir && created.kind != Some(FileKindWire::Directory))
    {
        return None;
    }
    endpoint.after = current.before;
    let mut obs = observation(op, Phase::Success, begin_ns, end_ns, None, flags);
    obs.to = Some(endpoint);
    Some(obs)
}

pub(super) fn finish_rename(
    mut obs: Observation<String>,
    begin_ns: Option<u64>,
    end_ns: Option<u64>,
    errno: i32,
) -> Observation<String> {
    obs.begin_ns = begin_ns;
    obs.end_ns = end_ns;
    obs.errno = Some(errno);
    obs.phase = if errno == 0 {
        Phase::Success
    } else {
        Phase::Failure
    };
    if errno == 0
        && obs.flags == 0
        && let (Some(from), Some(to)) = (&mut obs.from, &mut obs.to)
        && let (Some(src), Some(dst)) = (lookup(&from.path), lookup(&to.path))
        && src.parent == from.parent
        && dst.parent == to.parent
        && src.before == State::Absent
        && from.before.id().is_some()
        && from.before.id() == dst.before.id()
    {
        from.after = src.before;
        to.after = dst.before;
    }
    obs
}
