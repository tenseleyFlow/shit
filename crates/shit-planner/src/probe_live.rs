// SPDX-License-Identifier: AGPL-3.0-or-later

//! Live-filesystem [`StateProbe`] implementation (S11.6).
//!
//! Real syscalls — `lstat(2)` / `symlink_metadata` for stat, fully
//! streamed `blake3::Hasher::update_reader` for content hash. Used by
//! the orchestrator's per-op conflict re-detection (S11.7).
//!
//! ## Why we re-probe at execute time
//!
//! The planner's plan-time conflict scan ([S03](crate)) is
//! best-effort: it consults whatever `StateProbe` the daemon had
//! around at plan-build time, which may be stale by the time the
//! user accepts the plan. Re-probing right before mutation is the
//! authoritative answer.

use std::io;
use std::path::{Path, PathBuf};

use crate::inode::{BlobHash, InodeRef};
use crate::metadata::FileMetadata;
use crate::probe::{ProbeStat, StateProbe};

/// Stat + hash the live filesystem.
#[derive(Default, Debug, Clone, Copy)]
pub struct LiveStateProbe;

impl LiveStateProbe {
    pub const fn new() -> Self {
        Self
    }
}

impl StateProbe for LiveStateProbe {
    fn may_alias_paths(&self) -> bool {
        true
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::read_link(path)
    }

    fn stat(&self, path: &Path) -> Option<ProbeStat> {
        self.checked_stat(path).ok().flatten()
    }

    fn checked_stat(&self, path: &Path) -> io::Result<Option<ProbeStat>> {
        use std::os::unix::fs::MetadataExt;

        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if absent(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        let inode = InodeRef::new(meta.dev(), meta.ino());
        // mtime: MetadataExt gives sec + nsec; combine into i128.
        let mtime_ns = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
        // M03.x.SETATTR — pick up BSD/macOS st_flags via a raw libc
        // stat; std::fs::Metadata doesn't expose it cross-platform.
        // Linux has no st_flags so flags stays 0 there.
        let flags = read_stat_flags(path);
        let fm = FileMetadata {
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            size: meta.size(),
            mtime_unix_nanos: mtime_ns,
            // xattrs/ACL not read at probe time — the planner only
            // uses them for content equality checks, which already
            // bottoms out at content_hash for the common case.
            xattrs: Default::default(),
            acl: None,
            flags,
        };
        Ok(Some(ProbeStat { inode, meta: fm }))
    }

    fn checked_parent_identity(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        use std::os::unix::fs::MetadataExt;
        let Some(parent) = path.parent() else {
            return Ok(None);
        };
        match std::fs::metadata(parent) {
            Ok(meta) => Ok(meta.is_dir().then(|| InodeRef::new(meta.dev(), meta.ino()))),
            Err(err) if absent(&err) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn content_hash(&self, path: &Path) -> Option<BlobHash> {
        self.checked_content_hash(path).ok().flatten()
    }

    fn checked_content_hash(&self, path: &Path) -> io::Result<Option<BlobHash>> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if absent(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        if !meta.file_type().is_file() {
            return Ok(None);
        }
        hash_file(path).map(Some)
    }

    fn content_hash_prefix(&self, path: &Path, bytes: u64) -> Option<BlobHash> {
        self.checked_content_hash_prefix(path, bytes).ok().flatten()
    }

    fn checked_content_hash_prefix(&self, path: &Path, bytes: u64) -> io::Result<Option<BlobHash>> {
        use std::io::Read;

        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Ok(None);
        }
        let mut prefix = io::BufReader::new(file).take(bytes);
        let mut hasher = blake3::Hasher::new();
        let read = io::copy(&mut prefix, &mut hasher)?;
        Ok((read == bytes).then(|| BlobHash::from_bytes(*hasher.finalize().as_bytes())))
    }
}

fn absent(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// M03.x.SETATTR — read BSD/macOS `st_flags` for the path. Linux has
/// no such concept; this returns 0 there. Falls back to 0 on any
/// stat error so the probe doesn't fail outright when flags are
/// unreadable (caller's flag-equality check then has a known floor).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn read_stat_flags(path: &Path) -> u32 {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return 0;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: c is a valid NUL-terminated CString; &mut st points to
    // owned stack memory of the right type.
    let rc = unsafe { libc::lstat(c.as_ptr(), &mut st) };
    if rc != 0 {
        return 0;
    }
    // libc types `st_flags` as u32 on both macOS and FreeBSD (fflags_t).
    st.st_flags
}

#[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
fn read_stat_flags(_path: &Path) -> u32 {
    0
}

/// Stream the file through blake3. Used by tests and by the
/// orchestrator's conflict check.
pub fn hash_file(path: &Path) -> io::Result<BlobHash> {
    let f = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut reader = std::io::BufReader::new(f);
    std::io::copy(&mut reader, &mut hasher)?;
    Ok(BlobHash::from_bytes(*hasher.finalize().as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_missing_path_is_none() {
        let p = LiveStateProbe::new();
        assert!(p.stat(Path::new("/no/such/path/shit-test")).is_none());
        assert!(!p.exists(Path::new("/no/such/path/shit-test")));
    }

    #[test]
    fn stat_real_file_returns_inode_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, b"hello").unwrap();
        let p = LiveStateProbe::new();
        let s = p.stat(&path).expect("stat present");
        assert_eq!(s.meta.size, 5);
        assert_eq!(s.meta.mode & 0o100000, 0o100000); // regular file bit
    }

    #[test]
    fn content_hash_of_known_blob_is_blake3_of_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, b"hello").unwrap();
        let got = LiveStateProbe.content_hash(&path).expect("hash");
        let expected = BlobHash::from_bytes(*blake3::hash(b"hello").as_bytes());
        assert_eq!(got, expected);
    }

    #[test]
    fn content_hash_on_directory_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(LiveStateProbe.content_hash(dir.path()).is_none());
    }

    #[test]
    fn content_hash_on_symlink_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("t");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // content_hash uses lstat — a symlink is not a regular file.
        assert!(LiveStateProbe.content_hash(&link).is_none());
    }
}
