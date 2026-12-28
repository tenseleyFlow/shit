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

use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::MetadataExt;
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

    #[cfg(target_os = "linux")]
    fn names_may_alias(&self, dir: &Path) -> bool {
        !matches!(linux_casefold(dir), Ok(Some(false)))
    }

    #[cfg(target_os = "linux")]
    fn same_missing_name(&self, dir: &Path, first: &OsStr, second: &OsStr) -> io::Result<bool> {
        let casefold = linux_casefold(dir)?;
        if casefold == Some(false) {
            return Ok(first == second);
        }
        compare_names_on_volume(dir, first, second, |scratch| {
            Ok(casefold == linux_casefold(scratch)?)
        })
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn names_may_alias(&self, dir: &Path) -> bool {
        !matches!(bsd_name_lookup(dir), Ok(BsdNameLookup::Bytewise))
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn same_missing_name(&self, dir: &Path, first: &OsStr, second: &OsStr) -> io::Result<bool> {
        if first == second {
            return Ok(true);
        }
        match bsd_name_lookup(dir)? {
            BsdNameLookup::Bytewise | BsdNameLookup::DefaultBytewise => Ok(false),
            #[cfg(target_os = "macos")]
            BsdNameLookup::AppleUnicode {
                case_sensitive: Some(case_sensitive),
            } if first.as_encoded_bytes().is_ascii() && second.as_encoded_bytes().is_ascii() => {
                Ok(!case_sensitive
                    && first
                        .as_encoded_bytes()
                        .eq_ignore_ascii_case(second.as_encoded_bytes()))
            }
            #[cfg(target_os = "macos")]
            rules @ BsdNameLookup::AppleUnicode { .. } => {
                // APFS and HFS+ apply volume-wide normalization rules.
                // Let that volume look up the name without writing in the target tree.
                compare_names_on_volume(dir, first, second, |scratch| {
                    Ok(rules == bsd_name_lookup(scratch)?)
                })
            }
            BsdNameLookup::OtherFolding => Err(io::Error::other(
                "cannot compare absent names using this directory's filename lookup rules",
            )),
        }
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::read_link(path)
    }

    fn stat(&self, path: &Path) -> Option<ProbeStat> {
        self.checked_stat(path).ok().flatten()
    }

    fn checked_stat(&self, path: &Path) -> io::Result<Option<ProbeStat>> {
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

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn compare_names_on_volume(
    dir: &Path,
    first: &OsStr,
    second: &OsStr,
    same_rules: impl FnOnce(&Path) -> io::Result<bool>,
) -> io::Result<bool> {
    let temp_root = std::env::temp_dir();
    if std::fs::metadata(dir)?.dev() != std::fs::metadata(&temp_root)?.dev() {
        return Err(io::Error::other(
            "cannot compare absent aliases without private temporary storage on this filesystem",
        ));
    }
    let scratch = tempfile::tempdir_in(temp_root)?;
    if !same_rules(scratch.path())? {
        return Err(io::Error::other(
            "temporary directory has different filename lookup rules",
        ));
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(scratch.path().join(first))?;
    match std::fs::symlink_metadata(scratch.path().join(second)) {
        Ok(_) => Ok(true),
        Err(err) if absent(&err) => Ok(false),
        Err(err) => Err(err),
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[derive(PartialEq, Eq)]
enum BsdNameLookup {
    Bytewise,
    /// Use the case-sensitive default for missing names, while allowing
    /// ordinary filesystem lookups to establish aliases of live names.
    DefaultBytewise,
    #[cfg(target_os = "macos")]
    AppleUnicode {
        case_sensitive: Option<bool>,
    },
    OtherFolding,
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn bsd_name_lookup(dir: &Path) -> io::Result<BsdNameLookup> {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(dir.as_os_str().as_bytes())?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: path is NUL-terminated and info is writable statfs storage.
    if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs succeeded and f_fstypename is a NUL-terminated string.
    let info = unsafe { info.assume_init() };
    let kind = unsafe { CStr::from_ptr(info.f_fstypename.as_ptr()) }.to_bytes();

    #[cfg(target_os = "macos")]
    {
        // SAFETY: path is NUL-terminated and the query does not write through it.
        let sensitive = unsafe { libc::pathconf(path.as_ptr(), libc::_PC_CASE_SENSITIVE) };
        if matches!(kind, b"apfs" | b"hfs") {
            // Both volumes can alias Unicode spellings, even with case
            // sensitivity enabled. pathconf answers only the case question.
            return Ok(BsdNameLookup::AppleUnicode {
                case_sensitive: match sensitive {
                    0 | 1 => Some(sensitive == 1),
                    _ => None,
                },
            });
        }
        if sensitive == 0 {
            return Ok(BsdNameLookup::OtherFolding);
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        // FreeBSD 15 added this ABI constant. FreeBSD 14 and filesystems
        // without support leave the rule unknown. UFS and default ZFS
        // datasets use bytewise lookup. This query cannot report ZFS's
        // independent normalization setting.
        const PC_CASE_INSENSITIVE: libc::c_int = 70;
        // SAFETY: path is NUL-terminated and the query does not write through it.
        if unsafe { libc::pathconf(path.as_ptr(), PC_CASE_INSENSITIVE) } == 1 {
            return Ok(BsdNameLookup::OtherFolding);
        }
    }
    if matches!(kind, b"msdos" | b"msdosfs" | b"exfat") {
        return Ok(BsdNameLookup::OtherFolding);
    }
    Ok(if kind == b"ufs" {
        BsdNameLookup::Bytewise
    } else {
        BsdNameLookup::DefaultBytewise
    })
}

#[cfg(target_os = "linux")]
fn linux_casefold(dir: &Path) -> io::Result<Option<bool>> {
    use std::os::fd::AsRawFd;

    let file = std::fs::File::open(dir)?;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: writable statfs buffer and a live directory descriptor.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs succeeded and populated the buffer.
    let kind = unsafe { info.assume_init() }.f_type;
    if kind != libc::EXT4_SUPER_MAGIC && kind != libc::F2FS_SUPER_MAGIC {
        return Ok(None);
    }
    let mut flags: libc::c_int = 0;
    // SAFETY: FS_IOC_GETFLAGS writes the inode flags into the supplied int.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    const FS_CASEFOLD_FL: libc::c_int = 0x4000_0000;
    Ok(Some(flags & FS_CASEFOLD_FL != 0))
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

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn compare_missing_names_in_the_target_filesystem_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        let same = |first, second| {
            LiveStateProbe.same_missing_name(dir.path(), OsStr::new(first), OsStr::new(second))
        };
        let modified = dir.path().metadata().unwrap().modified().unwrap();
        assert!(same("Report", "Report").unwrap());
        assert!(!same("Report", "Package").unwrap());
        #[cfg(target_os = "freebsd")]
        assert!(!same("Report", "report").unwrap());
        assert_eq!(dir.path().metadata().unwrap().modified().unwrap(), modified);
        #[cfg(target_os = "macos")]
        {
            std::fs::write(dir.path().join("Report"), b"probe").unwrap();
            let folds_case = dir.path().join("report").exists();
            std::fs::remove_file(dir.path().join("Report")).unwrap();
            let modified = dir.path().metadata().unwrap().modified().unwrap();
            assert_eq!(same("Report", "report").unwrap(), folds_case);
            assert_eq!(dir.path().metadata().unwrap().modified().unwrap(), modified);
        }
        assert!(dir.path().read_dir().unwrap().next().is_none());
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
