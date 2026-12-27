// SPDX-License-Identifier: AGPL-3.0-or-later

//! `StateProbe` — read-only abstraction over current filesystem state.
//!
//! Production probes are thin wrappers over `statx`/`fstatat`; tests use an
//! in-memory state machine. The planner uses the probe to answer "is the
//! current state still consistent with what we recorded?" and to
//! classify conflicts.

use crate::inode::{BlobHash, InodeRef};
use crate::metadata::FileMetadata;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};

/// Find the highest missing entry and the identity of its existing parent.
/// An inspection error or a non-directory parent cannot establish absence.
pub(crate) fn missing_ancestor<'a>(
    probe: &dyn StateProbe,
    path: &'a Path,
) -> Option<(&'a Path, InodeRef)> {
    for entry in path.ancestors() {
        if probe.checked_stat(entry).ok()?.is_some() {
            return None;
        }
        if let Some(parent) = probe.checked_parent_identity(entry).ok()? {
            return Some((entry, parent));
        }
    }
    None
}

pub trait StateProbe {
    /// Stat the path. Returns `None` when the path doesn't exist.
    fn stat(&self, path: &Path) -> Option<ProbeStat>;

    /// Distinguish an absent entry from one that could not be inspected.
    fn checked_stat(&self, path: &Path) -> io::Result<Option<ProbeStat>> {
        Ok(self.stat(path))
    }

    /// Captured identity of the file represented by this entry, even when
    /// a projected content restore gives that file a new inode.
    fn checked_captured_inode(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        Ok(self.checked_stat(path)?.map(|stat| stat.inode))
    }

    /// The metadata a preceding inverse projected for this path, if it is known.
    fn projected_metadata(&self, _path: &Path) -> io::Result<Option<FileMetadata>> {
        Ok(None)
    }

    /// A live entry's status-change time. A projected entry has no live ctime.
    fn checked_ctime(&self, _path: &Path) -> io::Result<Option<i128>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Identity of the directory through which the final component resolves.
    fn checked_parent_identity(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        match path.parent() {
            Some(parent) => Ok(self
                .checked_stat(parent)?
                .filter(|stat| {
                    crate::FileKind::from_mode(stat.meta.mode) == Some(crate::FileKind::Directory)
                })
                .map(|stat| stat.inode)),
            None => Ok(None),
        }
    }

    /// Hash the current content of the path (blake3). Returns `None` when
    /// the path doesn't exist or isn't a regular file.
    fn content_hash(&self, path: &Path) -> Option<BlobHash>;

    fn checked_content_hash(&self, path: &Path) -> io::Result<Option<BlobHash>> {
        Ok(self.content_hash(path))
    }

    fn content_hash_prefix(&self, _path: &Path, _bytes: u64) -> Option<BlobHash> {
        None
    }

    fn checked_content_hash_prefix(&self, path: &Path, bytes: u64) -> io::Result<Option<BlobHash>> {
        Ok(self.content_hash_prefix(path, bytes))
    }

    /// An earlier projected operation changed the bytes on this path.
    fn has_projected_content_change(&self, _path: &Path) -> bool {
        false
    }

    /// Live namespaces may resolve more than one spelling to a directory entry.
    fn may_alias_paths(&self) -> bool {
        false
    }

    fn names_may_alias(&self, _dir: &Path) -> bool {
        self.may_alias_paths()
    }

    /// Compare two currently absent names using the backing directory's
    /// filesystem lookup rules.
    fn same_missing_name(&self, _dir: &Path, first: &OsStr, second: &OsStr) -> io::Result<bool> {
        Ok(first == second)
    }

    fn read_link(&self, _path: &Path) -> io::Result<PathBuf> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Cheap existence check; defaults to `stat(...).is_some()` but can be
    /// implemented more efficiently per-backend.
    fn exists(&self, path: &Path) -> bool {
        self.stat(path).is_some()
    }

    /// Immediate directory entries, needed when preflight checks an unlink.
    fn children(&self, path: &Path) -> io::Result<Vec<OsString>> {
        std::fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect()
    }
}

/// Result of a [`StateProbe::stat`] call: enough to identify and classify
/// the file. We intentionally don't return raw `std::fs::Metadata` so the
/// trait stays platform-portable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeStat {
    pub inode: InodeRef,
    pub meta: FileMetadata,
}

/// In-memory probe for tests. Maps paths to `ProbeStat` + (optional) content
/// hash. Useful for property tests around conflict detection.
pub mod mock {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    #[derive(Default, Debug, Clone)]
    pub struct InMemoryProbe {
        pub by_path: BTreeMap<PathBuf, (ProbeStat, Option<BlobHash>)>,
    }

    impl InMemoryProbe {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn insert(&mut self, path: PathBuf, stat: ProbeStat, hash: Option<BlobHash>) {
            self.by_path.insert(path, (stat, hash));
        }

        pub fn remove(&mut self, path: &Path) {
            self.by_path.remove(path);
        }
    }

    impl StateProbe for InMemoryProbe {
        fn stat(&self, path: &Path) -> Option<ProbeStat> {
            self.by_path.get(path).map(|(s, _)| s.clone())
        }

        fn content_hash(&self, path: &Path) -> Option<BlobHash> {
            self.by_path.get(path).and_then(|(_, h)| *h)
        }

        fn children(&self, path: &Path) -> io::Result<Vec<OsString>> {
            Ok(self
                .by_path
                .keys()
                .filter(|p| p.parent() == Some(path))
                .filter_map(|p| p.file_name().map(OsString::from))
                .collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::mock::InMemoryProbe;
    use super::*;
    use crate::metadata::FileMetadata;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn sample_stat() -> ProbeStat {
        ProbeStat {
            inode: InodeRef::new(1, 42),
            meta: FileMetadata {
                mode: 0o100644,
                uid: 0,
                gid: 0,
                size: 100,
                mtime_unix_nanos: 0,
                xattrs: BTreeMap::new(),
                acl: None,
                flags: 0,
            },
        }
    }

    #[test]
    fn probe_finds_inserted() {
        let mut p = InMemoryProbe::new();
        let path = PathBuf::from("/tmp/x");
        let stat = sample_stat();
        p.insert(
            path.clone(),
            stat.clone(),
            Some(BlobHash::from_bytes([1; 32])),
        );
        assert_eq!(p.stat(&path), Some(stat));
        assert!(p.exists(&path));
        assert_eq!(p.content_hash(&path), Some(BlobHash::from_bytes([1; 32])));
    }

    #[test]
    fn probe_missing_returns_none() {
        let p = InMemoryProbe::new();
        assert!(p.stat(Path::new("/nope")).is_none());
        assert!(!p.exists(Path::new("/nope")));
        assert!(p.content_hash(Path::new("/nope")).is_none());
    }
}
