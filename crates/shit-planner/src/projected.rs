// SPDX-License-Identifier: AGPL-3.0-or-later

//! A read-only view of the filesystem after the inverses prepared so far.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use crate::{
    BlobHash, BlobReader, FileKind, FileMetadata, InodeRef, InverseOp, ProbeStat, StateProbe,
};

#[derive(Clone)]
struct Entry {
    stat: ProbeStat,
    // The live spelling of an existing entry, including a renamed subtree.
    backing: Option<PathBuf>,
    hash: Option<BlobHash>,
}

#[derive(Default)]
struct InodeChanges {
    metadata: Option<FileMetadata>,
    flags: Option<u32>,
    size: Option<u64>,
}

pub(crate) struct ProjectedState<'a> {
    live: &'a dyn StateProbe,
    blobs: Option<&'a dyn BlobReader>,
    entries: BTreeMap<PathBuf, Option<Entry>>,
    inodes: HashMap<InodeRef, InodeChanges>,
    next_inode: u64,
}

impl<'a> ProjectedState<'a> {
    pub(crate) fn new(live: &'a dyn StateProbe) -> Self {
        Self {
            live,
            blobs: None,
            entries: BTreeMap::new(),
            inodes: HashMap::new(),
            next_inode: 0,
        }
    }

    pub(crate) fn with_blobs(mut self, blobs: &'a dyn BlobReader) -> Self {
        self.blobs = Some(blobs);
        self
    }

    fn entry(&self, path: &Path) -> Option<Entry> {
        let mut backing = path.to_path_buf();
        for ancestor in path.ancestors() {
            if let Some(change) = self.entries.get(ancestor) {
                let entry = change.as_ref()?;
                if ancestor == path {
                    return Some(entry.clone());
                }
                if !is_dir(&entry.stat) {
                    return None;
                }
                backing = entry
                    .backing
                    .as_ref()?
                    .join(path.strip_prefix(ancestor).ok()?);
                break;
            }
        }
        Some(Entry {
            stat: self.live.stat(&backing)?,
            backing: Some(backing),
            hash: None,
        })
    }

    fn take_descendants(&mut self, path: &Path) -> Vec<(PathBuf, Option<Entry>)> {
        let descendants: Vec<_> = self
            .entries
            .range(path.to_path_buf()..)
            .take_while(|(p, _)| p.starts_with(path))
            .filter(|(p, _)| *p != path)
            .map(|(p, _)| p.clone())
            .collect();
        descendants
            .into_iter()
            .map(|p| {
                let entry = self.entries.remove(&p).unwrap();
                (p, entry)
            })
            .collect()
    }

    fn put(&mut self, path: &Path, entry: Option<Entry>) {
        self.take_descendants(path);
        self.entries.insert(path.to_path_buf(), entry);
    }

    fn create(&mut self, path: &Path, mode: u32, hash: Option<BlobHash>) {
        self.next_inode += 1;
        let device = path
            .parent()
            .and_then(|parent| self.stat(parent))
            .map_or(0, |stat| stat.inode.dev);
        // New inodes have no captured identity. Keep projected aliases
        // distinguishable without claiming a match to a journaled inode.
        let stat = ProbeStat {
            inode: InodeRef::new(device, u64::MAX - self.next_inode),
            meta: FileMetadata {
                mode,
                uid: 0,
                gid: 0,
                size: 0,
                mtime_unix_nanos: 0,
                xattrs: Default::default(),
                acl: None,
                flags: 0,
            },
        };
        self.put(
            path,
            Some(Entry {
                stat,
                backing: None,
                hash,
            }),
        );
    }

    fn ensure_parents(&mut self, path: &Path) {
        let missing: Vec<_> = path
            .ancestors()
            .skip(1)
            .take_while(|p| !p.as_os_str().is_empty() && !self.exists(p))
            .collect();
        for parent in missing.into_iter().rev() {
            self.create(parent, FileKind::Directory.mode_bits() | 0o700, None);
        }
    }

    fn rename(&mut self, from: &Path, to: &Path) {
        let Some(entry) = self.entry(from) else {
            return;
        };
        if from.starts_with(to) || to.starts_with(from) {
            return;
        }
        if let Some(dest) = self.entry(to) {
            if dest.stat.inode == entry.stat.inode
                || is_dir(&dest.stat) != is_dir(&entry.stat)
                || (is_dir(&dest.stat) && self.first_child(to).is_ok_and(|p| p.is_some()))
            {
                return;
            }
        }
        self.ensure_parents(to);
        let descendants = self.take_descendants(from);
        self.put(from, None);
        self.put(to, Some(entry));
        self.entries.extend(
            descendants
                .into_iter()
                .map(|(path, entry)| (to.join(path.strip_prefix(from).unwrap()), entry)),
        );
    }

    pub(crate) fn apply(&mut self, op: &InverseOp) {
        match op {
            InverseOp::Unlink { path } | InverseOp::RemoveBornDir { path } => self.put(path, None),
            InverseOp::Rename { from, to } => self.rename(from, to),
            InverseOp::EnsureDir { path, mode } if !self.exists(path) => {
                self.ensure_parents(path);
                self.create(
                    path,
                    FileKind::Directory.mode_bits() | (mode & 0o7777),
                    None,
                );
            }
            InverseOp::RecreatePath {
                path, kind, mode, ..
            } => {
                self.ensure_parents(path);
                if let Some(stat) = self.stat(path) {
                    if *kind == FileKind::Directory && is_dir(&stat) {
                        let mut metadata = stat.meta;
                        metadata.mode = FileKind::Directory.mode_bits() | (mode & 0o7777);
                        self.set_metadata(stat.inode, metadata);
                    }
                } else {
                    self.create(path, kind.mode_bits() | (mode & 0o7777), None);
                }
            }
            InverseOp::RestoreContent { path, blob, .. } => {
                self.ensure_parents(path);
                if self.stat(path).is_none_or(|stat| !is_dir(&stat)) {
                    self.create(path, FileKind::Regular.mode_bits() | 0o600, Some(*blob));
                }
            }
            InverseOp::RestoreMetadata { path, target, .. } => {
                if let Some(stat) = self.stat(path) {
                    self.set_metadata(stat.inode, target.clone());
                }
            }
            InverseOp::RestoreFlags { inode, flags, .. } => {
                self.inodes.entry(*inode).or_default().flags = Some(*flags);
            }
            InverseOp::FileExtend { path, truncate_to } => {
                if let Some(stat) = self.stat(path) {
                    self.inodes.entry(stat.inode).or_default().size = Some(*truncate_to);
                }
            }
            InverseOp::CreateSymlink { path, .. } if !self.exists(path) => {
                self.create(path, FileKind::Symlink.mode_bits() | 0o777, None);
            }
            InverseOp::CreateHardlink { source, target } if !self.exists(target) => {
                if let Some(entry) = self.entry(source) {
                    self.put(target, Some(entry));
                }
            }
            _ => {}
        }
    }

    fn set_metadata(&mut self, inode: InodeRef, target: FileMetadata) {
        let changes = self.inodes.entry(inode).or_default();
        changes.flags = None;
        changes.metadata = Some(target);
    }

    pub(crate) fn first_child(&self, dir: &Path) -> io::Result<Option<PathBuf>> {
        Ok(self
            .children(dir)?
            .into_iter()
            .next()
            .map(|name| dir.join(name)))
    }
}

pub(crate) fn is_dir(stat: &ProbeStat) -> bool {
    FileKind::from_mode(stat.meta.mode) == Some(FileKind::Directory)
}

impl StateProbe for ProjectedState<'_> {
    fn stat(&self, path: &Path) -> Option<ProbeStat> {
        let mut stat = self.entry(path)?.stat;
        if let Some(changes) = self.inodes.get(&stat.inode) {
            if let Some(target) = &changes.metadata {
                let mode = stat.meta.mode & !0o7777;
                stat.meta.mode = mode | (target.mode & 0o7777);
                stat.meta.uid = target.uid;
                stat.meta.gid = target.gid;
                stat.meta.mtime_unix_nanos = target.mtime_unix_nanos;
                stat.meta.flags = target.flags;
            }
            if let Some(flags) = changes.flags {
                stat.meta.flags = flags;
            }
            if let Some(size) = changes.size {
                stat.meta.size = size;
            }
        }
        Some(stat)
    }

    fn content_hash(&self, path: &Path) -> Option<BlobHash> {
        let entry = self.entry(path)?;
        if let Some(size) = self
            .inodes
            .get(&entry.stat.inode)
            .and_then(|change| change.size)
        {
            // Read the prefix lazily when an older plan actually needs its
            // hash. Most append undos never read any file content.
            if let Some(backing) = &entry.backing {
                return self.live.content_hash_prefix(backing, size);
            }
            let content = self.blobs?.read(&entry.hash?).ok()?;
            let prefix = content.get(..usize::try_from(size).ok()?)?;
            return Some(BlobHash::from_bytes(*blake3::hash(prefix).as_bytes()));
        }
        entry
            .hash
            .or_else(|| self.live.content_hash(entry.backing.as_deref()?))
    }

    fn has_projected_content_change(&self, path: &Path) -> bool {
        self.entry(path)
            .and_then(|entry| self.inodes.get(&entry.stat.inode))
            .is_some_and(|change| change.size.is_some())
    }

    fn children(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        let Some(entry) = self.entry(dir) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let mut names: BTreeSet<_> = match entry.backing {
            Some(backing) => self.live.children(&backing)?.into_iter().collect(),
            None => BTreeSet::new(),
        };
        for (path, entry) in self
            .entries
            .range(dir.to_path_buf()..)
            .take_while(|(p, _)| p.starts_with(dir))
        {
            if path.parent() == Some(dir) {
                let name = path.file_name().unwrap();
                if entry.is_some() {
                    names.insert(name.to_owned());
                } else {
                    names.remove(name);
                }
            }
        }
        Ok(names.into_iter().collect())
    }
}
