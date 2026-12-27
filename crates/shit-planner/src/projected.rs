// SPDX-License-Identifier: AGPL-3.0-or-later

//! A read-only view of the filesystem after the inverses prepared so far.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::{
    BlobHash, BlobReader, FileKind, FileMetadata, InodeRef, InverseOp, ProbeStat, StateProbe,
};

#[derive(Clone)]
struct Entry {
    stat: ProbeStat,
    // The live spelling of an existing entry, including a renamed subtree.
    backing: Option<PathBuf>,
    restored_content: Option<(InodeRef, BlobHash)>,
    recreated_directory: Option<InodeRef>,
    link: Option<PathBuf>,
    staging: bool,
}

#[derive(Clone, Default)]
struct InodeChanges {
    metadata: Option<FileMetadata>,
    flags: Option<u32>,
    size: Option<u64>,
}

type NameGroups = BTreeMap<PathBuf, BTreeMap<OsString, OsString>>;

#[derive(Clone)]
pub(crate) struct ProjectedState<'a> {
    live: &'a dyn StateProbe,
    blobs: Option<&'a dyn BlobReader>,
    entries: BTreeMap<PathBuf, Option<Entry>>,
    inodes: HashMap<InodeRef, InodeChanges>,
    next_inode: u64,
    names: RefCell<NameGroups>,
    backing_aliases: RefCell<HashMap<PathBuf, bool>>,
    live_stats: RefCell<HashMap<PathBuf, Option<ProbeStat>>>,
    followed_alias: Cell<bool>,
}

impl<'a> ProjectedState<'a> {
    pub(crate) fn new(live: &'a dyn StateProbe) -> Self {
        Self {
            live,
            blobs: None,
            entries: BTreeMap::new(),
            inodes: HashMap::new(),
            next_inode: 0,
            names: RefCell::default(),
            backing_aliases: RefCell::default(),
            live_stats: RefCell::default(),
            followed_alias: Cell::default(),
        }
    }

    pub(crate) fn with_blobs(mut self, blobs: Option<&'a dyn BlobReader>) -> Self {
        self.blobs = blobs;
        self
    }

    fn backing_stat(&self, path: &Path) -> io::Result<Option<ProbeStat>> {
        if let Some(stat) = self.live_stats.borrow().get(path) {
            return Ok(stat.clone());
        }
        let stat = self.live.checked_stat(path)?;
        self.live_stats
            .borrow_mut()
            .insert(path.to_path_buf(), stat.clone());
        Ok(stat)
    }

    fn key(&self, path: &Path) -> io::Result<PathBuf> {
        self.key_with_leaf(path, false)
    }

    fn key_with_leaf(&self, path: &Path, follow_leaf: bool) -> io::Result<PathBuf> {
        self.resolve_key(path, follow_leaf, false)
    }

    pub(crate) fn verify_parent_links(&self, path: &Path) -> io::Result<()> {
        // Implicit parent creation hits the symlink itself, so its target
        // must already be a directory in the projected tree.
        self.resolve_key(path, false, true).map(|_| ())
    }

    fn resolve_key(
        &self,
        path: &Path,
        follow_leaf: bool,
        require_directory_links: bool,
    ) -> io::Result<PathBuf> {
        if !self.live.may_alias_paths() {
            return Ok(path.to_path_buf());
        }
        if path.is_absolute() {
            self.resolve(path, follow_leaf, require_directory_links, 0)
        } else {
            self.resolve(
                &std::env::current_dir()?.join(path),
                follow_leaf,
                require_directory_links,
                0,
            )
        }
    }

    fn resolve(
        &self,
        path: &Path,
        follow_leaf: bool,
        require_directory_links: bool,
        depth: u8,
    ) -> io::Result<PathBuf> {
        if depth >= 40 {
            return Err(io::Error::other("too many symbolic links"));
        }
        let mut key = PathBuf::new();
        let mut parts = path.components().peekable();
        while let Some(part) = parts.next() {
            match part {
                Component::Normal(name) => {
                    let name = self.entry_name(&key, name)?;
                    key.push(name);
                    if (parts.peek().is_some() || follow_leaf)
                        && let Some(entry) = self.entry_at_key(&key)?
                        && FileKind::from_mode(entry.stat.meta.mode) == Some(FileKind::Symlink)
                    {
                        let target = match (entry.link, entry.backing) {
                            (Some(target), _) => target,
                            (None, Some(backing)) => self.live.read_link(&backing)?,
                            (None, None) => {
                                return Err(io::Error::other("unknown projected symlink target"));
                            }
                        };
                        let through_link = key.parent().unwrap().join(target);
                        let resolved =
                            self.resolve(&through_link, true, require_directory_links, depth + 1)?;
                        if require_directory_links
                            && parts.peek().is_some()
                            && !self
                                .entry_at_key(&resolved)?
                                .is_some_and(|entry| is_dir(&entry.stat))
                        {
                            return Err(io::Error::other(format!(
                                "parent symlink {} does not resolve to a directory",
                                key.display()
                            )));
                        }
                        key = resolved;
                        self.followed_alias.set(true);
                    }
                }
                Component::ParentDir => {
                    if !self
                        .entry_at_key(&key)?
                        .is_some_and(|entry| is_dir(&entry.stat))
                    {
                        return Err(io::Error::other(format!(
                            "cannot traverse {} to its parent",
                            key.display()
                        )));
                    }
                    key.pop();
                }
                _ => key.push(part.as_os_str()),
            }
        }
        Ok(key)
    }

    fn entry_name(&self, parent: &Path, name: &OsStr) -> io::Result<OsString> {
        let candidates = {
            let groups = self.names.borrow();
            let Some(names) = groups.get(parent) else {
                drop(groups);
                self.remember_name(parent, name, name);
                return Ok(name.to_owned());
            };
            if let Some(existing) = names.get(name)
                && existing != name
            {
                return Ok(existing.clone());
            }
            names
                .iter()
                .filter(|(original, key)| original == key && original.as_os_str() != name)
                .map(|(original, _)| original.clone())
                .collect::<Vec<_>>()
        };
        let backing = self.entry_at_key(parent)?.and_then(|entry| entry.backing);
        if let Some(dir) = &backing {
            let cached = self.backing_aliases.borrow().get(dir).copied();
            let aliases = cached.unwrap_or_else(|| {
                let aliases = self.live.names_may_alias(dir);
                self.backing_aliases
                    .borrow_mut()
                    .insert(dir.clone(), aliases);
                aliases
            });
            if !aliases {
                return Ok(name.to_owned());
            }
        }
        for candidate in candidates {
            if self.same_name(parent, backing.as_deref(), &candidate, name)? {
                self.followed_alias.set(true);
                self.remember_name(parent, name, &candidate);
                return Ok(candidate);
            }
        }
        self.remember_name(parent, name, name);
        Ok(name.to_owned())
    }

    fn remember_name(&self, parent: &Path, name: &OsStr, key: &OsStr) {
        self.names
            .borrow_mut()
            .entry(parent.to_owned())
            .or_default()
            .insert(name.to_owned(), key.to_owned());
    }

    fn same_name(
        &self,
        projected_parent: &Path,
        backing: Option<&Path>,
        first: &OsStr,
        second: &OsStr,
    ) -> io::Result<bool> {
        if let Some(dir) = backing {
            match (
                self.backing_stat(&dir.join(first))?,
                self.backing_stat(&dir.join(second))?,
            ) {
                (Some(first_stat), Some(second_stat)) if first_stat.inode == second_stat.inode => {
                    let names = self.live.children(dir)?;
                    if names.iter().any(|name| name == first)
                        && names.iter().any(|name| name == second)
                    {
                        return Ok(false);
                    }
                    // A second directory entry to the same inode could be
                    // a hard link. Only equate the names when lookup and
                    // enumeration identify a single binding.
                    let mut count = 0;
                    for name in names {
                        if self
                            .backing_stat(&dir.join(name))?
                            .is_some_and(|stat| stat.inode == first_stat.inode)
                        {
                            count += 1;
                        }
                    }
                    return if count == 1 {
                        Ok(true)
                    } else {
                        Err(io::Error::other(
                            "cannot distinguish names of hard-linked entries",
                        ))
                    };
                }
                (None, None) => {}
                _ => return Ok(false),
            }
        }
        // A prior inverse may have placed an entry under a spelling with
        // no live binding. Ask the filesystem only for names used by a
        // projected entry, since two unused names have nothing to merge.
        if !self.entries.contains_key(&projected_parent.join(first)) {
            return Ok(false);
        }
        if let Some(dir) = backing {
            return self.live.same_missing_name(dir, first, second);
        }
        for ancestor in projected_parent.ancestors().skip(1) {
            if let Some(dir) = self.entry_at_key(ancestor)?.and_then(|entry| entry.backing) {
                return self.live.same_missing_name(&dir, first, second);
            }
        }
        Err(io::Error::other(
            "no backing filesystem for projected directory",
        ))
    }

    pub(crate) fn followed_alias(&self) -> bool {
        self.followed_alias.get()
    }

    pub(crate) fn has_live_replacement(&self, path: &Path, inode: InodeRef) -> bool {
        self.entry(path).is_ok_and(|entry| {
            entry.is_some_and(|entry| entry.backing.is_some() && entry.stat.inode != inode)
        })
    }

    fn entry(&self, path: &Path) -> io::Result<Option<Entry>> {
        self.entry_at_key(&self.key(path)?)
    }

    pub(crate) fn content_restore_inode(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        Ok(self
            .entry(path)?
            .and_then(|entry| entry.restored_content.map(|_| entry.stat.inode)))
    }

    pub(crate) fn note_recreated_directory(
        &mut self,
        path: &Path,
        captured: InodeRef,
    ) -> io::Result<Option<InodeRef>> {
        let key = self.key(path)?;
        Ok(self.entries.get_mut(&key).and_then(|entry| {
            let entry = entry.as_mut()?;
            if entry.backing.is_some() || !is_dir(&entry.stat) {
                return None;
            }
            entry.recreated_directory = Some(captured);
            Some(entry.stat.inode)
        }))
    }

    pub(crate) fn restored_entry_inode(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        Ok(self.entry(path)?.and_then(|entry| {
            (entry.restored_content.is_some() || entry.recreated_directory.is_some())
                .then_some(entry.stat.inode)
        }))
    }

    pub(crate) fn recreated_parent_inode(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        let path = self.resolve_key(path, false, true)?;
        let Some(parent) = path.parent() else {
            return Ok(None);
        };
        Ok(self
            .entry_at_key(parent)?
            .and_then(|entry| entry.recreated_directory.map(|_| entry.stat.inode)))
    }

    fn entry_at_key(&self, path: &Path) -> io::Result<Option<Entry>> {
        let mut backing = path.to_path_buf();
        for ancestor in path.ancestors() {
            if let Some(change) = self.entries.get(ancestor) {
                let Some(entry) = change else {
                    return Ok(None);
                };
                if ancestor == path {
                    return Ok(Some(entry.clone()));
                }
                if !is_dir(&entry.stat) {
                    return Ok(None);
                }
                let Some(dir) = entry.backing.as_ref() else {
                    return Ok(None);
                };
                backing = dir.join(path.strip_prefix(ancestor).unwrap());
                break;
            }
        }
        Ok(self.backing_stat(&backing)?.map(|stat| Entry {
            stat,
            backing: Some(backing),
            restored_content: None,
            recreated_directory: None,
            link: None,
            staging: false,
        }))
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
        self.take_name_groups(path);
        if self.live.may_alias_paths()
            && let (Some(parent), Some(name)) = (path.parent(), path.file_name())
        {
            self.remember_name(parent, name, name);
        }
        self.entries.insert(path.to_path_buf(), entry);
    }

    fn take_name_groups(&mut self, dir: &Path) -> NameGroups {
        let names = self.names.get_mut();
        let keys: Vec<_> = names
            .range(dir.to_path_buf()..)
            .take_while(|(path, _)| path.starts_with(dir))
            .map(|(path, _)| path.clone())
            .collect();
        keys.into_iter()
            .map(|path| {
                let groups = names.remove(&path).unwrap();
                (path, groups)
            })
            .collect()
    }

    fn create(&mut self, path: &Path, mode: u32, restored_content: Option<(InodeRef, BlobHash)>) {
        self.next_inode += 1;
        let device = path
            .parent()
            .and_then(|parent| self.entry_at_key(parent).ok().flatten())
            .map_or(0, |entry| entry.stat.inode.dev);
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
                restored_content,
                recreated_directory: None,
                link: None,
                staging: false,
            }),
        );
    }

    fn ensure_parents(&mut self, path: &Path) {
        let missing: Vec<_> = path
            .ancestors()
            .skip(1)
            .take_while(|p| {
                !p.as_os_str().is_empty() && self.entry_at_key(p).is_ok_and(|e| e.is_none())
            })
            .collect();
        for parent in missing.into_iter().rev() {
            self.create(parent, FileKind::Directory.mode_bits() | 0o700, None);
            if let Some(Some(entry)) = self.entries.get_mut(parent) {
                entry.staging = true;
            }
        }
    }

    fn rename(&mut self, from: &Path, to: &Path) {
        let Ok(Some(entry)) = self.entry_at_key(from) else {
            return;
        };
        if from.starts_with(to) || to.starts_with(from) {
            return;
        }
        if let Ok(Some(dest)) = self.entry_at_key(to) {
            if dest.stat.inode == entry.stat.inode
                || is_dir(&dest.stat) != is_dir(&entry.stat)
                || (is_dir(&dest.stat) && self.first_child(to).is_ok_and(|p| p.is_some()))
            {
                return;
            }
        }
        self.ensure_parents(to);
        let descendants = self.take_descendants(from);
        let names = self.take_name_groups(from);
        self.put(from, None);
        self.put(to, Some(entry));
        self.entries.extend(
            descendants
                .into_iter()
                .map(|(path, entry)| (to.join(path.strip_prefix(from).unwrap()), entry)),
        );
        self.names.get_mut().extend(
            names
                .into_iter()
                .map(|(path, groups)| (to.join(path.strip_prefix(from).unwrap()), groups)),
        );
    }

    pub(crate) fn apply(&mut self, op: &InverseOp) -> io::Result<()> {
        match op {
            InverseOp::Unlink { path } | InverseOp::RemoveBornDir { path } => {
                self.put(&self.key(path)?, None);
            }
            InverseOp::Rename { from, to } => self.rename(&self.key(from)?, &self.key(to)?),
            InverseOp::EnsureDir { path, mode } => {
                let path = self.key(path)?;
                if !self.exists(&path) {
                    self.ensure_parents(&path);
                    self.create(
                        &path,
                        FileKind::Directory.mode_bits() | (mode & 0o7777),
                        None,
                    );
                }
                self.keep_dir(&path);
            }
            InverseOp::RecreatePath {
                path, kind, mode, ..
            } => {
                let path = self.key(path)?;
                self.ensure_parents(&path);
                if let Some(stat) = self.stat(&path) {
                    if *kind == FileKind::Directory && is_dir(&stat) {
                        let mut metadata = stat.meta;
                        metadata.mode = FileKind::Directory.mode_bits() | (mode & 0o7777);
                        self.set_metadata(stat.inode, metadata);
                        self.keep_dir(&path);
                    }
                } else {
                    self.create(&path, kind.mode_bits() | (mode & 0o7777), None);
                }
            }
            InverseOp::RestoreContent {
                path, blob, inode, ..
            } => {
                let path = self.key(path)?;
                self.ensure_parents(&path);
                if self.stat(&path).is_none_or(|stat| !is_dir(&stat)) {
                    self.create(
                        &path,
                        FileKind::Regular.mode_bits() | 0o600,
                        Some((*inode, *blob)),
                    );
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
            InverseOp::FileExtend { path, truncate_to }
            | InverseOp::FileExtendWithInode {
                path, truncate_to, ..
            } => {
                if let Some(entry) = self.entry_following_leaf(path)? {
                    self.inodes.entry(entry.stat.inode).or_default().size = Some(*truncate_to);
                }
            }
            InverseOp::CreateSymlink { path, target } if !self.exists(path) => {
                let path = self.key(path)?;
                self.create(&path, FileKind::Symlink.mode_bits() | 0o777, None);
                if let Some(Some(entry)) = self.entries.get_mut(&path) {
                    entry.link = Some(PathBuf::from(target));
                }
            }
            InverseOp::CreateHardlink { source, target } if !self.exists(target) => {
                if let Some(entry) = self.entry(source)? {
                    self.put(&self.key(target)?, Some(entry));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn set_metadata(&mut self, inode: InodeRef, target: FileMetadata) {
        let changes = self.inodes.entry(inode).or_default();
        changes.flags = None;
        changes.metadata = Some(target);
    }

    fn keep_dir(&mut self, path: &Path) {
        if let Some(Some(entry)) = self.entries.get_mut(path) {
            entry.staging = false;
        }
    }

    pub(crate) fn first_child(&self, dir: &Path) -> io::Result<Option<PathBuf>> {
        Ok(self
            .children(dir)?
            .into_iter()
            .next()
            .map(|name| dir.join(name)))
    }

    pub(crate) fn first_child_after_staging_cleanup(
        &self,
        dir: &Path,
    ) -> io::Result<Option<PathBuf>> {
        for name in self.children(dir)? {
            let child = dir.join(name);
            if !self.entry(&child)?.is_some_and(|entry| entry.staging)
                || self.first_child_after_staging_cleanup(&child)?.is_some()
            {
                return Ok(Some(child));
            }
        }
        Ok(None)
    }

    pub(crate) fn append_source_size(
        &self,
        path: &Path,
        expected_inode: Option<InodeRef>,
    ) -> io::Result<u64> {
        let Some(entry) = self.entry_following_leaf(path)? else {
            return Err(io::Error::other("append source is missing"));
        };
        if FileKind::from_mode(entry.stat.meta.mode) != Some(FileKind::Regular) {
            return Err(io::Error::other("append source is not a regular file"));
        }
        // A blob restore creates a new inode with bytes from a captured inode.
        let source_inode = entry
            .restored_content
            .map_or(entry.stat.inode, |(inode, _)| inode);
        if let Some(expected_inode) = expected_inode
            && source_inode != expected_inode
        {
            return Err(io::Error::other(format!(
                "append source now points at inode {source_inode} (was {expected_inode})"
            )));
        }
        if let Some(size) = self
            .inodes
            .get(&entry.stat.inode)
            .and_then(|changes| changes.size)
        {
            return Ok(size);
        }
        if let Some((_, hash)) = entry.restored_content {
            return Ok(self.read_blob(&hash)?.len() as u64);
        }
        Ok(entry.stat.meta.size)
    }

    fn entry_following_leaf(&self, path: &Path) -> io::Result<Option<Entry>> {
        self.entry_at_key(&self.key_with_leaf(path, true)?)
    }

    fn read_blob(&self, hash: &BlobHash) -> io::Result<Vec<u8>> {
        let blobs = self
            .blobs
            .ok_or_else(|| io::Error::other("no blob reader"))?;
        blobs.read(hash).map_err(io::Error::other)
    }
}

pub(crate) fn is_dir(stat: &ProbeStat) -> bool {
    FileKind::from_mode(stat.meta.mode) == Some(FileKind::Directory)
}

impl StateProbe for ProjectedState<'_> {
    fn stat(&self, path: &Path) -> Option<ProbeStat> {
        self.checked_stat(path).ok().flatten()
    }

    fn checked_stat(&self, path: &Path) -> io::Result<Option<ProbeStat>> {
        let Some(entry) = self.entry(path)? else {
            return Ok(None);
        };
        let mut stat = entry.stat;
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
        Ok(Some(stat))
    }

    fn checked_captured_inode(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        Ok(self.entry(path)?.map(|entry| {
            entry
                .restored_content
                .map(|(captured, _)| captured)
                .or(entry.recreated_directory)
                .unwrap_or(entry.stat.inode)
        }))
    }

    fn projected_metadata(&self, path: &Path) -> io::Result<Option<FileMetadata>> {
        let Some(entry) = self.entry(path)? else {
            return Ok(None);
        };
        let Some(changes) = self.inodes.get(&entry.stat.inode) else {
            return Ok(None);
        };
        Ok(changes.metadata.as_ref().map(|target| {
            let mut metadata = target.clone();
            if let Some(flags) = changes.flags {
                metadata.flags = flags;
            }
            if let Some(size) = changes.size {
                metadata.size = size;
            }
            metadata
        }))
    }

    fn checked_ctime(&self, path: &Path) -> io::Result<Option<i128>> {
        let key = self.key(path)?;
        let Some(entry) = self.entry_at_key(&key)? else {
            return Ok(None);
        };
        if self.entries.contains_key(&key) || self.inodes.contains_key(&entry.stat.inode) {
            return Ok(None);
        }
        match entry.backing {
            Some(path) => self.live.checked_ctime(&path),
            None => Ok(None),
        }
    }

    fn checked_parent_identity(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        let path = self.resolve_key(path, false, true)?;
        match path.parent() {
            Some(parent) => Ok(self
                .entry_at_key(parent)?
                .filter(|entry| is_dir(&entry.stat))
                .map(|entry| entry.recreated_directory.unwrap_or(entry.stat.inode))),
            None => Ok(None),
        }
    }

    fn content_hash(&self, path: &Path) -> Option<BlobHash> {
        self.checked_content_hash(path).ok().flatten()
    }

    fn checked_content_hash(&self, path: &Path) -> io::Result<Option<BlobHash>> {
        let Some(entry) = self.entry(path)? else {
            return Ok(None);
        };
        if let Some(size) = self
            .inodes
            .get(&entry.stat.inode)
            .and_then(|change| change.size)
        {
            // Read the prefix lazily when an older plan actually needs its
            // hash. Most append undos never read any file content.
            if let Some(backing) = &entry.backing {
                return self.live.checked_content_hash_prefix(backing, size);
            }
            let Some((_, hash)) = entry.restored_content else {
                return Ok(None);
            };
            let content = self.read_blob(&hash)?;
            let prefix = usize::try_from(size)
                .ok()
                .and_then(|size| content.get(..size));
            return Ok(prefix.map(|bytes| BlobHash::from_bytes(*blake3::hash(bytes).as_bytes())));
        }
        match (entry.restored_content, entry.backing) {
            (Some((_, hash)), _) => Ok(Some(hash)),
            (None, Some(backing)) => self.live.checked_content_hash(&backing),
            (None, None) => Ok(None),
        }
    }

    fn has_projected_content_change(&self, path: &Path) -> bool {
        self.entry(path).ok().flatten().is_some_and(|entry| {
            entry.restored_content.is_some()
                || self
                    .inodes
                    .get(&entry.stat.inode)
                    .is_some_and(|change| change.size.is_some())
        })
    }

    fn children(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        let dir = self.key(dir)?;
        let Some(entry) = self.entry_at_key(&dir)? else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let mut names: BTreeSet<_> = match entry.backing {
            Some(backing) if self.live.may_alias_paths() => self
                .live
                .children(&backing)?
                .iter()
                .map(|name| self.entry_name(&dir, name))
                .collect::<io::Result<_>>()?,
            Some(backing) => self.live.children(&backing)?.into_iter().collect(),
            None => BTreeSet::new(),
        };
        for (path, entry) in self
            .entries
            .range(dir.clone()..)
            .take_while(|(p, _)| p.starts_with(&dir))
        {
            if path.parent() == Some(&dir) {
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
