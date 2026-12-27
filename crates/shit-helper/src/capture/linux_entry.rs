// SPDX-License-Identifier: AGPL-3.0-or-later

//! Correlate the namespace hooks after all LSM readers have drained.

use super::{FMODE_CREATED, PreSnapshot};
use shit_proto::FileKindWire;
use shit_proto::entry_evidence::{
    BoundaryPhase, Clock, Endpoint, Fact, Id, Identity, Observation, Operation, Phase, State, Tier,
};
use shit_proto::wire_path;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{Metadata, symlink_metadata};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const MAX_START_ENTRIES: usize = 4096;
const MAX_RECORDS: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    pub ts: u64,
    pub pid: u32,
    pub tid: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Slot {
    pub parent: Id,
    name: OsString,
}

impl Slot {
    pub fn new(dev: u64, inode: u64, basename: &str) -> Self {
        Self {
            parent: Id { dev, inode },
            name: wire_path::decode(basename).into_os_string(),
        }
    }

    fn path(&self, parents: &BTreeMap<Id, PathBuf>) -> Option<PathBuf> {
        let mut components = Path::new(&self.name).components();
        let Component::Normal(name) = components.next()? else {
            return None;
        };
        if components.next().is_some() || name != self.name {
            return None;
        }
        Some(parents.get(&self.parent)?.join(name))
    }
}

#[derive(Debug)]
pub enum Record {
    Intent {
        slot: Slot,
        kind: Operation,
        mode: u32,
    },
    Open {
        id: Id,
        parent: Option<Id>,
        links: u32,
        mode: u32,
        flags: u32,
    },
    Rename {
        id: Id,
        from: Slot,
        to: Slot,
    },
    Unlink {
        id: Id,
        slot: Slot,
        directory: bool,
    },
}

#[derive(Debug, Default)]
pub(super) struct WatchEvidence {
    records: Vec<(Stamp, Record)>,
    start: BTreeMap<PathBuf, Identity>,
    parents: BTreeMap<Id, PathBuf>,
    hashes: BTreeMap<Id, [u8; 32]>,
    baseline_ids: BTreeSet<Id>,
    ready_ns: Option<u64>,
    overflow: bool,
}

impl WatchEvidence {
    pub(super) fn note_start(&mut self, path: &Path, meta: &Metadata) {
        if self.start.len() == MAX_START_ENTRIES {
            self.overflow = true;
        }
        if self.overflow {
            return;
        }
        let id = stat_id(meta);
        let kind = match meta.mode() & libc::S_IFMT {
            libc::S_IFREG => Some(FileKindWire::Regular),
            libc::S_IFDIR => Some(FileKindWire::Directory),
            libc::S_IFLNK => Some(FileKindWire::Symlink),
            libc::S_IFIFO => Some(FileKindWire::Fifo),
            libc::S_IFSOCK => Some(FileKindWire::Socket),
            libc::S_IFBLK => Some(FileKindWire::BlockDevice),
            libc::S_IFCHR => Some(FileKindWire::CharDevice),
            _ => None,
        };
        if kind == Some(FileKindWire::Directory)
            && self.parents.insert(id, path.to_owned()).is_some()
        {
            self.overflow = true;
        }
        self.baseline_ids.insert(id);
        self.start.insert(
            path.to_owned(),
            Identity {
                id: Some(id),
                kind,
                links: Some(meta.nlink()),
            },
        );
    }

    pub(super) fn ready(&mut self, snapshots: &BTreeMap<(u64, u64), PreSnapshot>) {
        self.hashes.extend(
            snapshots
                .iter()
                .map(|(&(dev, inode), snap)| (Id { dev, inode }, snap.hash)),
        );
        // BPF uses bpf_ktime_get_ns(), on the CLOCK_MONOTONIC timebase.
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: now is initialized storage of the required type.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } == 0 {
            self.ready_ns = Some(now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64);
        }
    }

    pub(super) fn note(&mut self, stamp: Stamp, record: Record) {
        if self.records.len() == MAX_RECORDS {
            self.overflow = true;
        }
        if !self.overflow {
            self.records.push((stamp, record));
        }
    }

    pub(super) fn close(
        &self,
        all_creates_resolved: bool,
        held: &BTreeMap<(u64, u64), OwnedFd>,
    ) -> Vec<Fact<String>> {
        if self.overflow || self.ready_ns.is_none() {
            return Vec::new();
        }
        let instance = u64::from(std::process::id());
        let mut serial = 0;
        let mut facts: Vec<_> = self
            .records
            .iter()
            .filter_map(|(stamp, record)| {
                let Record::Rename { id, from, to } = record else {
                    return None;
                };
                self.birth_in_existing_parent(
                    (*stamp, *id, from, to),
                    instance,
                    &mut serial,
                    all_creates_resolved,
                    held,
                )
                .or_else(|| {
                    if !all_creates_resolved {
                        return None;
                    }
                    self.replacement_in_new_directory(*stamp, *id, from, to, instance, &mut serial)
                })
            })
            .flatten()
            .collect();
        for (stamp, record) in &self.records {
            if let Record::Unlink {
                id,
                slot,
                directory: true,
            } = record
                && let Some(birth) =
                    self.removed_directory_birth(*stamp, *id, slot, instance, &mut serial)
            {
                facts.push(birth);
            }
        }
        facts
    }

    fn birth_in_existing_parent(
        &self,
        (renamed, id, from, to): (Stamp, Id, &Slot, &Slot),
        instance: u64,
        serial: &mut u64,
        all_creates_resolved: bool,
        held: &BTreeMap<(u64, u64), OwnedFd>,
    ) -> Option<Vec<Fact<String>>> {
        let ready = self.ready_ns?;
        if id.inode == 0 || self.baseline_ids.contains(&id) || from == to {
            return None;
        }
        let src = from.path(&self.parents)?;
        let dst = to.path(&self.parents)?;
        let surviving = symlink_metadata(&dst)
            .is_ok_and(|meta| meta.is_file() && stat_id(&meta) == id && meta.nlink() == 1);
        if self.start.contains_key(&src) {
            return None;
        }
        let (displaced, old_id, hash) = match self.start.get(&dst) {
            Some(old) if old.kind == Some(FileKindWire::Regular) && old.links == Some(1) => {
                let old_id = old.id?;
                (
                    State::Present(*old),
                    Some(old_id),
                    Some(*self.hashes.get(&old_id)?),
                )
            }
            Some(_) => return None,
            None => (State::Absent, None, None),
        };

        let mut creates = self
            .records
            .iter()
            .filter_map(|(stamp, record)| match record {
                Record::Intent {
                    slot,
                    kind: Operation::Create,
                    mode,
                } if slot == from && mode & libc::S_IFMT == libc::S_IFREG => Some(*stamp),
                _ => None,
            });
        let create = creates.next()?;
        if creates.next().is_some() {
            return None;
        }
        let mut open = None;
        let mut unlink = None;
        for &(stamp, ref record) in &self.records {
            match record {
                // With a surviving single-link source, unrelated link intents
                // are harmless only if the displaced file also has no aliases.
                Record::Intent {
                    kind: Operation::Link,
                    ..
                } if !surviving
                    || old_id.is_some_and(|old| {
                        !held
                            .get(&(old.dev, old.inode))
                            .is_some_and(|fd| unlinked(fd, old))
                    }) =>
                {
                    return None;
                }
                Record::Intent { slot, kind, mode } if slot == from || slot == to => {
                    if slot != from
                        || *kind != Operation::Create
                        || mode & libc::S_IFMT != libc::S_IFREG
                        || stamp != create
                    {
                        return None;
                    }
                }
                // A new creating open starts a new lifetime, even if the
                // filesystem reused an inode previously seen at another name.
                Record::Open {
                    id: object,
                    parent,
                    links,
                    mode,
                    flags,
                } if *object == id && (!surviving || stamp.ts >= create.ts) => {
                    if *links != 1 || (mode & FMODE_CREATED != 0 && *parent != Some(from.parent)) {
                        return None;
                    }
                    if mode & FMODE_CREATED != 0 && open.replace((stamp, *flags)).is_some() {
                        return None;
                    }
                }
                Record::Rename {
                    id: object,
                    from: other_src,
                    to: other_dst,
                } if (*object == id && (!surviving || stamp.ts >= create.ts))
                    || Some(*object) == old_id
                    || [other_src, other_dst].iter().any(|slot| {
                        *slot == from || *slot == to || self.touches_parent(slot, &src, &dst)
                    }) =>
                {
                    if stamp != renamed || *object != id || other_src != from || other_dst != to {
                        return None;
                    }
                }
                Record::Unlink {
                    id: object,
                    slot,
                    directory,
                } if (*object == id && (!surviving || stamp.ts >= create.ts))
                    || Some(*object) == old_id
                    || slot == from
                    || slot == to
                    || self.touches_parent(slot, &src, &dst) =>
                {
                    if *object != id || slot != to || *directory || unlink.replace(stamp).is_some()
                    {
                        return None;
                    }
                }
                Record::Intent { slot, .. } if self.touches_parent(slot, &src, &dst) => {
                    return None;
                }
                _ => {}
            }
        }
        let (opened, flags) = open?;
        if [ready, create.ts, opened.ts, renamed.ts]
            .windows(2)
            .any(|times| times[0] >= times[1])
            || [create, opened]
                .iter()
                .any(|s| s.pid == 0 || s.tid == 0 || s.pid != create.pid || s.tid != create.tid)
            || self.records.iter().any(|(stamp, record)| {
                (create.ts..=opened.ts).contains(&stamp.ts)
                    && match record {
                        Record::Intent { slot, .. } => slot.parent == from.parent && slot != from,
                        Record::Open {
                            id: object,
                            parent,
                            mode,
                            ..
                        } => {
                            *object != id
                                && *parent == Some(from.parent)
                                && mode & FMODE_CREATED != 0
                        }
                        _ => false,
                    }
            })
        {
            return None;
        }
        if !self.stable_parent(&src, from.parent)
            || !self.stable_parent(&dst, to.parent)
            || !absent(&src)
        {
            return None;
        }

        let incoming = State::Present(Identity {
            id: Some(id),
            kind: Some(FileKindWire::Regular),
            links: Some(1),
        });
        let src_path = wire_path::encode(&src);
        let dst_path = wire_path::encode(&dst);
        let from_ep = |before, after| Endpoint {
            path: src_path.clone(),
            parent: Some(from.parent),
            before,
            after,
        };
        let to_ep = |before, after| Endpoint {
            path: dst_path.clone(),
            parent: Some(to.parent),
            before,
            after,
        };
        let mut observe = |begin: Stamp, end: Stamp, op, flags, from, to| {
            *serial += 1;
            Observation {
                tier: Tier::Lsm,
                instance,
                stream: 0,
                serial: *serial,
                pid: Some(begin.pid),
                tid: Some(u64::from(begin.tid)),
                call_id: None,
                clock: Clock::KernelMonotonic,
                begin_ns: Some(begin.ts),
                end_ns: Some(end.ts),
                native_id: None,
                op,
                phase: Phase::Success,
                errno: None,
                flags,
                from,
                to,
                fields: 0,
            }
        };
        let boundary = |ep: Endpoint<String>, phase, state, hash| Fact::Boundary {
            path: ep.path,
            parent: ep.parent,
            phase,
            state,
            complete: true,
            hash,
        };
        let final_state = if let Some(unlink) = unlink {
            if !all_creates_resolved || old_id.is_none() || unlink.ts <= renamed.ts || unlink.pid != renamed.pid
                || unlink.tid != renamed.tid || opened.pid != renamed.pid
                || opened.tid != renamed.tid || !absent(&dst)
                || self.records.iter().any(|(_, record)| {
                    matches!(record, Record::Open { id: object, parent, mode, .. }
                        if Some(*object) == old_id
                            || (*object == id && mode & FMODE_CREATED == 0)
                            || (*object != id && *parent == Some(from.parent) && mode & FMODE_CREATED != 0))
                })
            {
                return None;
            }
            State::Absent
        } else if surviving {
            incoming
        } else {
            return None;
        };
        let mut facts = vec![
            Fact::Birth {
                obs: Box::new(observe(
                    create,
                    opened,
                    Operation::Create,
                    u64::from(flags),
                    None,
                    Some(from_ep(State::Absent, incoming)),
                )),
            },
            Fact::Transfer {
                obs: Box::new(observe(
                    renamed,
                    renamed,
                    Operation::Rename,
                    0,
                    Some(from_ep(incoming, State::Absent)),
                    Some(to_ep(displaced, incoming)),
                )),
            },
            boundary(
                from_ep(State::Unknown, State::Unknown),
                BoundaryPhase::Start,
                State::Absent,
                None,
            ),
            boundary(
                from_ep(State::Unknown, State::Unknown),
                BoundaryPhase::End,
                State::Absent,
                None,
            ),
            boundary(
                to_ep(State::Unknown, State::Unknown),
                BoundaryPhase::Start,
                displaced,
                hash,
            ),
            boundary(
                to_ep(State::Unknown, State::Unknown),
                BoundaryPhase::End,
                final_state,
                None,
            ),
        ];
        if let Some(unlink) = unlink {
            facts.push(Fact::Removal {
                obs: Box::new(observe(
                    unlink,
                    unlink,
                    Operation::Unlink,
                    0,
                    Some(to_ep(incoming, State::Absent)),
                    None,
                )),
            });
        }
        Some(facts)
    }

    fn removed_directory_birth(
        &self,
        removed: Stamp,
        directory: Id,
        slot: &Slot,
        instance: u64,
        serial: &mut u64,
    ) -> Option<Fact<String>> {
        let path = slot.path(&self.parents)?;
        if directory.inode == 0
            || self.baseline_ids.contains(&directory)
            || self.start.contains_key(&path)
            || !self.stable_parent(&path, slot.parent)
            || !absent(&path)
        {
            return None;
        }
        let mut mkdir = None;
        let mut child_move = None;
        for (stamp, record) in &self.records {
            match record {
                Record::Intent {
                    slot: name, kind, ..
                } if self.touches_parent(name, &path, &path) => {
                    if name != slot || *kind != Operation::Mkdir || mkdir.replace(*stamp).is_some()
                    {
                        return None;
                    }
                }
                Record::Rename { id, from, to }
                    if *id == directory
                        || self.touches_parent(from, &path, &path)
                        || self.touches_parent(to, &path, &path) =>
                {
                    return None;
                }
                Record::Rename { from, to, .. }
                    if to.parent == directory && from.parent != directory =>
                {
                    child_move =
                        Some(child_move.map_or(stamp.ts, |first: u64| first.min(stamp.ts)));
                }
                Record::Unlink {
                    id,
                    slot: name,
                    directory: is_dir,
                } if *id == directory || self.touches_parent(name, &path, &path) => {
                    if *stamp != removed || *id != directory || name != slot || !is_dir {
                        return None;
                    }
                }
                _ => {}
            }
        }
        let mkdir = mkdir?;
        let child_move = child_move?;
        if mkdir.ts <= self.ready_ns? || mkdir.ts >= child_move || child_move >= removed.ts {
            return None;
        }
        *serial += 1;
        Some(Fact::Birth {
            obs: Box::new(Observation {
                tier: Tier::Lsm,
                instance,
                stream: 0,
                serial: *serial,
                pid: Some(mkdir.pid),
                tid: Some(u64::from(mkdir.tid)),
                call_id: None,
                clock: Clock::KernelMonotonic,
                begin_ns: Some(mkdir.ts),
                end_ns: Some(child_move),
                native_id: None,
                op: Operation::Mkdir,
                phase: Phase::Success,
                errno: None,
                flags: 0,
                from: None,
                to: Some(Endpoint {
                    path: wire_path::encode(&path),
                    parent: Some(slot.parent),
                    before: State::Absent,
                    after: State::Present(Identity {
                        id: Some(directory),
                        kind: Some(FileKindWire::Directory),
                        links: None,
                    }),
                }),
                fields: 0,
            }),
        })
    }

    fn replacement_in_new_directory(
        &self,
        renamed: Stamp,
        incoming: Id,
        from: &Slot,
        to: &Slot,
        instance: u64,
        serial: &mut u64,
    ) -> Option<Vec<Fact<String>>> {
        let ready = self.ready_ns?;
        if from.parent != to.parent
            || from == to
            || self.baseline_ids.contains(&incoming)
            || self.baseline_ids.contains(&from.parent)
        {
            return None;
        }
        let dir = from.parent;
        let mut mkdir = None;
        let mut create_src = None;
        let mut create_dst = None;
        let mut opens = Vec::new();
        for &(stamp, ref record) in &self.records {
            match record {
                Record::Intent {
                    slot,
                    kind: Operation::Mkdir,
                    ..
                } => {
                    if let Some(path) = slot.path(&self.parents)
                        && let Ok(meta) = symlink_metadata(&path)
                        && meta.is_dir()
                        && stat_id(&meta) == dir
                        && mkdir.replace((stamp, slot, path, meta.nlink())).is_some()
                    {
                        return None;
                    }
                }
                Record::Intent {
                    kind: Operation::Link,
                    ..
                } => return None,
                Record::Intent { slot, kind, mode } if slot.parent == dir => {
                    if *kind != Operation::Create || mode & libc::S_IFMT != libc::S_IFREG {
                        return None;
                    }
                    let create = if slot == from {
                        &mut create_src
                    } else if slot == to {
                        &mut create_dst
                    } else {
                        return None;
                    };
                    if create.replace(stamp).is_some() {
                        return None;
                    }
                }
                Record::Open {
                    id,
                    parent,
                    links,
                    mode,
                    flags,
                } if *parent == Some(dir) => {
                    if *links != 1 || mode & FMODE_CREATED == 0 || opens.len() == 2 {
                        return None;
                    }
                    opens.push((stamp, *id, *flags));
                }
                Record::Rename {
                    id,
                    from: src,
                    to: dst,
                } if *id == dir || *id == incoming || src.parent == dir || dst.parent == dir => {
                    if (stamp, *id, src, dst) != (renamed, incoming, from, to) {
                        return None;
                    }
                }
                Record::Unlink { id, slot, .. }
                    if *id == dir || *id == incoming || slot.parent == dir =>
                {
                    return None;
                }
                _ => {}
            }
        }
        let (mkdir, dir_slot, dir_path, dir_links) = mkdir?;
        let source_create = create_src?;
        let dest_create = create_dst?;
        opens.sort_by_key(|entry| entry.0);
        let [(old_open, old, old_flags), (new_open, new, new_flags)] = opens.as_slice() else {
            return None;
        };
        if *new != incoming
            || old == new
            || self.baseline_ids.contains(old)
            || self.start.contains_key(&dir_path)
            || !self.stable_parent(&dir_path, dir_slot.parent)
            || [
                ready,
                mkdir.ts,
                dest_create.ts,
                old_open.ts,
                source_create.ts,
                new_open.ts,
                renamed.ts,
            ]
            .windows(2)
            .any(|times| times[0] >= times[1])
            || [mkdir, dest_create, *old_open, source_create, *new_open]
                .iter()
                .any(|stamp| stamp.pid != renamed.pid || stamp.tid != renamed.tid)
        {
            return None;
        }
        for (_, record) in &self.records {
            match record {
                Record::Rename { id, from, to }
                    if *id == *old
                        || from == dir_slot
                        || to == dir_slot
                        || self.touches_parent(from, &dir_path, &dir_path)
                        || self.touches_parent(to, &dir_path, &dir_path) =>
                {
                    return None;
                }
                Record::Unlink { slot, id, .. }
                    if *id == *old
                        || slot == dir_slot
                        || self.touches_parent(slot, &dir_path, &dir_path) =>
                {
                    return None;
                }
                Record::Open { id, parent, .. }
                    if [*old, *new].contains(id) && *parent != Some(dir) =>
                {
                    return None;
                }
                _ => {}
            }
        }

        let valid_name = |slot: &Slot| {
            let name = Path::new(&slot.name);
            matches!(name.components().next(), Some(Component::Normal(component)) if component == slot.name)
        };
        if !valid_name(from) || !valid_name(to) {
            return None;
        }
        let src = dir_path.join(&from.name);
        let dst = dir_path.join(&to.name);
        let current = symlink_metadata(&dst).ok()?;
        if !absent(&src)
            || !current.is_file()
            || current.nlink() != 1
            || stat_id(&current) != incoming
            || !symlink_metadata(&dir_path).is_ok_and(|meta| meta.is_dir() && stat_id(&meta) == dir)
        {
            return None;
        }

        let identity = |id, kind, links| {
            State::Present(Identity {
                id: Some(id),
                kind: Some(kind),
                links: Some(links),
            })
        };
        let empty = State::Absent;
        let before = identity(*old, FileKindWire::Regular, 1);
        let after = identity(incoming, FileKindWire::Regular, 1);
        let directory = identity(dir, FileKindWire::Directory, dir_links);
        let endpoint = |path: &Path, parent, before, after| Endpoint {
            path: wire_path::encode(path),
            parent: Some(parent),
            before,
            after,
        };
        let dir_ep = endpoint(&dir_path, dir_slot.parent, empty, directory);
        let birth_dst = endpoint(&dst, dir, empty, before);
        let birth_src = endpoint(&src, dir, empty, after);
        let mut observe = |start: Stamp, end: Stamp, op, flags, from, to| {
            *serial += 1;
            Box::new(Observation {
                tier: Tier::Lsm,
                instance,
                stream: 0,
                serial: *serial,
                pid: Some(start.pid),
                tid: Some(u64::from(start.tid)),
                call_id: None,
                clock: Clock::KernelMonotonic,
                begin_ns: Some(start.ts),
                end_ns: Some(end.ts),
                native_id: None,
                op,
                phase: Phase::Success,
                errno: None,
                flags,
                from,
                to,
                fields: 0,
            })
        };
        let mut facts = vec![
            Fact::Birth {
                obs: observe(
                    mkdir,
                    mkdir,
                    Operation::Mkdir,
                    0,
                    None,
                    Some(dir_ep.clone()),
                ),
            },
            Fact::Birth {
                obs: observe(
                    dest_create,
                    *old_open,
                    Operation::Create,
                    u64::from(*old_flags),
                    None,
                    Some(birth_dst.clone()),
                ),
            },
            Fact::Birth {
                obs: observe(
                    source_create,
                    *new_open,
                    Operation::Create,
                    u64::from(*new_flags),
                    None,
                    Some(birth_src.clone()),
                ),
            },
            Fact::Transfer {
                obs: observe(
                    renamed,
                    renamed,
                    Operation::Rename,
                    0,
                    Some(endpoint(&src, dir, after, empty)),
                    Some(endpoint(&dst, dir, before, after)),
                ),
            },
        ];
        for (ep, end) in [(dir_ep, directory), (birth_dst, after), (birth_src, empty)] {
            facts.push(Fact::Boundary {
                path: ep.path.clone(),
                parent: ep.parent,
                phase: BoundaryPhase::Start,
                state: empty,
                complete: true,
                hash: None,
            });
            facts.push(Fact::Boundary {
                path: ep.path,
                parent: ep.parent,
                phase: BoundaryPhase::End,
                state: end,
                complete: true,
                hash: None,
            });
        }
        Some(facts)
    }

    fn touches_parent(&self, slot: &Slot, src: &Path, dst: &Path) -> bool {
        slot.path(&self.parents)
            .is_some_and(|path| src.starts_with(&path) || dst.starts_with(&path))
    }

    fn stable_parent(&self, path: &Path, id: Id) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        self.parents.get(&id).is_some_and(|start| start == parent)
            && parent
                .ancestors()
                .take_while(|ancestor| self.start.contains_key(*ancestor))
                .all(|ancestor| {
                    symlink_metadata(ancestor).is_ok_and(|meta| {
                        meta.is_dir() && self.start[ancestor].id == Some(stat_id(&meta))
                    })
                })
    }
}

fn stat_id(meta: &Metadata) -> Id {
    Id {
        dev: meta.dev(),
        inode: meta.ino(),
    }
}

fn absent(path: &Path) -> bool {
    symlink_metadata(path).is_err_and(|err| err.raw_os_error() == Some(libc::ENOENT))
}

fn unlinked(fd: &OwnedFd, id: Id) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the descriptor is owned and the writable buffer has the correct layout.
    if unsafe { libc::fstat(fd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: fstat initialized the structure on success.
    let stat = unsafe { stat.assume_init() };
    stat.st_dev == id.dev && stat.st_ino == id.inode && stat.st_nlink == 0
}
