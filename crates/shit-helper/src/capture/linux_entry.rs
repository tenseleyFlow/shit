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

    pub(super) fn close(&self) -> Vec<Fact<String>> {
        if self.overflow || self.ready_ns.is_none() {
            return Vec::new();
        }
        let instance = u64::from(std::process::id());
        let mut serial = 0;
        self.records
            .iter()
            .filter_map(|(stamp, record)| {
                let Record::Rename { id, from, to } = record else {
                    return None;
                };
                self.removed_birth(*stamp, *id, from, to, instance, &mut serial)
            })
            .flatten()
            .collect()
    }

    fn removed_birth(
        &self,
        renamed: Stamp,
        id: Id,
        from: &Slot,
        to: &Slot,
        instance: u64,
        serial: &mut u64,
    ) -> Option<[Fact<String>; 7]> {
        let ready = self.ready_ns?;
        if id.inode == 0 || self.baseline_ids.contains(&id) || from == to {
            return None;
        }
        let src = from.path(&self.parents)?;
        let dst = to.path(&self.parents)?;
        if self.start.contains_key(&src) {
            return None;
        }
        let old = *self.start.get(&dst)?;
        let old_id = old.id?;
        let hash = *self.hashes.get(&old_id)?;
        if old.kind != Some(FileKindWire::Regular) || old.links != Some(1) {
            return None;
        }

        let mut create = None;
        let mut open = None;
        let mut unlink = None;
        for &(stamp, ref record) in &self.records {
            match record {
                Record::Intent { kind, .. } if *kind == Operation::Link => {
                    // This ring lacks the link's source identity.
                    return None;
                }
                Record::Intent { slot, kind, mode } if slot == from || slot == to => {
                    if slot != from
                        || *kind != Operation::Create
                        || mode & libc::S_IFMT != libc::S_IFREG
                        || create.replace(stamp).is_some()
                    {
                        return None;
                    }
                }
                Record::Open {
                    id: object,
                    parent,
                    links,
                    mode,
                    flags,
                } if *object == id
                    || (*parent == Some(from.parent) && mode & FMODE_CREATED != 0)
                    || *object == old_id =>
                {
                    if *object != id
                        || *parent != Some(from.parent)
                        || *links != 1
                        || mode & FMODE_CREATED == 0
                        || open.replace((stamp, *flags)).is_some()
                    {
                        return None;
                    }
                }
                Record::Rename {
                    id: object,
                    from: other_src,
                    to: other_dst,
                } if *object == id
                    || *object == old_id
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
                } if *object == id
                    || *object == old_id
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
        let create = create?;
        let (opened, flags) = open?;
        let unlink = unlink?;
        if [ready, create.ts, opened.ts, renamed.ts, unlink.ts]
            .windows(2)
            .any(|times| times[0] >= times[1])
            || [create, opened, unlink]
                .iter()
                .any(|s| s.pid == 0 || s.tid == 0 || s.pid != renamed.pid || s.tid != renamed.tid)
        {
            return None;
        }
        if !self.stable_parent(&src, from.parent)
            || !self.stable_parent(&dst, to.parent)
            || !absent(&src)
            || !absent(&dst)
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
        let displaced = State::Present(old);
        Some([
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
            Fact::Removal {
                obs: Box::new(observe(
                    unlink,
                    unlink,
                    Operation::Unlink,
                    0,
                    Some(to_ep(incoming, State::Absent)),
                    None,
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
                Some(hash),
            ),
            boundary(
                to_ep(State::Unknown, State::Unknown),
                BoundaryPhase::End,
                State::Absent,
                None,
            ),
        ])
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
