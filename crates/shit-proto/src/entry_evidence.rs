// SPDX-License-Identifier: AGPL-3.0-or-later

//! Command-local namespace evidence. Wire paths use `wire_path` encoding.

use crate::FileKindWire;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Id {
    pub dev: u64,
    pub inode: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: Option<Id>,
    pub kind: Option<FileKindWire>,
    pub links: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Unknown,
    Absent,
    Present(Identity),
}

impl State {
    pub fn id(self) -> Option<Id> {
        match self {
            Self::Present(identity) => identity.id,
            Self::Unknown | Self::Absent => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoundaryPhase {
    Start,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tier {
    Lsm,
    Fanotify,
    Kqueue,
    Fsevents,
    EndpointSecurity,
    Preload,
    Dyld,
    Redirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Clock {
    KernelMonotonic,
    HostMonotonic,
    Unknown,
}

/// Producer time around reading a pre-image from a single open file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageObservation {
    pub clock: Clock,
    pub begin_ns: u64,
    pub end_ns: u64,
    pub links: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    Open,
    Create,
    Mkdir,
    Link,
    Symlink,
    Mknod,
    Rename,
    Unlink,
    Rmdir,
    Write,
    Metadata,
    Append,
    Scan,
    Gap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Baseline,
    Before,
    Success,
    Failure,
    After,
    Diff,
    Hint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint<P> {
    pub path: P,
    pub parent: Option<Id>,
    pub before: State,
    pub after: State,
}

impl<P> Endpoint<P> {
    fn map_path<Q>(self, map: &mut impl FnMut(P) -> Q) -> Endpoint<Q> {
        Endpoint {
            path: map(self.path),
            parent: self.parent,
            before: self.before,
            after: self.after,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation<P> {
    pub tier: Tier,
    pub instance: u64,
    pub stream: u32,
    pub serial: u64,
    pub pid: Option<u32>,
    pub tid: Option<u64>,
    pub call_id: Option<u64>,
    pub clock: Clock,
    pub begin_ns: Option<u64>,
    pub end_ns: Option<u64>,
    pub native_id: Option<u64>,
    pub op: Operation,
    pub phase: Phase,
    pub errno: Option<i32>,
    pub flags: u64,
    pub from: Option<Endpoint<P>>,
    pub to: Option<Endpoint<P>>,
    pub fields: u32,
}

impl<P> Observation<P> {
    pub fn map_paths<Q>(self, mut map: impl FnMut(P) -> Q) -> Observation<Q> {
        Observation {
            tier: self.tier,
            instance: self.instance,
            stream: self.stream,
            serial: self.serial,
            pid: self.pid,
            tid: self.tid,
            call_id: self.call_id,
            clock: self.clock,
            begin_ns: self.begin_ns,
            end_ns: self.end_ns,
            native_id: self.native_id,
            op: self.op,
            phase: self.phase,
            errno: self.errno,
            flags: self.flags,
            from: self.from.map(|ep| ep.map_path(&mut map)),
            to: self.to.map(|ep| ep.map_path(&mut map)),
            fields: self.fields,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fact<P> {
    Birth {
        obs: Box<Observation<P>>,
    },
    Transfer {
        obs: Box<Observation<P>>,
    },
    Removal {
        obs: Box<Observation<P>>,
    },
    Boundary {
        path: P,
        parent: Option<Id>,
        phase: BoundaryPhase,
        state: State,
        complete: bool,
        hash: Option<[u8; 32]>,
    },
}

impl<P> Fact<P> {
    pub fn map_paths<Q>(self, mut map: impl FnMut(P) -> Q) -> Fact<Q> {
        match self {
            Self::Birth { obs } => Fact::Birth {
                obs: Box::new(obs.map_paths(map)),
            },
            Self::Transfer { obs } => Fact::Transfer {
                obs: Box::new(obs.map_paths(map)),
            },
            Self::Removal { obs } => Fact::Removal {
                obs: Box::new(obs.map_paths(map)),
            },
            Self::Boundary {
                path,
                parent,
                phase,
                state,
                complete,
                hash,
            } => Fact::Boundary {
                path: map(path),
                parent,
                phase,
                state,
                complete,
                hash,
            },
        }
    }

    /// Path and identity used by the journal index. A transfer names the
    /// incoming entry at the destination and retains both endpoints in its payload.
    pub fn principal(&self) -> Option<(&P, Option<Id>)> {
        match self {
            Self::Birth { obs } | Self::Transfer { obs } => {
                obs.to.as_ref().map(|ep| (&ep.path, ep.after.id()))
            }
            Self::Removal { obs } => obs.from.as_ref().map(|ep| (&ep.path, ep.before.id())),
            Self::Boundary { path, state, .. } => Some((path, state.id())),
        }
    }
}
