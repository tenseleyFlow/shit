// SPDX-License-Identifier: AGPL-3.0-or-later

//! Resolve the entries for which capture has recorded a successful birth.

use crate::events::{CaptureEvent, CaptureEventKind, EventId, EvidencePath, TreeOp};
use crate::{BlobHash, FileKind, InodeRef};
use shit_proto::FileKindWire;
use shit_proto::entry_evidence::{
    BoundaryPhase, Clock, Fact, Id, Identity, Operation, Phase, State, Tier,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

type EntryFact = Fact<EvidencePath>;

pub(crate) struct DisplacedRestore {
    pub(crate) from: PathBuf,
    pub(crate) to: PathBuf,
    pub(crate) source_parent: InodeRef,
    pub(crate) dest_parent: InodeRef,
}

#[derive(Default)]
pub(crate) struct KernelBirths {
    pub(crate) consumed: HashSet<EventId>,
    pub(crate) displaced: HashMap<EventId, DisplacedRestore>,
    pub(crate) unproved: HashMap<EventId, String>,
}

impl KernelBirths {
    pub(crate) fn resolve(events: &[&CaptureEvent]) -> Self {
        let facts: Vec<_> = events
            .iter()
            .filter_map(|event| match &event.kind {
                CaptureEventKind::EntryEvidence(fact) => Some(fact),
                _ => None,
            })
            .collect();
        let unlinks: HashMap<_, _> = events
            .iter()
            .filter_map(|event| match &event.kind {
                CaptureEventKind::TreeOp(TreeOp::Unlink {
                    path,
                    inode,
                    kind: FileKind::Regular,
                    ..
                }) if inode.inode != 0 => Some(((path.as_path(), *inode), event.id)),
                _ => None,
            })
            .collect();
        if unlinks.is_empty() {
            return Self::default();
        }
        let images: HashSet<_> = events
            .iter()
            .filter_map(|event| match &event.kind {
                CaptureEventKind::FilePreImage {
                    path,
                    inode,
                    source,
                    ..
                } if source.has_content() => Some((path.as_path(), *inode)),
                _ => None,
            })
            .collect();
        let successful_aliases: HashSet<_> = events
            .iter()
            .filter_map(|event| match &event.kind {
                CaptureEventKind::TreeOp(
                    TreeOp::Link { target, .. } | TreeOp::Symlink { path: target, .. },
                ) => Some(target.as_path()),
                _ => None,
            })
            .collect();
        let mut accepted = Self::default();
        for event in events {
            let CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode }) = &event.kind else {
                continue;
            };
            let Some(&unlink) = unlinks.get(&(to.as_path(), *inode)) else {
                continue;
            };
            if let Some((image, pair, consumed)) =
                removed_after_move(events, &facts, event.id, from, to, *inode)
            {
                accepted.displaced.insert(image, pair);
                accepted.consumed.extend(consumed);
            } else if !images.contains(&(from.as_path(), *inode))
                && !images.contains(&(to.as_path(), *inode))
                && !successful_aliases.contains(from.as_path())
            {
                accepted.unproved.insert(unlink, format!(
                    "{} moved to {} and was removed. Its creation and original bytes are unproved.",
                    from.display(),
                    to.display(),
                ));
            }
        }
        accepted
    }
}

fn removed_after_move(
    events: &[&CaptureEvent],
    facts: &[&EntryFact],
    rename_id: EventId,
    from: &Path,
    to: &Path,
    object: InodeRef,
) -> Option<(EventId, DisplacedRestore, Vec<EventId>)> {
    let fact = |op, path: &Path| {
        unique(
            facts
                .iter()
                .filter_map(|fact| match fact {
                    Fact::Birth { obs } if op == Operation::Create => {
                        obs.to.as_ref().map(|ep| (obs, ep))
                    }
                    Fact::Transfer { obs } if op == Operation::Rename => {
                        obs.from.as_ref().map(|ep| (obs, ep))
                    }
                    Fact::Removal { obs } if op == Operation::Unlink => {
                        obs.from.as_ref().map(|ep| (obs, ep))
                    }
                    _ => None,
                })
                .filter(|(_, ep)| ep.path.0 == path),
        )
    };
    let (birth, source_birth) = fact(Operation::Create, from)?;
    let (transfer, source_move) = fact(Operation::Rename, from)?;
    let (removal, dest_removal) = fact(Operation::Unlink, to)?;
    let dest_move = transfer.to.as_ref()?;
    if dest_move.path.0 != to || birth.from.is_some() || removal.to.is_some() {
        return None;
    }

    for (obs, op) in [
        (birth, Operation::Create),
        (transfer, Operation::Rename),
        (removal, Operation::Unlink),
    ] {
        if obs.tier != Tier::Lsm
            || obs.phase != Phase::Success
            || obs.op != op
            || obs.clock != Clock::KernelMonotonic
            || obs.errno.is_some_and(|errno| errno != 0)
            || obs.pid.unwrap_or(0) == 0
            || obs.pid != birth.pid
            || obs.tid.unwrap_or(0) == 0
            || obs.tid != birth.tid
            || obs.instance != birth.instance
            || obs.stream != birth.stream
            || obs.serial == 0
        {
            return None;
        }
    }
    let intent = birth.begin_ns?;
    let opened = birth.end_ns?;
    let renamed = transfer.begin_ns?;
    let removed = removal.begin_ns?;
    if intent == 0
        || !(intent < opened && opened < renamed && renamed < removed)
        || transfer.end_ns? < renamed
        || transfer.end_ns? >= removed
        || removal.end_ns? < removed
        || birth.serial == transfer.serial
        || birth.serial == removal.serial
        || transfer.serial == removal.serial
    {
        return None;
    }
    let incoming = State::Present(Identity {
        id: Some(Id {
            dev: object.dev,
            inode: object.inode,
        }),
        kind: Some(FileKindWire::Regular),
        links: Some(1),
    });
    let source_parent = source_birth.parent?;
    let dest_parent = dest_move.parent?;
    if source_parent.inode == 0
        || dest_parent.inode == 0
        || object.inode == 0
        || source_parent.dev != object.dev
        || dest_parent.dev != object.dev
        || source_birth.before != State::Absent
        || source_birth.after != incoming
        || source_move.parent != Some(source_parent)
        || source_move.before != incoming
        || source_move.after != State::Absent
        || dest_move.after != incoming
        || dest_removal.parent != Some(dest_parent)
        || dest_removal.before != incoming
        || dest_removal.after != State::Absent
    {
        return None;
    }
    let State::Present(Identity {
        id: Some(old),
        kind: Some(FileKindWire::Regular),
        links: Some(1),
    }) = dest_move.before
    else {
        return None;
    };
    let old = inode(old);
    if old == object || old.inode == 0 || old.dev != dest_parent.dev {
        return None;
    }

    let boundary = |path: &Path, phase, parent, state| {
        let &Fact::Boundary { parent: actual_parent, state: actual_state, complete, hash, .. } =
            unique(facts.iter().copied().filter(|fact|
                matches!(fact, Fact::Boundary { path: name, phase: at, .. } if name.0 == path && *at == phase)))?
        else {
            return None;
        };
        (complete && actual_parent == Some(parent) && actual_state == state).then_some(hash)
    };
    boundary(from, BoundaryPhase::Start, source_parent, State::Absent)?;
    boundary(from, BoundaryPhase::End, source_parent, State::Absent)?;
    let original_hash = boundary(to, BoundaryPhase::Start, dest_parent, dest_move.before)??;
    boundary(to, BoundaryPhase::End, dest_parent, State::Absent)?;

    let related_facts = facts
        .iter()
        .filter(|fact| match fact {
            Fact::Birth { obs } | Fact::Transfer { obs } | Fact::Removal { obs } => {
                [&obs.from, &obs.to].into_iter().flatten().any(|ep| {
                    ep.path.0 == from
                        || ep.path.0 == to
                        || ep.before.id().map(inode) == Some(object)
                        || ep.after.id().map(inode) == Some(object)
                })
            }
            Fact::Boundary { .. } => false,
        })
        .count();
    if related_facts != 3 {
        return None;
    }

    let mut source_create = None;
    let mut old_image = None;
    let mut old_unlink = None;
    let mut removed_unlink = None;
    let mut consumed = vec![rename_id];
    let touches = |path: &Path| path == from || path == to;
    let overlaps = |path: &Path| from.starts_with(path) || to.starts_with(path);
    for event in events {
        match &event.kind {
            CaptureEventKind::TreeOp(TreeOp::Create {
                inode, path, kind, ..
            }) if touches(path) => {
                if path != from
                    || *kind != FileKind::Regular
                    || (*inode != object && *inode != InodeRef::new(0, 0))
                    || source_create.replace(event.id).is_some()
                {
                    return None;
                }
            }
            CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode })
                if overlaps(from) || overlaps(to) || *inode == object || *inode == old =>
            {
                if event.id != rename_id {
                    return None;
                }
            }
            CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode, path, kind, ..
            }) if touches(path) || *inode == object || *inode == old => {
                if path != to || *kind != FileKind::Regular {
                    return None;
                }
                let slot = if *inode == old {
                    &mut old_unlink
                } else if *inode == object {
                    &mut removed_unlink
                } else {
                    return None;
                };
                if slot.replace(event.id).is_some() {
                    return None;
                }
            }
            CaptureEventKind::FilePreImage {
                inode,
                path,
                blob,
                source,
                meta,
                ..
            } if touches(path) || *inode == object || *inode == old => {
                if path != to
                    || *inode != old
                    || !source.has_content()
                    || FileKind::from_mode(meta.mode) != Some(FileKind::Regular)
                    || *blob != BlobHash::from_bytes(original_hash)
                    || old_image.replace(event.id).is_some()
                {
                    return None;
                }
            }
            CaptureEventKind::MetadataChange { path, .. }
            | CaptureEventKind::FileAppendPreStash { path, .. }
            | CaptureEventKind::TreeOp(
                TreeOp::Symlink { path, .. }
                | TreeOp::SymlinkRemoved { path, .. }
                | TreeOp::Link { target: path, .. },
            ) if overlaps(path) => return None,
            _ => {}
        }
    }
    consumed.extend([source_create?, old_unlink?, removed_unlink?]);
    Some((
        old_image?,
        DisplacedRestore {
            from: from.to_owned(),
            to: to.to_owned(),
            source_parent: inode(source_parent),
            dest_parent: inode(dest_parent),
        },
        consumed,
    ))
}

fn inode(id: Id) -> InodeRef {
    InodeRef::new(id.dev, id.inode)
}

fn unique<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let only = values.next()?;
    values.next().is_none().then_some(only)
}
