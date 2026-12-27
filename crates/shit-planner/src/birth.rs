// SPDX-License-Identifier: AGPL-3.0-or-later

//! Resolve the entries for which capture has recorded a successful birth.

use crate::events::{CaptureEvent, CaptureEventKind, EventId, EvidencePath, TreeOp};
use crate::inverse::{EntryBinding, EntryGuard};
use crate::{BlobHash, FileKind, InodeRef};
use shit_proto::FileKindWire;
use shit_proto::entry_evidence::{
    BoundaryPhase, Clock, Fact, Id, Identity, ImageObservation, Operation, Phase, State, Tier,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

type EntryFact = Fact<EvidencePath>;

pub(crate) fn fold_identical_births(events: &mut Vec<&CaptureEvent>) {
    let mut seen: HashMap<_, Vec<&Obs>> = HashMap::new();
    events.retain(|event| {
        let CaptureEventKind::EntryEvidence(Fact::Birth { obs }) = &event.kind else {
            return true;
        };
        let reports = seen
            .entry((obs.instance, obs.stream, obs.serial, obs.pid))
            .or_default();
        if reports.contains(&obs.as_ref()) {
            return false;
        }
        reports.push(obs);
        true
    });
}

pub(crate) fn proves_removed_transfer_parent(
    earlier: &[CaptureEvent],
    removal: &CaptureEvent,
    probe: &dyn crate::StateProbe,
) -> bool {
    let CaptureEventKind::TreeOp(TreeOp::Unlink {
        path,
        kind: FileKind::Directory,
        ..
    }) = &removal.kind
    else {
        return false;
    };
    if removal.partial
        || !earlier.iter().any(|row| {
            matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Rename { from, .. })
                if from != path && from.starts_with(path))
        })
    {
        return false;
    }
    let mut combined = earlier.to_vec();
    combined.push(removal.clone());
    let adjusted = crate::rename_calls::live_events(&combined);
    let mut events: Vec<_> = adjusted.iter().collect();
    fold_identical_births(&mut events);
    events.sort_by_key(|row| std::cmp::Reverse((row.ts, row.id)));
    LiveBirths::resolve(&events, probe)
        .removed_parents
        .contains(&removal.id)
}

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
        let mut image_generations = HashMap::new();
        for &(path, _) in &images {
            *image_generations.entry(path).or_insert(0) += 1;
        }
        let create_names: HashSet<_> = events
            .iter()
            .filter_map(|event| match &event.kind {
                CaptureEventKind::TreeOp(TreeOp::Create {
                    path,
                    kind: FileKind::Regular,
                    ..
                }) => Some(path.as_path()),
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
                continue;
            }
            if images.contains(&(to.as_path(), *inode)) {
                if create_names.contains(from.as_path())
                    && image_generations
                        .get(to.as_path())
                        .is_some_and(|count| *count > 1)
                {
                    accepted.unproved.insert(unlink, format!(
                        "{} has recovery images for different entries. Capture did not establish which image belongs to the original entry.",
                        to.display(),
                    ));
                }
            } else if !images.contains(&(from.as_path(), *inode))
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
                    || !source.has_content()
                    || FileKind::from_mode(meta.mode) != Some(FileKind::Regular)
                {
                    return None;
                }
                if *inode == old && *blob == BlobHash::from_bytes(original_hash) {
                    if old_image.replace(event.id).is_some() {
                        return None;
                    }
                } else if *inode == object && *source == crate::FilePreImageSource::Other {
                    consumed.push(event.id);
                } else {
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

type Obs = shit_proto::entry_evidence::Observation<EvidencePath>;
type Endpoint = shit_proto::entry_evidence::Endpoint<EvidencePath>;
type Rows<'a> = HashMap<&'a Path, Vec<&'a CaptureEvent>>;
type EntryObservation<'a> = (&'a Obs, &'a Endpoint);
type BirthIndex<'a> = HashMap<InodeRef, Vec<EntryObservation<'a>>>;
type EntrySlot<'a> = (Option<Id>, Option<&'a std::ffi::OsStr>);
type ImageIndex = HashMap<EventId, Option<ImageObservation>>;
type MoveIndex<'a> =
    HashMap<(&'a Path, &'a Path, InodeRef), Vec<(&'a Obs, &'a Endpoint, &'a Endpoint)>>;

pub(crate) struct LiveTransfer {
    pub source_guard: Option<EntryGuard>,
    pub to: PathBuf,
    pub to_parent: InodeRef,
    pub object: InodeRef,
    pub restore: Option<EventId>,
    pub earlier_sources: Vec<(PathBuf, InodeRef)>,
    pub aliases: Vec<EntryGuard>,
}

#[derive(Default)]
pub(crate) struct LiveBirths {
    pub creates: HashMap<EventId, InodeRef>,
    pub consumed: HashSet<EventId>,
    pub transfers: Vec<LiveTransfer>,
    removed_parents: HashSet<EventId>,
    pub replaced_births: Vec<(EventId, InodeRef, InodeRef)>,
    pub refused: HashMap<EventId, String>,
    pub reopened_directories: HashSet<PathBuf>,
    pub unbound_alias_removals: HashMap<EventId, String>,
}

impl LiveBirths {
    pub(crate) fn resolve(events: &[&CaptureEvent], probe: &dyn crate::StateProbe) -> Self {
        let mut births = BirthIndex::new();
        let mut birth_paths: HashMap<&Path, Vec<EntryObservation<'_>>> = HashMap::new();
        let mut birth_slots: HashMap<EntrySlot<'_>, Vec<EntryObservation<'_>>> = HashMap::new();
        let mut departures: HashMap<EntrySlot<'_>, Vec<EntryObservation<'_>>> = HashMap::new();
        let mut moves = MoveIndex::new();
        let mut images = ImageIndex::new();
        let mut boundaries: HashMap<&Path, Vec<_>> = HashMap::new();
        let mut calls: HashMap<EventId, (u32, u64)> = HashMap::new();
        let mut rows = Rows::new();
        let mut create_names: HashMap<&std::ffi::OsStr, Vec<&CaptureEvent>> = HashMap::new();

        for &event in events {
            match &event.kind {
                CaptureEventKind::EntryEvidence(Fact::Birth { obs }) => {
                    if let Some(to) = &obs.to {
                        birth_paths.entry(&to.path.0).or_default().push((obs, to));
                        birth_slots.entry(slot(to)).or_default().push((obs, to));
                        if let Some(object) = valid_birth(obs, to) {
                            births.entry(object).or_default().push((obs, to));
                        }
                    }
                }
                CaptureEventKind::EntryEvidence(Fact::Transfer { obs }) => {
                    if valid_observation(obs)
                        && obs.op == Operation::Rename
                        && let (Some(from), Some(to)) = (&obs.from, &obs.to)
                        && let Some(object) = present(from.before)
                        && present(to.after) == Some(object)
                        && from.after == State::Absent
                    {
                        departures.entry(slot(from)).or_default().push((obs, from));
                        moves
                            .entry((&from.path.0, &to.path.0, object.0))
                            .or_default()
                            .push((obs.as_ref(), from, to));
                    }
                }
                CaptureEventKind::EntryEvidence(Fact::Removal { obs }) => {
                    if valid_observation(obs)
                        && matches!(obs.op, Operation::Unlink | Operation::Rmdir)
                        && let Some(from) = &obs.from
                        && from.after == State::Absent
                        && obs.to.is_none()
                    {
                        departures.entry(slot(from)).or_default().push((obs, from));
                    }
                }
                CaptureEventKind::EntryEvidence(fact @ Fact::Boundary { path, .. }) => {
                    boundaries.entry(&path.0).or_default().push(fact);
                }
                CaptureEventKind::RenameCall {
                    pid,
                    call_id,
                    events,
                } => {
                    for id in events {
                        calls.insert(*id, (*pid, *call_id));
                    }
                }
                CaptureEventKind::FilePreImageObservation { image, observed } => {
                    images
                        .entry(*image)
                        .and_modify(|entry| *entry = None)
                        .or_insert(Some(*observed));
                }
                CaptureEventKind::TreeOp(TreeOp::Create { path, .. }) => {
                    rows.entry(path).or_default().push(event);
                    if let Some(name) = path.file_name() {
                        create_names.entry(name).or_default().push(event);
                    }
                }
                CaptureEventKind::TreeOp(TreeOp::Rename { from, to, .. }) => {
                    rows.entry(from).or_default().push(event);
                    rows.entry(to).or_default().push(event);
                }
                CaptureEventKind::FilePreImage { path, .. }
                | CaptureEventKind::FileAppendPreStash { path, .. }
                | CaptureEventKind::MetadataChange { path, .. }
                | CaptureEventKind::TreeOp(
                    TreeOp::Unlink { path, .. }
                    | TreeOp::Symlink { path, .. }
                    | TreeOp::SymlinkRemoved { path, .. }
                    | TreeOp::Link { target: path, .. },
                ) => {
                    rows.entry(path).or_default().push(event);
                }
                _ => {}
            }
        }

        let mut out = Self::default();
        for (&path, entries) in &rows {
            if let Some(births) = birth_paths.get(path)
                && entries.iter().any(|row| is_directory_removal(row))
            {
                for &(obs, to) in births {
                    if let Some(object) = valid_birth(obs, to)
                        && let Some(creates) = creation_rows(&rows, path, object, obs.op, obs.tier)
                        && let Some(create) = entries.iter().find(|row| row.id == creates[0])
                        && entries.iter().any(|row| {
                            is_directory_removal(row) && (row.ts, row.id) < (create.ts, create.id)
                        })
                    {
                        out.reopened_directories.insert(path.to_owned());
                    }
                }
            }
            for row in entries {
                let CaptureEventKind::FilePreImage {
                    source: crate::FilePreImageSource::ShimPreMutation,
                    inode: original,
                    ..
                } = row.kind
                else {
                    continue;
                };
                if images
                    .get(&row.id)
                    .and_then(|image| *image)
                    .is_none_or(|image| image.links <= 1)
                {
                    continue;
                }
                let removal = unique(entries.iter().filter(|later| {
                    (later.ts, later.id) > (row.ts, row.id)
                        && matches!(later.kind, CaptureEventKind::TreeOp(TreeOp::Unlink {
                            inode, kind: FileKind::Regular, ..
                        }) if inode.inode == 0 || inode == original)
                }));
                if let Some(removal) = removal
                    && path.ancestors().skip(1).any(|dir| {
                        rows.get(dir).into_iter().flatten().any(|row| {
                            is_directory_removal(row) && (row.ts, row.id) > (removal.ts, removal.id)
                        })
                    })
                {
                    out.unbound_alias_removals.insert(removal.id, format!(
                        "{} was removed while linked to another name. Capture did not establish where to restore its hard link.", path.display()
                    ));
                }
            }
        }
        let mut ambiguous = HashSet::new();
        let mut proved_recreations = HashSet::new();
        let mut repeated_directories = HashSet::new();
        let mut recreated = HashMap::new();
        for (&path, evidence) in &mut birth_paths {
            evidence.sort_unstable_by_key(|(obs, _)| obs.begin_ns);
            if evidence.len() > 1
                && let Some(recovery) = rows.get(path).and_then(|entries| {
                    recreated_file(evidence, entries, &departures, &images, probe)
                })
            {
                recreated.insert(path, recovery);
            }
        }
        for at_slot in birth_paths.values_mut().chain(birth_slots.values_mut()) {
            at_slot.sort_unstable_by_key(|(obs, _)| obs.begin_ns);
            if at_slot.windows(2).any(|pair| {
                pair[0].0.op == Operation::Mkdir
                    && pair[1].0.op == Operation::Mkdir
                    && slot(pair[0].1) == slot(pair[1].1)
                    && pair[0].1.after != pair[1].1.after
            }) {
                repeated_directories
                    .extend(at_slot.iter().map(|(_, entry)| entry.path.0.as_path()));
            }
            if at_slot
                .iter()
                .any(|(obs, to)| valid_birth(obs, to).is_none())
                || at_slot.windows(2).any(|pair| {
                    let (first, old) = pair[0];
                    let (next, new) = pair[1];
                    let departure = departure_between(&departures, pair[0], next);
                    !ordered_before(first, next)
                        || !(recreated.contains_key(old.path.0.as_path()) && old.path == new.path
                            || departure.is_some_and(|obs| obs.op == Operation::Rename)
                            || directory_replaced_by_file(pair[0], pair[1], &rows)
                            || recycled_parent(pair[0], pair[1], &rows, probe))
                })
            {
                ambiguous.extend(at_slot.iter().map(|(_, entry)| entry.path.0.as_path()));
            }
        }
        ambiguous.extend(repeated_directories.iter().copied());
        let mut exclusive_births_without_create = BirthIndex::new();
        for (&object, evidence) in &births {
            for &(obs, to) in evidence {
                if !recreated.contains_key(to.path.0.as_path())
                    && creation_rows(&rows, &to.path.0, object, obs.op, obs.tier).is_none()
                {
                    let path = to.path.0.as_path();
                    if !ambiguous.contains(path)
                        && freebsd_exclusive_birth(obs)
                        && rows.get(path).is_none_or(|entries| {
                            !entries.iter().any(|row| {
                                matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Create { .. }))
                            })
                        })
                    {
                        // Keep this only for the kqueue transfer join. R11c
                        // can make a proven birth stand on its own generally.
                        exclusive_births_without_create
                            .entry(object)
                            .or_default()
                            .push((obs, to));
                    }
                    ambiguous.insert(&to.path.0);
                }
            }
        }
        for (&path, (create, parent, consumed)) in &recreated {
            if !ambiguous.contains(path) {
                out.creates.insert(*create, *parent);
                out.consumed.extend(consumed);
            }
        }
        births.retain(|_, evidence| {
            evidence.retain(|(_, to)| {
                let path = to.path.0.as_path();
                !ambiguous.contains(path) && !recreated.contains_key(path)
            });
            !evidence.is_empty()
        });
        for (&object, evidence) in &births {
            for &(obs, to) in evidence {
                let Some(parent) = to.parent.map(inode) else {
                    continue;
                };
                if let Some(creates) = creation_rows(&rows, &to.path.0, object, obs.op, obs.tier) {
                    out.creates.insert(creates[0], parent);
                    out.consumed.extend(creates.iter().copied().skip(1));
                    if obs.tier == Tier::Lsm || obs.op != Operation::Create {
                        continue;
                    }
                    let path = &to.path.0;
                    let entries = &rows[path.as_path()];
                    let local_entry = entries.iter().all(|row| {
                        creates.contains(&row.id)
                            || matches!(
                                row.kind,
                                CaptureEventKind::FilePreImage { .. }
                                    | CaptureEventKind::MetadataChange { .. }
                            )
                    });
                    let bound = || {
                        probe.checked_captured_inode(path).ok().flatten() == Some(object)
                            && probe.checked_parent_identity(path).ok().flatten() == Some(parent)
                    };
                    let kqueue_images = entries.iter().filter_map(|row| match row.kind {
                        CaptureEventKind::FilePreImage {
                            inode,
                            source: crate::FilePreImageSource::KqueuePostWrite { parent },
                            ..
                        } => Some((inode, parent, row.partial)),
                        _ => None,
                    });
                    // R11c can replace this narrow FreeBSD pair with the general join.
                    // The shim proves the birth. A kqueue write snapshot is incidental
                    // only for the same surviving entry with no other recorded lifetime.
                    let paired_kqueue = obs.tier == Tier::Preload
                        && obs.clock == Clock::HostMonotonic
                        && kqueue_images.clone().next().is_some();
                    if paired_kqueue
                        && (!local_entry
                            || evidence.len() != 1
                            || birth_paths[path.as_path()].len() != 1
                            || departures.contains_key(&slot(to))
                            || !matches!(to.after, State::Present(Identity { links: Some(1), .. }))
                            || !kqueue_images
                                .clone()
                                .all(|(inode, observed_parent, partial)| {
                                    !partial && inode == object && observed_parent == Some(parent)
                                })
                            || !bound())
                    {
                        out.creates.remove(&creates[0]);
                        out.refused.insert(creates[0], format!(
                            "Cannot undo creation of {}. The kqueue snapshot and shim birth do not establish the same surviving file lifetime.",
                            path.display(),
                        ));
                        continue;
                    }
                    if local_entry && (paired_kqueue || bound()) {
                        let local_images: Vec<_> = entries
                            .iter()
                            .copied()
                            .filter(|row| {
                                !creates.contains(&row.id)
                                    && !earlier_parent_walk(row, &moves, &calls, obs, to)
                            })
                            .collect();
                        let mut remaining = local_images
                                .iter()
                                .copied()
                                .filter(|row| {
                                    !(birth_intermediate(row, object, &images, obs, None)
                                        || paired_kqueue && matches!(row.kind,
                                            CaptureEventKind::FilePreImage { source: crate::FilePreImageSource::KqueuePostWrite { .. }, inode, .. }
                                            | CaptureEventKind::MetadataChange { inode, .. } if inode == object))
                                });
                        if let Some(image) = remaining.next() {
                            if remaining.next().is_none() && older_image(image, &images, obs) {
                                out.replaced_births.push((image.id, parent, object));
                                out.consumed.insert(creates[0]);
                            } else {
                                out.refused.insert(creates[0], format!(
                                        "Cannot undo creation of {}. Capture did not establish which file lifetime the recovery images belong to.",
                                        to.path.0.display(),
                                    ));
                            }
                        }
                        out.consumed
                            .extend(local_images.into_iter().map(|row| row.id));
                    }
                }
            }
        }

        for (&path, dest_rows) in &rows {
            if let Some((transfer, mut consumed)) =
                consecutive_replacements(path, dest_rows, &rows, &births, &moves, &calls, &images)
            {
                consumed.extend(ancestor_diff_creates(path, &rows, probe, &out.creates));
                out.transfers.push(transfer);
                out.consumed.extend(consumed);
            }
        }

        for &event in events {
            if out.consumed.contains(&event.id) {
                continue;
            }
            let CaptureEventKind::TreeOp(TreeOp::Rename {
                from,
                to,
                inode: object,
            }) = &event.kind
            else {
                continue;
            };
            let has_local_create = from.file_name().and_then(|name| create_names.get(name))
                .is_some_and(|names| names.iter().any(|create| {
                    matches!(&create.kind, CaptureEventKind::TreeOp(TreeOp::Create { path, kind: FileKind::Regular, inode, .. })
                        if (inode.inode == 0 || inode == object || object.inode == 0)
                            && (path == from || same_parent(path, from, probe)))
                }));
            let without_create =
                exclusive_births_without_create
                    .get(object)
                    .and_then(|candidates| {
                        unique(
                            candidates
                                .iter()
                                .copied()
                                .filter(|(_, endpoint)| endpoint.path.0 == *from),
                        )
                    });
            if !has_local_create && !births.contains_key(object) && without_create.is_none() {
                // The shim journals its rename before the syscall. A kernel
                // unlink of the displaced destination can follow that row,
                // while still belonging to the destination's old inode. The
                // legacy replay puts its image on the incoming entry and can
                // move those bytes to the source before it detects a conflict.
                if moves
                    .get(&(from.as_path(), to.as_path(), *object))
                    .is_some_and(|observations| {
                        observations.iter().any(|&(obs, _, dst)| {
                            obs.tier == Tier::Preload
                                && obs.pid.zip(obs.call_id).is_some_and(|call| {
                                    calls.get(&event.id) == Some(&call)
                                })
                                && present(dst.before).is_some_and(|(old, kind)| {
                                    old != *object
                                        && kind == FileKindWire::Regular
                                        && rows[to.as_path()].iter().any(|row| {
                                            (row.ts, row.id) > (event.ts, event.id)
                                                && matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Unlink {
                                                    inode, kind: FileKind::Regular, ..
                                                }) if *inode == old)
                                        })
                                })
                        })
                    })
                {
                    out.refused.insert(event.id, format!(
                        "Cannot undo the move from {} to {}. The kernel unlink belongs to the displaced destination, and the captured move does not establish a birth for the incoming entry.",
                        from.display(), to.display(),
                    ));
                }
                continue;
            }
            let mut removed_parents = Vec::new();
            let mut replacement_history = Vec::new();
            let move_result = (|| {
                let [(obs, src, dst)] = moves
                    .get(&(from.as_path(), to.as_path(), *object))?
                    .as_slice()
                else {
                    return None;
                };
                if let Some(call_id) = obs.call_id
                    && calls.get(&event.id) != Some(&(obs.pid?, call_id))
                {
                    return None;
                }
                if calls.contains_key(&event.id) && obs.call_id.is_none() {
                    return None;
                }
                let closed = removed_source_parents(src, obs, event, &births, &rows)?;
                let missing_parent = if closed.is_empty() {
                    crate::probe::missing_ancestor(probe, from.parent()?)
                } else {
                    None
                };
                let source_guard = if let Some(gone) = closed.last() {
                    let other_children = rows.keys().any(|&path| {
                        path != from
                            && path.starts_with(gone.path)
                            && !closed.iter().any(|dir| dir.path == path)
                    });
                    // Staging other child inverses needs the original empty
                    // slot. For a split transfer, protect the later occupant
                    // and require the current grandparent to exist.
                    let split = gone.removal.command != event.command;
                    let guard = (other_children || split).then(|| EntryGuard {
                        path: gone.path.to_owned(),
                        parent: if split {
                            probe
                                .checked_parent_identity(gone.path)
                                .ok()
                                .flatten()
                                .unwrap_or(gone.parent)
                        } else {
                            gone.parent
                        },
                        expected: EntryBinding::Absent,
                    });
                    if !other_children {
                        removed_parents
                            .extend(closed.iter().map(|dir| (dir.creates.clone(), dir.removal)));
                    }
                    guard
                } else if let Some((path, parent)) = missing_parent {
                    // The transfer's inverse leaves the source empty. If its
                    // directory is gone, protect that empty slot instead.
                    Some(EntryGuard {
                        path: path.to_owned(),
                        parent,
                        expected: EntryBinding::Absent,
                    })
                } else {
                    Some(EntryGuard {
                        path: src.path.0.clone(),
                        parent: inode(src.parent?),
                        expected: EntryBinding::Absent,
                    })
                };
                let recorded_create = births
                    .get(object)
                    .and_then(|candidates| birth_at_slot(candidates, src));
                let (birth, born) = recorded_create.or_else(|| {
                    without_create.filter(|(_, endpoint)| slot(endpoint) == slot(src))
                })?;
                if !ordered_before(birth, obs)
                    || closed.iter().any(|dir| !ordered_before(dir.birth, birth))
                    || present(src.before) != present(born.after)
                    || present(src.before)?.1 != FileKindWire::Regular
                    || (obs.tier != Tier::Preload && src.before != born.after)
                {
                    return None;
                }
                let destination_rows = rows.get(to.as_path())?;
                let to_parent = inode(dst.parent?);
                let kqueue = if obs.tier == Tier::Preload
                    && obs.clock == Clock::HostMonotonic
                    && destination_rows.iter().any(|row| {
                        matches!(
                            row.kind,
                            CaptureEventKind::FilePreImage {
                                source: crate::FilePreImageSource::KqueueDeleteBaseline { .. },
                                ..
                            }
                        )
                    }) {
                    // R11c can replace this FreeBSD-specific join. The shim
                    // proves both the birth and the transfer. Kqueue rows are
                    // supplemental only while those two slots still agree.
                    if !freebsd_exclusive_birth(birth)
                        || src.before != born.after
                        || birth_paths[from.as_path()].len() != 1
                        || birth_paths.contains_key(to.as_path())
                        || departures.get(&slot(src))?.len() != 1
                        || departures.contains_key(&slot(dst))
                        || probe.checked_stat(from).ok()?.is_some()
                        || probe.checked_parent_identity(from).ok()?? != inode(src.parent?)
                        || probe.checked_captured_inode(to).ok()?? != *object
                        || probe.checked_parent_identity(to).ok()?? != to_parent
                        || !unique(destination_rows.iter().filter(|row| {
                            matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Create { .. }))
                        }))
                        .is_some_and(|row| {
                            !row.partial
                                && matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Create {
                                inode, kind: FileKind::Regular, ..
                            }) if inode == *object)
                        })
                    {
                        return None;
                    }
                    Some(kqueue_displaced_image(
                        destination_rows,
                        dst,
                        obs,
                        &calls,
                        &images,
                    )?)
                } else {
                    None
                };
                let mut consumed = if recorded_create.is_some() {
                    creation_rows(&rows, &born.path.0, *object, Operation::Create, obs.tier)?
                } else if kqueue.is_some() {
                    Vec::new()
                } else {
                    return None;
                };
                let (aliases, alias_rows) = transfer_aliases(
                    src,
                    born,
                    consumed.first().copied().unwrap_or(event.id),
                    event,
                    events,
                    &rows,
                    probe,
                    missing_parent.map(|(dir, _)| dir),
                )?;
                consumed.extend(alias_rows);
                consumed.push(event.id);
                let mut twin = None;
                for &row in rows.get(from.as_path())? {
                    if consumed.contains(&row.id) {
                        continue;
                    }
                    if earlier_parent_walk(row, &moves, &calls, birth, src) {
                        continue;
                    }
                    if birth_intermediate(row, *object, &images, birth, Some(obs))
                        || (kqueue.is_some()
                            && kqueue_born_auxiliary(row, *object, inode(src.parent?)))
                        || (obs.tier == Tier::Dyld
                            && obs.call_id.is_some()
                            && !calls.contains_key(&row.id)
                            && matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Rename {
                                from: origin, to: target, inode,
                            }) if origin == from && target == to && inode == object)
                            && twin.replace(row.id).is_none())
                    {
                        consumed.push(row.id);
                    } else {
                        return None;
                    }
                }

                let mut restore = None;
                let parent_born = births.get(&to_parent).is_some_and(|entries| {
                    unique(entries.iter().filter(|(mkdir, ep)| {
                        mkdir.op == Operation::Mkdir
                            && earlier(mkdir, birth)
                            && Some(ep.path.0.as_path()) == to.parent()
                            && (obs.tier != Tier::Lsm
                                || closed_slot(&boundaries, ep, State::Absent, ep.after).is_some())
                    }))
                    .is_some()
                });
                let start_hash = if obs.tier == Tier::Lsm {
                    closed_slot(&boundaries, src, State::Absent, State::Absent)?;
                    let start_state = if parent_born {
                        State::Absent
                    } else {
                        dst.before
                    };
                    closed_slot(&boundaries, dst, start_state, dst.after)?
                } else {
                    None
                };

                let mut victim = None;
                let mut victim_birth = None;
                // A live file may have been modified after the transfer.
                // Such a mutation needs its own inverse before we consume it.
                if let State::Present(captured) = dst.before {
                    let (old, kind) = present(dst.before)?;
                    if old == *object || kind != FileKindWire::Regular || captured.links != Some(1)
                    {
                        return None;
                    }
                    victim = Some(old);
                    let destination_history = if obs.tier == Tier::Preload {
                        birth_paths.get(to.as_path()).and_then(|births| {
                            preexisting_replacement_history(
                                births,
                                rows.get(to.as_path())?,
                                event,
                                obs,
                                dst,
                                &departures,
                                &images,
                            )
                        })
                    } else {
                        None
                    };
                    let prior_birth = births
                        .get(&old)
                        .and_then(|matches| birth_at_slot(matches, dst))
                        .filter(|(previous, _)| earlier(previous, obs));
                    let earlier_victim = prior_birth.is_some();
                    if let Some((baseline, shim_image)) = kqueue {
                        restore = Some(baseline);
                        consumed.extend([baseline, shim_image]);
                    } else if let Some((original, history)) = destination_history {
                        restore = Some(original);
                        consumed.extend(history.iter().copied());
                        replacement_history = history;
                    } else if let Some((proof, entry)) = prior_birth.filter(|_| parent_born) {
                        victim_birth = Some(proof);
                        consumed.extend(creation_rows(
                            &rows,
                            &entry.path.0,
                            old,
                            Operation::Create,
                            obs.tier,
                        )?);
                    } else if earlier_victim {
                        return None;
                    } else {
                        let candidates: Vec<_> = rows.get(to.as_path())?.iter().copied().filter(|row| {
                            matches!(&row.kind, CaptureEventKind::FilePreImage { source, inode, blob, .. }
                                if source.has_content() && *source != crate::FilePreImageSource::ShimRenameSubtree
                                    && *inode == old && (obs.tier != Tier::Lsm
                                        || start_hash.is_some_and(|hash| *blob == BlobHash::from_bytes(hash))))
                        }).collect();
                        let image = match candidates.as_slice() {
                            [image] => *image,
                            [_, _, ..] if obs.tier == Tier::Preload => {
                                // A file can be edited before the replacing rename
                                // takes its own image of the same displaced entry.
                                // Preserve the earliest timed image in that lifetime.
                                let mut timed: Vec<_> = candidates
                                    .iter()
                                    .copied()
                                    .map(|row| {
                                        let time = image_time(row, &images, obs)?;
                                        (time.links == 1 && time.end_ns < obs.begin_ns?)
                                            .then_some((time.begin_ns, row))
                                    })
                                    .collect::<Option<_>>()?;
                                timed.sort_unstable_by_key(|(begin, _)| *begin);
                                if timed[0].0 == timed[1].0 {
                                    return None;
                                }
                                timed[0].1
                            }
                            _ => return None,
                        };
                        restore = Some(image.id);
                        consumed.extend(candidates.iter().map(|row| row.id));
                        // A raw Create of a directory carrying the owed entry
                        // supplies no authority to remove that directory.
                        consumed.extend(ancestor_diff_creates(to, &rows, probe, &out.creates));
                    }
                } else if dst.before != State::Absent {
                    return None;
                } else {
                    restore = unique(
                        rows.get(to.as_path())?
                            .iter()
                            .filter(|row| older_image(row, &images, birth)),
                    )
                    .map(|image| image.id);
                    consumed.extend(restore);
                }
                let mut kqueue_create = false;
                for &row in destination_rows {
                    if consumed.contains(&row.id) {
                        continue;
                    }
                    match &row.kind {
                        // An earlier walk belongs to the directory moved away.
                        CaptureEventKind::FilePreImage {
                            source: crate::FilePreImageSource::ShimRenameSubtree,
                            ..
                        } => {}
                        CaptureEventKind::FilePreImage { source, inode, .. }
                            if restore.is_none()
                                && source.has_content()
                                && Some(*inode) == victim
                                && victim_birth.is_some_and(|proof| {
                                    birth_intermediate(row, *inode, &images, proof, Some(obs))
                                    // The kernel proof closes both slots and proves the
                                    // parent was born before either file occupied it.
                                    || (obs.tier == Tier::Lsm && *source == crate::FilePreImageSource::Other)
                                }) =>
                        {
                            consumed.push(row.id);
                        }
                        _ if birth_intermediate(row, *object, &images, obs, None) => consumed.push(row.id),
                        CaptureEventKind::TreeOp(TreeOp::Unlink {
                            inode,
                            kind: FileKind::Regular,
                            ..
                        }) if Some(*inode) == victim => consumed.push(row.id),
                        CaptureEventKind::TreeOp(TreeOp::Create {
                            inode,
                            kind: FileKind::Regular,
                            ..
                        }) if restore.is_some() && Some(*inode) == victim => consumed.push(row.id),
                        CaptureEventKind::TreeOp(TreeOp::Create { inode, kind: FileKind::Regular, .. })
                            if kqueue.is_some() && *inode == *object && !row.partial && !kqueue_create =>
                        {
                            kqueue_create = true;
                            consumed.push(row.id);
                        }
                        _ => return None,
                    }
                }
                Some((
                    LiveTransfer {
                        source_guard,
                        to: to.clone(),
                        to_parent,
                        object: *object,
                        restore,
                        earlier_sources: Vec::new(),
                        aliases,
                    },
                    consumed,
                ))
            })();

            let paired_removal = removed_parents
                .iter()
                .any(|(_, removal)| removal.command != event.command);
            for (creates, removal) in removed_parents {
                if removal.command != event.command || move_result.is_some() {
                    out.removed_parents.insert(removal.id);
                    out.consumed.extend(creates);
                    out.consumed.insert(removal.id);
                }
            }
            if let Some((transfer, consumed)) = move_result {
                out.transfers.push(transfer);
                out.consumed.extend(consumed);
                proved_recreations.extend(replacement_history);
            } else if paired_removal
                || (probe.stat(from).is_none()
                    && probe.stat(to).is_some()
                    && !known_original_source(events, from, *object))
            {
                out.refused.insert(event.id, format!(
                    "Cannot undo the move from {} to {}. Capture did not establish whether the source was created by the command.",
                    from.display(), to.display(),
                ));
            }
        }
        out.refused.retain(|event, _| !out.consumed.contains(event));
        for (&path, entries) in &rows {
            let [event] = entries.as_slice() else {
                continue;
            };
            if matches!(event.kind, CaptureEventKind::TreeOp(TreeOp::Create { inode, kind: FileKind::Regular, .. }) if inode.inode == 0)
                && !out.consumed.contains(&event.id)
                && let Some(parent) = path.parent()
                && let Some(at_parent) = rows.get(parent)
                && at_parent.iter().any(|event| {
                    matches!(&event.kind, CaptureEventKind::TreeOp(TreeOp::Create { inode, path, kind: FileKind::Directory, .. })
                        if path == parent && inode.inode != 0 && probe.stat(parent).is_some_and(|stat| stat.inode == *inode))
                })
                && at_parent.iter().any(|event| {
                    matches!(&event.kind, CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode })
                        if from == parent && inode.inode != 0 && probe.stat(to).is_some_and(|stat| stat.inode == *inode))
                })
                && probe.stat(path).is_none()
            {
                out.refused.insert(event.id, format!(
                    "{} disappeared from a reused directory name. Capture did not identify the created entry or record where it went.",
                    path.display(),
                ));
            }
        }
        for path in ambiguous {
            for event in rows.get(path).into_iter().flatten() {
                if matches!(event.kind, CaptureEventKind::TreeOp(TreeOp::Create { .. }))
                    && !proved_recreations.contains(&event.id)
                {
                    out.consumed.remove(&event.id);
                    let problem = if repeated_directories.contains(path) {
                        "Capture records multiple directory lifetimes at this name."
                    } else {
                        "Its creation records are duplicated or disagree with the recorded entry."
                    };
                    out.refused.insert(
                        event.id,
                        format!("Cannot undo creation of {}. {problem}", path.display()),
                    );
                }
            }
        }
        for &event in events {
            if !event.partial
                && !out.consumed.contains(&event.id)
                && let CaptureEventKind::FilePreImage {
                    path,
                    inode,
                    source,
                    meta,
                    ..
                } = &event.kind
                && source.has_content()
                && !matches!(
                    source,
                    crate::FilePreImageSource::BaselineCachePromote
                        | crate::FilePreImageSource::KqueueDeleteBaseline { .. }
                )
                && FileKind::from_mode(meta.mode) == Some(FileKind::Regular)
                && !births.get(inode).is_some_and(|observations| {
                    observations.iter().any(|(_, entry)| &entry.path.0 == path)
                })
                && let Some(parent) = path.parent()
                && rows.get(parent).is_some_and(|entries| {
                    entries.iter().any(|create| mkdir_before_image(create, event, &births))
                })
                && !path.ancestors().any(|slot| {
                    rows.get(slot).into_iter().flatten().any(|row| {
                        row.command == event.command
                            && (row.ts, row.id) < (event.ts, event.id)
                            && matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Rename { from, to, .. })
                                if to == slot && !from.starts_with(parent))
                    })
                })
            {
                out.refused.entry(event.id).or_insert_with(|| {
                    format!(
                        "{} was imaged under {} after this command created that directory. Capture did not establish where the file existed before the command.",
                        path.display(),
                        parent.display(),
                    )
                });
            }
        }
        out
    }
}

fn mkdir_before_image(
    create: &CaptureEvent,
    image: &CaptureEvent,
    births: &BirthIndex<'_>,
) -> bool {
    let CaptureEventKind::TreeOp(TreeOp::Create {
        path,
        inode,
        kind: FileKind::Directory,
        mode,
    }) = &create.kind
    else {
        return false;
    };
    if create.partial
        || create.command != image.command
        || (create.ts, create.id) >= (image.ts, image.id)
    {
        return false;
    }
    // The legacy LSM mkdir row carries the syscall's permission bits
    // and a post-mkdir inode. A directory scan carries its stat mode
    // or zero if the mode was unavailable. A typed mkdir receipt can
    // establish creation even when there are no permission bits.
    (inode.inode != 0 && *mode != 0 && mode & !0o7777 == 0)
        || births.get(inode).is_some_and(|observations| {
            observations
                .iter()
                .any(|(obs, entry)| obs.op == Operation::Mkdir && &entry.path.0 == path)
        })
}

fn is_directory_removal(event: &CaptureEvent) -> bool {
    matches!(event.kind, CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode, kind: FileKind::Directory, mode, ..
    }) if inode.inode != 0 && FileKind::from_mode(mode) == Some(FileKind::Directory))
}

struct RemovedSourceParent<'a> {
    birth: &'a Obs,
    path: &'a Path,
    parent: InodeRef,
    creates: Vec<EventId>,
    removal: &'a CaptureEvent,
}

// Start at the recorded source slot and follow the parent identities in
// the mkdir receipts. A removed ancestor closes every slot below it.
fn removed_source_parents<'a>(
    source: &Endpoint,
    transfer: &Obs,
    rename: &CaptureEvent,
    births: &BirthIndex<'a>,
    rows: &Rows<'a>,
) -> Option<Vec<RemovedSourceParent<'a>>> {
    let mut closed = Vec::new();
    if !matches!(transfer.tier, Tier::Preload | Tier::Dyld) {
        return Some(closed);
    }
    let mut dir_inode = inode(source.parent?);
    for dir in source.path.0.ancestors().skip(1) {
        let entries = rows.get(dir).map(Vec::as_slice).unwrap_or_default();
        let removals = entries.iter().copied().filter(|row| {
            matches!(
                row.kind,
                CaptureEventKind::TreeOp(TreeOp::Unlink {
                    kind: FileKind::Directory,
                    ..
                })
            ) && (rename.ts, rename.id) < (row.ts, row.id)
        });
        let birth = births.get(&dir_inode).and_then(|proofs| {
            unique(proofs.iter().copied().filter(|(obs, entry)| {
                entry.path.0 == dir && obs.op == Operation::Mkdir && ordered_before(obs, transfer)
            }))
        });
        let Some((mkdir, entry)) = birth else {
            if removals.clone().next().is_some()
                && closed.is_empty()
                && dir == source.path.0.parent()?
            {
                return None;
            }
            break;
        };
        let parent = inode(entry.parent?);
        if removals.clone().next().is_some() {
            let create = creation_rows(rows, dir, dir_inode, Operation::Mkdir, mkdir.tier)?;
            let removal = unique(removals)?;
            if !is_directory_removal(removal)
                || !matches!(removal.kind, CaptureEventKind::TreeOp(TreeOp::Unlink { inode, .. }) if inode == dir_inode)
                || entries.iter().any(|row| {
                    row.id != removal.id
                        && !create.contains(&row.id)
                        && (row.ts, row.id) < (removal.ts, removal.id)
                })
            {
                return None;
            }
            closed.push(RemovedSourceParent {
                birth: mkdir,
                path: &entry.path.0,
                parent,
                creates: create,
                removal,
            });
        }
        dir_inode = parent;
    }
    Some(closed)
}

fn departure_between<'a>(
    departures: &HashMap<EntrySlot<'_>, Vec<EntryObservation<'a>>>,
    birth: EntryObservation<'_>,
    next: &Obs,
) -> Option<&'a Obs> {
    let (first, old) = birth;
    unique(
        departures
            .get(&slot(old))?
            .iter()
            .filter_map(|&(obs, from)| {
                (from.before == old.after
                    && ordered_before(first, obs)
                    && ordered_before(obs, next))
                .then_some(obs)
            }),
    )
}

fn directory_replaced_by_file(
    (mkdir, directory): EntryObservation<'_>,
    (create, file): EntryObservation<'_>,
    rows: &Rows<'_>,
) -> bool {
    if mkdir.tier != Tier::Preload
        || mkdir.op != Operation::Mkdir
        || create.op != Operation::Create
        || directory.path != file.path
        || slot(directory) != slot(file)
    {
        return false;
    }
    let Some((old, FileKindWire::Directory)) = present(directory.after) else {
        return false;
    };
    let Some((new, FileKindWire::Regular)) = present(file.after) else {
        return false;
    };
    let path = directory.path.0.as_path();
    let Some(dir_create) = creation_rows(rows, path, old, Operation::Mkdir, mkdir.tier) else {
        return false;
    };
    let Some(file_create) = creation_rows(rows, path, new, Operation::Create, create.tier) else {
        return false;
    };
    unique(rows[path].iter().filter(|row| {
        dir_create[0] < row.id && row.id < file_create[0] && is_directory_removal(row)
            && matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Unlink { inode, .. }) if inode == old)
    })).is_some()
}

// A removed directory's inode number can immediately be assigned to a
// different name. A successful preload rmdir carries the old directory's
// identity, so its receipt can separate two parent bindings in the journal.
fn recycled_parent(
    older: EntryObservation<'_>,
    newer: EntryObservation<'_>,
    rows: &Rows<'_>,
    probe: &dyn crate::StateProbe,
) -> bool {
    let (old, new) = (older.1, newer.1);
    let Some(parent) = old.path.0.parent() else {
        return false;
    };
    let Some(parent_id) = old.parent.map(inode) else {
        return false;
    };
    if older.0.tier != Tier::Preload
        || newer.0.tier != Tier::Preload
        || old.parent != new.parent
        || new.path.0.parent() == Some(parent)
        || !matches!(probe.checked_stat(parent), Ok(None))
    {
        return false;
    }
    let create_stamp = |(obs, entry): EntryObservation<'_>| {
        let object = valid_birth(obs, entry)?;
        unique(rows.get(entry.path.0.as_path())?.iter().filter_map(|row| {
            matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Create { inode, .. })
                if *inode == object)
            .then_some(row.ts)
        }))
    };
    create_stamp(older)
        .zip(create_stamp(newer))
        .is_some_and(|(before, after)| {
            rows.get(parent).into_iter().flatten().any(|row| {
                before < row.ts
                    && row.ts < after
                    && matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Unlink {
                        path, inode, kind: FileKind::Directory, mode,
                    }) if path == parent && *inode == parent_id && *mode != 0)
            })
        })
}

// Resolve direct create/remove/create chains before the path-level
// replacement classifier can turn an intermediate image into a restore.
fn recreated_file(
    births: &[EntryObservation<'_>],
    entries: &[&CaptureEvent],
    departures: &HashMap<EntrySlot<'_>, Vec<EntryObservation<'_>>>,
    images: &ImageIndex,
    probe: &dyn crate::StateProbe,
) -> Option<(EventId, InodeRef, Vec<EventId>)> {
    let mut entries = entries.to_vec();
    entries.sort_unstable_by_key(|row| (row.ts, row.id));
    let (_, ending) = births.last()?;
    let (object, _) = present(ending.after)?;
    let parent = inode(ending.parent?);
    if probe.checked_captured_inode(&ending.path.0).ok()? != Some(object)
        || probe.checked_parent_identity(&ending.path.0).ok()? != Some(parent)
    {
        return None;
    }
    let (create, consumed) = recreated_lifetimes(births, &entries, departures, images, None)?;
    Some((create, parent, consumed))
}

fn preexisting_replacement_history(
    births: &[EntryObservation<'_>],
    entries: &[&CaptureEvent],
    rename: &CaptureEvent,
    transfer: &Obs,
    destination: &Endpoint,
    departures: &HashMap<EntrySlot<'_>, Vec<EntryObservation<'_>>>,
    images: &ImageIndex,
) -> Option<(EventId, Vec<EventId>)> {
    let (first, _) = births.first()?;
    let (last, binding) = births.last()?;
    if binding.after != destination.before
        || slot(binding) != slot(destination)
        || !ordered_before(last, transfer)
    {
        return None;
    }
    let mut prefix: Vec<_> = entries
        .iter()
        .copied()
        .filter(|row| (row.ts, row.id) < (rename.ts, rename.id))
        .collect();
    prefix.sort_unstable_by_key(|row| (row.ts, row.id));
    let [image, unlink, lifetimes @ ..] = prefix.as_slice() else {
        return None;
    };
    let CaptureEventKind::FilePreImage {
        inode: original, ..
    } = image.kind
    else {
        return None;
    };
    if !older_image(image, images, first)
        || image.ts != unlink.ts
        || !matches!(unlink.kind, CaptureEventKind::TreeOp(TreeOp::Unlink {
            inode, kind: FileKind::Regular, ..
        }) if inode == original || inode == InodeRef::new(0, 0))
    {
        return None;
    }
    let (last_create, mut consumed) =
        recreated_lifetimes(births, lifetimes, departures, images, Some(transfer))?;
    consumed.extend([image.id, unlink.id, last_create]);
    Some((image.id, consumed))
}

fn recreated_lifetimes(
    births: &[EntryObservation<'_>],
    entries: &[&CaptureEvent],
    departures: &HashMap<EntrySlot<'_>, Vec<EntryObservation<'_>>>,
    images: &ImageIndex,
    last_departure: Option<&Obs>,
) -> Option<(EventId, Vec<EventId>)> {
    let mut lifetimes = entries
        .split_inclusive(|row| matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Unlink { .. })));
    let parent = inode(births.first()?.1.parent?);
    let mut consumed = Vec::new();
    for (index, &(birth, at)) in births.iter().enumerate() {
        let object = valid_birth(birth, at)?;
        if birth.op != Operation::Create
            || at.parent.map(inode) != Some(parent)
            || !matches!(at.after, State::Present(Identity { links: Some(1), .. }))
        {
            return None;
        }
        let (create, rest) = lifetimes.next()?.split_first()?;
        if !matches!(create.kind, CaptureEventKind::TreeOp(TreeOp::Create {
            inode, kind: FileKind::Regular, ..
        }) if inode == object)
        {
            return None;
        }
        let Some(&(next, _)) = births.get(index + 1) else {
            if lifetimes.next().is_some()
                || !rest
                    .iter()
                    .all(|row| birth_intermediate(row, object, images, birth, last_departure))
            {
                return None;
            }
            consumed.extend(rest.iter().map(|row| row.id));
            return Some((create.id, consumed));
        };
        let (unlink, saved) = rest.split_last()?;
        let CaptureEventKind::TreeOp(TreeOp::Unlink {
            inode: removed,
            kind: FileKind::Regular,
            ..
        }) = unlink.kind
        else {
            return None;
        };
        let departure = departure_between(departures, (birth, at), next)
            .filter(|obs| obs.op == Operation::Unlink);
        // Preload's pre-unlink record has no inode. Its timed image
        // shares the legacy unlink's receipt. The next creating open
        // proves the slot was absent again after that observation.
        let shim_unlink = birth.tier == Tier::Preload
            && saved.last().is_some_and(|row| row.ts == unlink.ts)
            && saved.last().is_some_and(|row| {
                matches!(
                    row.kind,
                    CaptureEventKind::FilePreImage {
                        source: crate::FilePreImageSource::ShimPreMutation,
                        ..
                    }
                )
            });
        if !ordered_before(birth, next)
            || (removed != object && removed != InodeRef::new(0, 0))
            || (departure.is_none() && !shim_unlink)
            || !saved
                .iter()
                .all(|row| birth_intermediate(row, object, images, birth, departure.or(Some(next))))
        {
            return None;
        }
        consumed.extend(std::iter::once(create.id).chain(rest.iter().map(|row| row.id)));
    }
    None
}

// A directory moved away from this spelling before the file was born
// in a new directory. Keep its walk for the directory's own inverse.
fn earlier_parent_walk(
    row: &CaptureEvent,
    moves: &MoveIndex<'_>,
    calls: &HashMap<EventId, (u32, u64)>,
    birth: &Obs,
    source: &Endpoint,
) -> bool {
    let CaptureEventKind::FilePreImage {
        source: crate::FilePreImageSource::ShimRenameSubtree,
        ..
    } = row.kind
    else {
        return false;
    };
    let Some(&call) = calls.get(&row.id) else {
        return false;
    };
    unique(moves.values().flatten().filter(|(obs, from, _)| {
        obs.pid.zip(obs.call_id) == Some(call)
            && Some(from.path.0.as_path()) == source.path.0.parent()
            && earlier(obs, birth)
            && matches!(from.before, State::Present(Identity { id: Some(old), kind: Some(FileKindWire::Directory), .. })
                if Some(old) != source.parent)
    })).is_some()
}

fn ancestor_diff_creates(
    path: &Path,
    rows: &Rows<'_>,
    probe: &dyn crate::StateProbe,
    proved_creates: &HashMap<EventId, InodeRef>,
) -> Vec<EventId> {
    let mut unproved = Vec::new();
    for ancestor in path.ancestors().skip(1) {
        let Some(stat) = probe.stat(ancestor) else {
            break;
        };
        for dir in rows.get(ancestor).into_iter().flatten() {
            if matches!(&dir.kind, CaptureEventKind::TreeOp(TreeOp::Create {
                inode, kind: FileKind::Directory, ..
            }) if *inode == stat.inode)
                && !proved_creates.contains_key(&dir.id)
            {
                unproved.push(dir.id);
            }
        }
    }
    unproved
}

// A sequence of successful replacements into one slot can keep its first
// image only if every source was born here and each observed destination
// binding continues into the next call.
fn consecutive_replacements(
    path: &Path,
    dest_rows: &[&CaptureEvent],
    rows: &Rows<'_>,
    births: &BirthIndex<'_>,
    moves: &MoveIndex<'_>,
    calls: &HashMap<EventId, (u32, u64)>,
    images: &ImageIndex,
) -> Option<(LiveTransfer, HashSet<EventId>)> {
    let mut replacements = Vec::new();
    for &row in dest_rows {
        if let CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode }) = &row.kind
            && to == path
            && let Some(call) = calls.get(&row.id)
        {
            let [(obs, src, dst)] = moves.get(&(from.as_path(), path, *inode))?.as_slice() else {
                return None;
            };
            if !matches!(obs.tier, Tier::Preload | Tier::Dyld) || *call != (obs.pid?, obs.call_id?)
            {
                return None;
            }
            replacements.push((row.id, *obs, *src, *dst, *inode));
        }
    }
    if replacements.len() < 2 {
        return None;
    }
    replacements.sort_by_key(|(_, obs, _, _, _)| obs.begin_ns);
    let [first, .., last] = replacements.as_slice() else {
        return None;
    };
    let parent = last.3.parent?;
    let original = first.3.before;
    let (original_inode, FileKindWire::Regular) = present(original)? else {
        return None;
    };
    if !matches!(original, State::Present(Identity { links: Some(1), .. }))
        || replacements.windows(2).any(|pair| {
            let (previous, next) = (&pair[0], &pair[1]);
            previous.3.after != next.3.before || !ordered_before(previous.1, next.1)
        })
    {
        return None;
    }
    let mut earlier_sources = Vec::new();
    let mut consumed = HashSet::new();
    let mut seen = HashSet::from([original_inode]);
    let mut released = HashMap::new();
    let mut original_image = None;
    let mut displacement_markers = replacements.len();
    let mut source_lifetimes = Vec::new();
    for (index, &(id, obs, src, dst, object)) in replacements.iter().enumerate() {
        let (birth, born) = birth_at_slot(births.get(&object)?, src)?;
        let source_parent = inode(src.parent?);
        // Each successful replacement displaces a one-link file. Require
        // that specific departure before accepting a birth that reuses its
        // inode, and consume the departure when opening the next lifetime.
        let recycled = obs.tier == Tier::Preload
            && released
                .remove(&object)
                .is_some_and(|departure| ordered_before(departure, birth));
        if src.path.0 == path
            || dst.parent != Some(parent)
            || (!seen.insert(object) && !recycled)
            || !earlier(birth, obs)
            || born.after != src.before
            || !matches!(
                born.after,
                State::Present(Identity {
                    kind: Some(FileKindWire::Regular),
                    links: Some(1),
                    ..
                })
            )
        {
            return None;
        }
        let (vacated, _) = present(dst.before)?;
        released.insert(vacated, obs);
        let creates = creation_rows(rows, &born.path.0, object, Operation::Create, obs.tier)?;
        consumed.insert(id);
        consumed.extend(creates.iter().copied());
        source_lifetimes.push((src, object, birth, obs));
        if index + 1 < replacements.len() && src.path != last.2.path {
            earlier_sources.push((src.path.0.clone(), source_parent));
        }
    }
    for &(src, object, _, obs) in &source_lifetimes {
        let mut twin = None;
        for &row in rows.get(src.path.0.as_path())? {
            if consumed.contains(&row.id) {
                continue;
            }
            if unique(
                source_lifetimes
                    .iter()
                    .filter(|(slot, object, birth, departure)| {
                        slot.path == src.path
                            && birth_intermediate(row, *object, images, birth, Some(departure))
                    }),
            )
            .is_some()
                || (obs.tier == Tier::Dyld
                    && !calls.contains_key(&row.id)
                    && matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode })
                    if *from == src.path.0 && to == path && *inode == object)
                    && twin.replace(row.id).is_none())
            {
                consumed.insert(row.id);
            } else {
                return None;
            }
        }
    }
    let mut guarded_sources = HashSet::new();
    earlier_sources.retain(|entry| guarded_sources.insert(entry.clone()));
    for &row in dest_rows {
        if consumed.contains(&row.id) {
            continue;
        }
        match &row.kind {
            CaptureEventKind::FilePreImage {
                inode,
                source: crate::FilePreImageSource::ShimPreMutation,
                ..
            } if *inode == original_inode && calls.get(&row.id) == calls.get(&first.0) => {
                if original_image.replace(row.id).is_some() {
                    return None;
                }
            }
            CaptureEventKind::FilePreImage { inode, .. }
                if unique(replacements.iter().enumerate().filter(
                    |(index, (_, arrival, _, _, object))| {
                        let departure = replacements.get(index + 1).map(|next| next.1);
                        *inode == *object
                            && birth_intermediate(row, *object, images, arrival, departure)
                    },
                ))
                .is_some() => {}
            // FSEvents may also report the loss of a name at a replacement.
            // The consecutive successful calls account for its occupancies.
            CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                kind: FileKind::Regular,
                ..
            }) if first.1.tier == Tier::Dyld
                && *inode == InodeRef::new(0, 0)
                && displacement_markers > 0 =>
            {
                displacement_markers -= 1;
            }
            _ => return None,
        }
        consumed.insert(row.id);
    }
    Some((
        LiveTransfer {
            source_guard: Some(EntryGuard {
                path: last.2.path.0.clone(),
                parent: inode(last.2.parent?),
                expected: EntryBinding::Absent,
            }),
            to: path.to_owned(),
            to_parent: inode(parent),
            object: last.4,
            restore: Some(original_image?),
            earlier_sources,
            aliases: Vec::new(),
        },
        consumed,
    ))
}

// Fanotify reports link(2) as a Create at the new name. Pair it with
// the source birth and the link-count change on the same inode, and
// require each surviving name to still bind that entry.
#[allow(clippy::too_many_arguments)]
fn transfer_aliases(
    source: &Endpoint,
    born: &Endpoint,
    create: EventId,
    rename: &CaptureEvent,
    events: &[&CaptureEvent],
    rows: &Rows<'_>,
    probe: &dyn crate::StateProbe,
    missing_parent: Option<&Path>,
) -> Option<(Vec<EntryGuard>, Vec<EventId>)> {
    if source.before == born.after {
        return Some((Vec::new(), Vec::new()));
    }
    let State::Present(identity) = source.before else {
        return None;
    };
    let State::Present(original) = born.after else {
        return None;
    };
    if original.links != Some(1) {
        return None;
    }
    let expected = usize::try_from(identity.links?.checked_sub(1)?).ok()?;
    let object = inode(identity.id?);
    let mut guards = Vec::new();
    let mut consumed = Vec::new();
    for row in events
        .iter()
        .filter(|row| create < row.id && row.id < rename.id)
    {
        let alias = match &row.kind {
            CaptureEventKind::TreeOp(TreeOp::Create {
                path,
                inode,
                kind: FileKind::Regular,
                ..
            }) if *inode == object && path != &source.path.0 => path,
            CaptureEventKind::TreeOp(TreeOp::Link { source, target }) if *source == object => {
                target
            }
            _ => continue,
        };
        if rows.get(alias.as_path())?.len() != 1 || alias == &source.path.0 {
            return None;
        }
        match probe.checked_captured_inode(alias).ok()? {
            Some(inode) if inode == object => guards.push(EntryGuard {
                path: alias.clone(),
                parent: probe.checked_parent_identity(alias).ok()??,
                expected: EntryBinding::Present {
                    inode: object,
                    kind: FileKind::Regular,
                },
            }),
            None if missing_parent.is_some_and(|dir| alias != dir && alias.starts_with(dir)) => {}
            _ => return None,
        }
        consumed.push(row.id);
    }
    (consumed.len() == expected).then_some((guards, consumed))
}

fn kqueue_born_auxiliary(row: &CaptureEvent, object: InodeRef, parent: InodeRef) -> bool {
    !row.partial
        && match row.kind {
            CaptureEventKind::FilePreImage {
                inode,
                source: crate::FilePreImageSource::KqueuePostWrite { parent: observed },
                ..
            } => inode == object && observed == Some(parent),
            CaptureEventKind::MetadataChange { inode, .. } => inode == object,
            _ => false,
        }
}

fn freebsd_exclusive_birth(obs: &Obs) -> bool {
    // The shim journal carries native flags. These are FreeBSD's
    // O_CREAT and O_EXCL, even when its journal is read on another OS.
    const FREEBSD_EXCLUSIVE_CREATE: u64 = 0x0200 | 0x0800;
    obs.tier == Tier::Preload
        && obs.clock == Clock::HostMonotonic
        && obs.op == Operation::Create
        && obs.flags & FREEBSD_EXCLUSIVE_CREATE == FREEBSD_EXCLUSIVE_CREATE
}

fn kqueue_displaced_image(
    rows: &[&CaptureEvent],
    destination: &Endpoint,
    transfer: &Obs,
    calls: &HashMap<EventId, (u32, u64)>,
    images: &ImageIndex,
) -> Option<(EventId, EventId)> {
    use crate::FilePreImageSource;
    let (victim, _) = present(destination.before)?;
    let parent = inode(destination.parent?);
    let baseline = unique(rows.iter().copied().filter(|row| {
        matches!(
            row.kind,
            CaptureEventKind::FilePreImage {
                source: FilePreImageSource::KqueueDeleteBaseline { .. },
                ..
            }
        )
    }))?;
    let shim = unique(rows.iter().copied().filter(|row| {
        matches!(
            row.kind,
            CaptureEventKind::FilePreImage {
                source: FilePreImageSource::ShimPreMutation,
                ..
            }
        )
    }))?;
    let CaptureEventKind::FilePreImage {
        inode: baseline_inode,
        blob: baseline_blob,
        meta: baseline_meta,
        source:
            FilePreImageSource::KqueueDeleteBaseline {
                parent: baseline_parent,
            },
        ..
    } = &baseline.kind
    else {
        return None;
    };
    let CaptureEventKind::FilePreImage {
        inode: shim_inode,
        blob: shim_blob,
        meta: shim_meta,
        ..
    } = &shim.kind
    else {
        return None;
    };
    let time = image_time(shim, images, transfer)?;
    (!baseline.partial
        && !shim.partial
        && *baseline_inode == victim
        && *shim_inode == victim
        && *baseline_parent == Some(parent)
        && baseline_blob == shim_blob
        && baseline_meta == shim_meta
        && calls.get(&shim.id) == Some(&(transfer.pid?, transfer.call_id?))
        && time.links == 1
        && time.end_ns < transfer.begin_ns?)
        .then_some((baseline.id, shim.id))
}

fn birth_intermediate(
    event: &CaptureEvent,
    object: InodeRef,
    images: &ImageIndex,
    arrival: &Obs,
    departure: Option<&Obs>,
) -> bool {
    matches!(&event.kind,
        CaptureEventKind::FilePreImage { inode, source, .. }
            if *inode == object && matches!(source,
                crate::FilePreImageSource::ShimPreMutation | crate::FilePreImageSource::Other))
        && image_time(event, images, arrival).is_some_and(|time| {
            time.links == 1
                && arrival.end_ns.is_some_and(|end| end < time.begin_ns)
                && departure.is_none_or(|departure| {
                    departure.clock == time.clock
                        && departure.begin_ns.is_some_and(|begin| time.end_ns < begin)
                })
        })
}

fn older_image(event: &CaptureEvent, images: &ImageIndex, birth: &Obs) -> bool {
    matches!(
        event.kind,
        CaptureEventKind::FilePreImage {
            source: crate::FilePreImageSource::ShimPreMutation,
            ..
        }
    ) && image_time(event, images, birth).is_some_and(|time| {
        time.links == 1 && birth.begin_ns.is_some_and(|begin| time.end_ns < begin)
    })
}

fn image_time(event: &CaptureEvent, images: &ImageIndex, obs: &Obs) -> Option<ImageObservation> {
    let time = (*images.get(&event.id)?)?;
    (time.clock != Clock::Unknown
        && time.clock == obs.clock
        && time.begin_ns != 0
        && time.end_ns >= time.begin_ns)
        .then_some(time)
}

fn closed_slot(
    boundaries: &HashMap<&Path, Vec<&EntryFact>>,
    endpoint: &Endpoint,
    start: State,
    end: State,
) -> Option<Option<[u8; 32]>> {
    let rows = boundaries.get(endpoint.path.0.as_path())?;
    let at = |phase, expected| {
        let fact = unique(rows.iter().filter(
            |fact| matches!(fact, Fact::Boundary { phase: observed, .. } if *observed == phase),
        ))?;
        match fact {
            Fact::Boundary {
                parent,
                state,
                complete: true,
                hash,
                ..
            } if *parent == endpoint.parent && *state == expected => Some(*hash),
            _ => None,
        }
    };
    at(BoundaryPhase::End, end)?;
    at(BoundaryPhase::Start, start)
}

fn birth_at_slot<'a>(
    matches: &[(&'a Obs, &'a Endpoint)],
    entry: &Endpoint,
) -> Option<(&'a Obs, &'a Endpoint)> {
    unique(
        matches
            .iter()
            .copied()
            .filter(|(_, candidate)| slot(candidate) == slot(entry)),
    )
}

fn slot(entry: &Endpoint) -> EntrySlot<'_> {
    (entry.parent, entry.path.0.file_name())
}

fn valid_birth(obs: &Obs, to: &Endpoint) -> Option<InodeRef> {
    let (object, kind) = present(to.after)?;
    (valid_observation(obs)
        && to.before == State::Absent
        && to.parent.is_some()
        && obs.from.is_none()
        && matches!(
            (obs.op, kind),
            (Operation::Create, FileKindWire::Regular)
                | (Operation::Mkdir, FileKindWire::Directory)
        ))
    .then_some(object)
}

fn present(state: State) -> Option<(InodeRef, FileKindWire)> {
    let State::Present(identity) = state else {
        return None;
    };
    let object = inode(identity.id?);
    (object.inode != 0).then_some((object, identity.kind?))
}

fn valid_observation(obs: &Obs) -> bool {
    obs.phase == Phase::Success
        && obs.errno.unwrap_or(0) == 0
        && obs.serial != 0
        && obs.pid.unwrap_or(0) != 0
        && obs.tid.unwrap_or(0) != 0
        && obs
            .begin_ns
            .zip(obs.end_ns)
            .is_some_and(|(begin, end)| begin != 0 && begin <= end)
}

fn earlier(before: &Obs, after: &Obs) -> bool {
    ordered_before(before, after)
        && (before.tier != Tier::Lsm || (before.pid == after.pid && before.tid == after.tid))
}

fn ordered_before(before: &Obs, after: &Obs) -> bool {
    before.tier == after.tier
        && before.clock == after.clock
        && before.clock != Clock::Unknown
        && (before.tier != Tier::Lsm || before.instance == after.instance)
        && before.end_ns < after.begin_ns
}

fn creation_rows(
    rows: &HashMap<&Path, Vec<&CaptureEvent>>,
    path: &Path,
    object: InodeRef,
    op: Operation,
    tier: Tier,
) -> Option<Vec<EventId>> {
    let kind = if op == Operation::Mkdir {
        FileKind::Directory
    } else {
        FileKind::Regular
    };
    let is_matching_create = |row: &CaptureEvent| {
        matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Create { inode, kind: observed, .. })
            if observed == kind && (inode == object || (tier == Tier::Lsm && inode == InodeRef::new(0, 0))))
    };
    let entries = rows.get(path)?;
    if tier != Tier::Dyld {
        return unique(entries.iter().filter(|row| is_matching_create(row)))
            .map(|row| vec![row.id]);
    }
    // DYLD proves the exclusive create. FSEvents can also report the
    // same name and inode after statting that entry.
    let mut ids = Vec::new();
    for &row in entries {
        if matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Create { .. })) {
            if !is_matching_create(row) {
                return None;
            }
            ids.push(row.id);
        }
    }
    ids.sort_unstable();
    (!ids.is_empty()).then_some(ids)
}

fn same_parent(a: &Path, b: &Path, probe: &dyn crate::StateProbe) -> bool {
    a.parent() == b.parent()
        || probe
            .checked_parent_identity(a)
            .ok()
            .flatten()
            .zip(probe.checked_parent_identity(b).ok().flatten())
            .is_some_and(|(a, b)| a == b)
}

fn known_original_source(events: &[&CaptureEvent], path: &Path, object: InodeRef) -> bool {
    events.iter().any(|event| {
        matches!(&event.kind, CaptureEventKind::FilePreImage { path: saved, inode, source, .. }
            if saved == path && *inode == object && source.is_trusted_pre_mutation())
    })
}
