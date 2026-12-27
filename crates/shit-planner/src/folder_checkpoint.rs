// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::events::{CaptureEvent, CaptureEventKind as Kind, TreeOp};
use crate::inverse::{EntryBinding, EntryGuard, InverseOp, PlanNode};
use crate::{BlobHash, FileKind, InodeRef, PlannerStore, StateProbe, TimePoint};
use shit_proto::entry_evidence::{BoundaryPhase, Fact, State};
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) struct Batch<'a> {
    root: &'a Path,
    stamp: TimePoint,
    end_ctimes: BTreeMap<&'a Path, i128>,
    end_metadata: BTreeMap<&'a Path, &'a crate::FileMetadata>,
}

impl<'a> Batch<'a> {
    pub(crate) fn from_events(events: &'a [CaptureEvent]) -> Option<Self> {
        events.iter().find_map(|event| match &event.kind {
            Kind::FolderCheckpoint {
                root,
                end_ctimes,
                end_metadata,
            } if !event.partial => Some(Self {
                root,
                stamp: event.ts,
                end_ctimes: end_ctimes
                    .iter()
                    .map(|(path, ctime)| (path.0.as_path(), *ctime))
                    .collect(),
                end_metadata: end_metadata
                    .iter()
                    .map(|(path, meta)| (path.0.as_path(), meta))
                    .collect(),
            }),
            _ => None,
        })
    }

    pub(crate) fn owns(&self, event: &CaptureEvent) -> bool {
        event.ts == self.stamp
    }

    pub(crate) fn fold(&self, live: &mut Vec<&CaptureEvent>, nodes: &mut Vec<PlanNode>) {
        live.retain(|event| {
            if self.owns(event) {
                return false;
            }
            let (one, two) = event_paths(&event.kind);
            let within = |path: &Path| path.parent() == Some(self.root);
            match (one, two) {
                (Some(one), Some(two)) if within(one) != within(two) => {
                    refuse(
                        nodes,
                        one,
                        "a recorded move crosses the checkpoint boundary",
                    );
                    true
                }
                (Some(one), _) if within(one) => false,
                _ => true,
            }
        });
    }

    pub(crate) fn emit(
        &self,
        events: &[&CaptureEvent],
        probe: &dyn StateProbe,
        store: &dyn PlannerStore,
        nodes: &mut Vec<PlanNode>,
        guards: &mut BTreeMap<usize, Vec<EntryGuard>>,
    ) {
        let mut start = BTreeMap::new();
        let mut end = BTreeMap::new();
        for row in events.iter().filter(|row| self.owns(row)) {
            let Kind::EntryEvidence(Fact::Boundary {
                path,
                phase,
                parent: Some(parent),
                state,
                complete: true,
                hash,
            }) = &row.kind
            else {
                continue;
            };
            let binding = match state {
                State::Absent => EntryBinding::Absent,
                State::Present(identity) => {
                    let Some(id) = identity.id else { continue };
                    let kind = match identity.kind {
                        Some(shit_proto::FileKindWire::Regular) if identity.links == Some(1) => {
                            FileKind::Regular
                        }
                        Some(shit_proto::FileKindWire::Directory) => FileKind::Directory,
                        _ => continue,
                    };
                    EntryBinding::Present {
                        inode: InodeRef::new(id.dev, id.inode),
                        kind,
                    }
                }
                State::Unknown => continue,
            };
            let map = match phase {
                BoundaryPhase::Start => &mut start,
                BoundaryPhase::End => &mut end,
            };
            if map
                .insert(
                    path.0.as_path(),
                    (InodeRef::new(parent.dev, parent.inode), binding, *hash),
                )
                .is_some()
            {
                refuse(nodes, &path.0, "duplicate checkpoint boundary record");
            }
        }
        for row in events.iter().filter(|row| self.owns(row)) {
            let (path, _) = event_paths(&row.kind);
            let Some(path) = path else { continue };
            let (Some((start_parent, original, _)), Some((parent, current, hash))) =
                (start.get(path), end.get(path))
            else {
                refuse(nodes, path, "missing checkpoint boundary record");
                continue;
            };
            if parent != start_parent || path.parent() != Some(self.root) {
                refuse(nodes, path, "inconsistent checkpoint parent");
                continue;
            }
            let guard = || EntryGuard {
                path: path.to_owned(),
                parent: *parent,
                expected: current.clone(),
            };
            if matches!(
                &row.kind,
                Kind::FilePreImage { .. }
                    | Kind::TreeOp(TreeOp::Create { .. })
                    | Kind::MetadataChange { .. }
            ) && matches!(current, EntryBinding::Present { .. })
            {
                let Some(expected) = self.end_ctimes.get(path) else {
                    refuse(nodes, path, "missing checkpoint change time");
                    continue;
                };
                match probe.checked_ctime(path) {
                    Ok(Some(live)) if live == *expected => {}
                    Ok(None) => {
                        if !matches!(
                            (probe.projected_metadata(path), self.end_metadata.get(path)),
                            (Ok(Some(projected)), Some(end)) if &projected == *end
                        ) {
                            refuse(
                                nodes,
                                path,
                                "metadata continuity between commands is unproven",
                            );
                            continue;
                        }
                    }
                    Ok(Some(_)) => {
                        refuse(nodes, path, "metadata changed since checkpoint close");
                        continue;
                    }
                    Err(_) => {
                        refuse(nodes, path, "cannot verify checkpoint change time");
                        continue;
                    }
                }
            }
            let hash_matches = || {
                hash.is_none_or(|hash| {
                    matches!(
                probe.checked_content_hash(path), Ok(Some(current)) if current == BlobHash(hash))
                })
            };
            match &row.kind {
                Kind::FilePreImage { inode, blob, .. } => {
                    if !matches!(original, EntryBinding::Present { inode: prior, kind: FileKind::Regular } if inode == prior)
                    {
                        refuse(nodes, path, "file image disagrees with the start manifest");
                    } else if store.blob_size_hint(*blob).is_none() {
                        refuse(nodes, path, "checkpoint image is unavailable");
                    } else if !hash_matches() {
                        refuse(nodes, path, "contents changed since checkpoint close");
                    } else {
                        crate::plan::emit_displaced_image(
                            nodes,
                            guards,
                            vec![guard()],
                            *parent,
                            row,
                        );
                    }
                }
                Kind::TreeOp(TreeOp::Create { inode, kind, .. }) => {
                    if *original != EntryBinding::Absent
                        || *current
                            != (EntryBinding::Present {
                                inode: *inode,
                                kind: *kind,
                            })
                    {
                        refuse(
                            nodes,
                            path,
                            "creation disagrees with the checkpoint manifests",
                        );
                    } else if !hash_matches() {
                        refuse(nodes, path, "created file changed since checkpoint close");
                    } else {
                        guards.insert(nodes.len(), vec![guard()]);
                        push(
                            nodes,
                            InverseOp::Unlink {
                                path: path.to_owned(),
                            },
                        );
                    }
                }
                Kind::MetadataChange { inode, before, .. } => {
                    if !matches!(original, EntryBinding::Present { inode: prior, kind: FileKind::Directory } if inode == prior)
                    {
                        refuse(
                            nodes,
                            path,
                            "directory metadata disagrees with the start manifest",
                        );
                        continue;
                    }
                    if *current == EntryBinding::Absent {
                        guards.insert(nodes.len(), vec![guard()]);
                        push(
                            nodes,
                            InverseOp::RecreatePath {
                                path: path.to_owned(),
                                kind: FileKind::Directory,
                                mode: before.mode,
                                device: None,
                            },
                        );
                    } else {
                        guards.insert(nodes.len(), vec![guard()]);
                    }
                    push(
                        nodes,
                        InverseOp::RestoreMetadata {
                            inode: *inode,
                            path: path.to_owned(),
                            target: before.clone(),
                        },
                    );
                }
                // An image or the directory metadata above carries the restore.
                Kind::TreeOp(TreeOp::Unlink { .. }) | Kind::EntryEvidence(_) => {}
                _ => {}
            }
        }
    }
}

fn event_paths(kind: &Kind) -> (Option<&Path>, Option<&Path>) {
    let path = match kind {
        Kind::FilePreImage { path, .. }
        | Kind::MetadataChange { path, .. }
        | Kind::FileAppendPreStash { path, .. }
        | Kind::TreeOp(
            TreeOp::Create { path, .. }
            | TreeOp::Unlink { path, .. }
            | TreeOp::Symlink { path, .. }
            | TreeOp::SymlinkRemoved { path, .. }
            | TreeOp::DeviceNodeMeta { path, .. },
        )
        | Kind::TreeOp(TreeOp::Link { target: path, .. }) => path,
        Kind::TreeOp(TreeOp::Rename { from, to, .. }) => return (Some(from), Some(to)),
        Kind::CaptureRefused { class, path, .. } if class == "capture-gap" => path,
        Kind::EntryEvidence(
            Fact::Birth { obs } | Fact::Transfer { obs } | Fact::Removal { obs },
        ) => {
            let from = obs.from.as_ref().map(|from| from.path.0.as_path());
            let to = obs.to.as_ref().map(|to| to.path.0.as_path());
            return (from.or(to), if from.is_some() { to } else { None });
        }
        Kind::EntryEvidence(Fact::Boundary { path, .. }) => &path.0,
        _ => return (None, None),
    };
    (Some(path), None)
}

fn push(nodes: &mut Vec<PlanNode>, op: InverseOp) {
    nodes.push(PlanNode {
        op,
        cohort: 0,
        conflict: None,
    });
}

fn refuse(nodes: &mut Vec<PlanNode>, path: &Path, detail: &str) {
    push(
        nodes,
        InverseOp::Refuse {
            class: crate::COMMAND_CAPTURE_GAP.to_owned(),
            reason: format!("folder checkpoint for {}: {detail}", path.display()),
            remediation: None,
        },
    );
}
