// SPDX-License-Identifier: AGPL-3.0-or-later

//! `plan()` — derive an [`UndoPlan`] from a command's events.
//!
//! Pure function: input is captured events + a `StateProbe` over the current
//! filesystem + a `PlannerStore` (consulted only for blob presence). Output is
//! a topologically-ordered DAG of inverse ops.
//!
//! ## v1 semantics
//!
//! - One inverse op per relevant event field (no within-command coalescing yet).
//! - All ops land in cohort `0` (sequential execution). Cohort partitioning
//!   for parallelism is a v2 optimization.
//! - Events emitted in **reverse-chronological** order so tree-recreate ops
//!   come before content-restore ops naturally (file is created before bytes
//!   land in it).
//! - Conflict detection is path/inode + post-image-hash. When the capture
//!   tier recorded `post_content_hash` and the current file content differs,
//!   we emit `Conflict::Hard` rather than silently overwrite the user's
//!   later edits.
//! - Partial events are dropped with a warning; the rest of the plan still
//!   produces actionable output.

use crate::events::{
    CaptureEvent, CaptureEventKind, CommandRecord, FilePreImageSource, PackageManager, TreeOp,
};
use crate::inode::InodeRef;
use crate::inverse::{
    Conflict, ContainerOp, EntryBinding, EntryGuard, InverseOp, NativeDelegation, PlanNode,
    PlanWarning, UndoPlan,
};
use crate::metadata::FileKind;
use crate::probe::StateProbe;
use crate::store::PlannerStore;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};

/// Planner knobs the daemon sets from its configuration.
///
/// `strict_capture` mirrors `SHIT_STRICT_CAPTURE` / `[capture] strict`.
/// [`plan`] does not read it yet; the strict refusal rules that will
/// consume it land with the planner slice of R3. Default is off, which
/// is trunk behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlanOptions {
    pub strict_capture: bool,
}

pub fn plan(
    command: CommandRecord,
    events: &[CaptureEvent],
    probe: &dyn StateProbe,
    store: &dyn PlannerStore,
) -> UndoPlan {
    plan_for_paths(command, events, probe, store, None)
}

pub(crate) fn plan_for_paths(
    command: CommandRecord,
    events: &[CaptureEvent],
    probe: &dyn StateProbe,
    store: &dyn PlannerStore,
    paths: Option<&globset::GlobSet>,
) -> UndoPlan {
    let probe = PlanningProbe {
        probe,
        failures: RefCell::default(),
    };
    let mut plan = plan_inner(command, events, &probe, store, paths);
    for (path, err) in probe.failures.into_inner() {
        // A selected inverse can depend on a path the glob excludes, such
        // as the source of a rename selected by its destination.
        if let Some(paths) = paths
            && !paths.is_match(&path)
            && !plan.nodes.iter().any(|node| {
                node.op.primary_path().is_some_and(|primary| {
                    paths.is_match(primary)
                        && (paths_overlap(primary, &path)
                            || match &node.op {
                                InverseOp::Rename { from, .. } => paths_overlap(from, &path),
                                InverseOp::CreateHardlink { source, .. } => {
                                    paths_overlap(source, &path)
                                }
                                _ => false,
                            })
                })
            })
        {
            continue;
        }
        plan.nodes.push(PlanNode {
            op: InverseOp::Refuse {
                class: "path-unverified".into(),
                reason: format!("{}: {err}", path.display()),
                remediation: None,
            },
            cohort: plan.nodes.last().map_or(0, |node| node.cohort),
            conflict: None,
        });
    }
    plan
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

struct PlanningProbe<'a> {
    probe: &'a dyn StateProbe,
    failures: RefCell<BTreeMap<PathBuf, String>>,
}

impl StateProbe for PlanningProbe<'_> {
    fn stat(&self, path: &Path) -> Option<crate::ProbeStat> {
        self.probe.checked_stat(path).unwrap_or_else(|err| {
            self.failures
                .borrow_mut()
                .insert(path.to_path_buf(), err.to_string());
            None
        })
    }

    fn projected_metadata(&self, path: &Path) -> io::Result<Option<crate::FileMetadata>> {
        self.probe.projected_metadata(path)
    }

    fn checked_ctime(&self, path: &Path) -> io::Result<Option<i128>> {
        self.probe.checked_ctime(path)
    }

    fn checked_parent_identity(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        self.probe.checked_parent_identity(path)
    }

    fn checked_captured_inode(&self, path: &Path) -> io::Result<Option<InodeRef>> {
        self.probe.checked_captured_inode(path).inspect_err(|err| {
            self.failures
                .borrow_mut()
                .insert(path.to_path_buf(), err.to_string());
        })
    }

    fn content_hash(&self, path: &Path) -> Option<crate::BlobHash> {
        self.probe.content_hash(path)
    }

    fn checked_content_hash(&self, path: &Path) -> io::Result<Option<crate::BlobHash>> {
        self.probe
            .checked_content_hash(path)
            .and_then(|hash| {
                if hash.is_none()
                    && (self.probe.has_projected_content_change(path)
                        || self.stat(path).is_some_and(|stat| {
                            FileKind::from_mode(stat.meta.mode) == Some(FileKind::Regular)
                        }))
                {
                    return Err(io::Error::other("cannot verify post-command content"));
                }
                Ok(hash)
            })
            .inspect_err(|err| {
                self.failures
                    .borrow_mut()
                    .insert(path.to_path_buf(), err.to_string());
            })
    }
}

fn plan_inner(
    command: CommandRecord,
    events: &[CaptureEvent],
    probe: &dyn StateProbe,
    store: &dyn PlannerStore,
    paths: Option<&globset::GlobSet>,
) -> UndoPlan {
    // AR07.1: refuse-list short-circuit. If the original command
    // matches a refuse-list entry, the plan is a single Refuse node
    // carrying the catalog reason + remediation. We skip per-event
    // analysis entirely — a partial inverse for a refused class
    // would be worse than honest refusal (the user might apply it
    // and end up in a half-state, with the OOS effects still in
    // place). Refusal lives in `nodes`, not `warnings`, so
    // `shit undo --dry-run` renders it with the same weight as an
    // applicable op.
    if let Some(cmd_str) = command.cmd_string.as_deref()
        && let Some(entry) = crate::refuse::match_command(cmd_str)
    {
        return UndoPlan {
            command,
            nodes: vec![PlanNode {
                op: InverseOp::Refuse {
                    class: entry.class.to_string(),
                    reason: entry.reason.to_string(),
                    remediation: entry.remediation.map(str::to_string),
                },
                cohort: 0,
                conflict: None,
            }],
            warnings: Vec::new(),
            entry_guards: BTreeMap::new(),
            blocked_by_transfer: Vec::new(),
        };
    }

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    let partial_count = events.iter().filter(|e| e.partial).count();
    if partial_count > 0 {
        warnings.push(PlanWarning::PartialEvents {
            dropped: partial_count,
        });
    }

    if command.ended_at.is_none() {
        warnings.push(PlanWarning::UnclosedCommand);
    }

    // L5 (PR B): the events with rename calls applied (a failed call's
    // rows and kernel twins out, a surviving shim Rename with its twin's
    // inode), the same set redo plans from (see `rename_calls`).
    let mut adjusted = crate::rename_calls::live_events(events);
    adjusted.iter_mut().for_each(upgrade_legacy_xattr_record);
    let mut live: Vec<&CaptureEvent> = adjusted
        .iter()
        .filter(|event| {
            command.ended_at.is_some() || !matches!(event.kind, CaptureEventKind::EntryEvidence(_))
        })
        .collect();
    crate::birth::fold_identical_births(&mut live);
    // Reverse-chronological: latest events first.
    live.sort_by_key(|e| std::cmp::Reverse((e.ts, e.id)));

    let mut entry_guards = BTreeMap::new();
    if let Some(checkpoint) = crate::folder_checkpoint::Batch::from_events(&adjusted) {
        checkpoint.emit(&live, probe, store, &mut nodes, &mut entry_guards);
        checkpoint.fold(&mut live, &mut nodes);
    }

    let kernel_births = crate::birth::KernelBirths::resolve(&live);
    let displaced: Vec<_> = live
        .iter()
        .copied()
        .filter_map(|ev| {
            kernel_births
                .displaced
                .get(&ev.id)
                .map(|binding| (ev, binding))
        })
        .collect();
    live.retain(|ev| {
        !kernel_births.consumed.contains(&ev.id) && !kernel_births.displaced.contains_key(&ev.id)
    });

    let shim_births = crate::birth::LiveBirths::resolve(&live, probe);
    let recovery_images: BTreeMap<_, _> = live.iter().map(|event| (event.id, *event)).collect();
    for &(image, parent, object) in &shim_births.replaced_births {
        let event = recovery_images[&image];
        let CaptureEventKind::FilePreImage { path, .. } = &event.kind else {
            unreachable!("entry resolver selected a non-image event");
        };
        emit_displaced_image(
            &mut nodes,
            &mut entry_guards,
            vec![EntryGuard {
                path: path.clone(),
                parent,
                expected: EntryBinding::Present {
                    inode: object,
                    kind: crate::FileKind::Regular,
                },
            }],
            parent,
            event,
        );
    }
    for transfer in &shim_births.transfers {
        let mut guards: Vec<_> = transfer
            .source_guard
            .clone()
            .into_iter()
            .chain(std::iter::once(EntryGuard {
                path: transfer.to.clone(),
                parent: transfer.to_parent,
                expected: EntryBinding::Present {
                    inode: transfer.object,
                    kind: crate::FileKind::Regular,
                },
            }))
            .collect();
        guards.extend(
            transfer
                .earlier_sources
                .iter()
                .map(|(path, parent)| EntryGuard {
                    path: path.clone(),
                    parent: *parent,
                    expected: EntryBinding::Absent,
                }),
        );
        guards.extend(transfer.aliases.iter().cloned());
        if let Some(image) = transfer.restore {
            emit_displaced_image(
                &mut nodes,
                &mut entry_guards,
                guards,
                transfer.to_parent,
                recovery_images[&image],
            );
        } else {
            entry_guards.insert(nodes.len(), guards);
            nodes.push(PlanNode {
                op: InverseOp::Unlink {
                    path: transfer.to.clone(),
                },
                cohort: 0,
                conflict: None,
            });
        }
        for alias in &transfer.aliases {
            entry_guards.insert(nodes.len(), vec![alias.clone()]);
            nodes.push(PlanNode {
                op: InverseOp::Unlink {
                    path: alias.path.clone(),
                },
                cohort: 0,
                conflict: None,
            });
        }
    }
    live.retain(|event| !shim_births.consumed.contains(&event.id));
    let absent_births = absent_births(&live, &shim_births.creates, probe);
    let transfer_nodes = nodes.len();

    // W01.B.fix-rename-coalescing — recognize atomic-rename / replace
    // patterns (git commit, vim :wq, sed -i, etc.) where a single
    // logical "edit P" produces three events:
    //   - TreeOp::Create at P (the new inode appears via rename)
    //   - FilePreImage of P (the OLD inode's bytes, captured before unlink)
    //   - TreeOp::Unlink at P (the old inode disappears)
    //
    // Two semantic flavors of the signature:
    //   a) ATOMIC REPLACE — path EXISTS at undo time (rename completed,
    //      different inode lives there). User's mental model is "edit
    //      P"; inverse is "restore P from FilePreImage blob". Skip the
    //      Tree-op inverses; keep RestoreContent.
    //   b) TRANSIENT LOCK — path DOES NOT EXIST at undo time (e.g.
    //      git's `.git/index.lock` is created, written, renamed-away
    //      within one command; the captured FilePreImage is of an
    //      already-gone file). No user-meaningful change to undo.
    //      Skip all three inverses entirely.
    let mut class = classify_replace_paths(&live, probe);
    for path in &shim_births.reopened_directories {
        class.transient_paths.remove(path);
        class.atomic_replace_paths.remove(path);
    }
    for (unlink, reason) in &shim_births.unbound_alias_removals {
        if live.iter().any(|row| {
            row.id == *unlink
                && event_path(row)
                    .is_some_and(|path| !class.hardlink_dead_to_source.contains_key(path))
        }) {
            class.dropped_events.remove(unlink);
            class
                .refused_unlinks
                .entry(*unlink)
                .or_insert(reason.clone());
        }
    }
    // FreeBSD observes an in-watch chflags twice: the shim's pre-state
    // snapshot and kqueue's before/after MetadataChange. Pair each helper
    // event with at most one earlier shim event and drop the shim copy so
    // the same RestoreFlags is not planned, executed and counted twice.
    class.paired_flags_shims = {
        let mut chronological = live.clone();
        chronological.reverse();
        crate::plan_forward::paired_flags_shim_events(&chronological)
    };

    class.dropped_events.extend(covered_capture_gaps(&live));
    for (unlink, reason) in kernel_births.unproved {
        class.dropped_events.remove(&unlink);
        class.refused_unlinks.entry(unlink).or_insert(reason);
    }

    class
        .proved_creates
        .extend(shim_births.creates.keys().copied());
    for ev in &live {
        if let Some(reason) = shim_births.refused.get(&ev.id) {
            nodes.push(PlanNode {
                op: InverseOp::Refuse {
                    class: "ambiguous-generation".into(),
                    reason: reason.clone(),
                    remediation: None,
                },
                cohort: 0,
                conflict: None,
            });
        } else if !matches!(&ev.kind,
            CaptureEventKind::TreeOp(TreeOp::Create { path, .. } | TreeOp::Symlink { path, .. }
                | TreeOp::Link { target: path, .. })
                if absent_births.iter().any(|dir| path.starts_with(dir)))
        {
            emit_unless_skipped(ev, probe, store, &class, &mut nodes, &mut warnings);
        }
    }
    // Independently proved live transfers operate on the post-command
    // bindings. The remaining nodes may stage directories for older effects.
    let mut remaining = nodes.split_off(transfer_nodes);
    bracket_born_dirs(&live, &shim_births.creates, probe, &mut remaining);
    nodes.append(&mut remaining);
    for ev in &live {
        if let CaptureEventKind::TreeOp(TreeOp::Create {
            path, inode, kind, ..
        }) = &ev.kind
            && let Some(&parent) = shim_births.creates.get(&ev.id)
        {
            let mut unlinks = nodes.iter().enumerate().skip(transfer_nodes).filter(|(_, node)| {
                matches!(&node.op, InverseOp::Unlink { path: removed } if removed == path)
            });
            if let Some((index, _)) = unlinks.next()
                && unlinks.next().is_none()
            {
                entry_guards.entry(index).or_insert_with(|| {
                    vec![EntryGuard {
                        path: path.clone(),
                        parent,
                        expected: EntryBinding::Present {
                            inode: *inode,
                            kind: *kind,
                        },
                    }]
                });
            }
        }
    }
    for (event, binding) in displaced {
        let guards = vec![
            EntryGuard {
                path: binding.from.clone(),
                parent: binding.source_parent,
                expected: EntryBinding::Absent,
            },
            EntryGuard {
                path: binding.to.clone(),
                parent: binding.dest_parent,
                expected: EntryBinding::Absent,
            },
        ];
        emit_displaced_image(
            &mut nodes,
            &mut entry_guards,
            guards,
            binding.dest_parent,
            event,
        );
    }

    let mut missing_required = HashSet::new();
    for path in absent_births {
        let needed = nodes.iter().any(|node| {
            let op = &node.op;
            paths.is_none_or(|glob| op.primary_path().is_none_or(|p| glob.is_match(p)))
                && inverse_paths(op).any(|operand| operand.starts_with(path))
        });
        if needed {
            missing_required.insert(path);
            nodes.push(PlanNode {
                op: InverseOp::Refuse {
                    class: "missing-born-entry".into(),
                    reason: format!(
                        "An inverse requires {}, which is already absent.",
                        path.display()
                    ),
                    remediation: None,
                },
                cohort: 0,
                conflict: None,
            });
        } else if paths.is_none_or(|glob| {
            live.iter()
                .filter_map(|event| event_path(event))
                .any(|entry| entry.starts_with(path) && glob.is_match(entry))
                || nodes.iter().enumerate().any(|(index, node)| {
                    node.op
                        .primary_path()
                        .is_some_and(|entry| glob.is_match(entry))
                        && entry_guards
                            .get(&index)
                            .is_some_and(|guards| guards.iter().any(|guard| guard.path == path))
                })
        }) {
            warnings.push(PlanWarning::AlreadyAbsent {
                path: path.to_owned(),
            });
        }
    }
    // DR-14: partition nodes into cohorts so the orchestrator's
    // `run_parallel` only runs commuting ops concurrently. Without
    // this pass every node would land in cohort 0 and the parallel
    // path would race conflicting ops on the same path/inode.
    crate::cohort::assign_cohorts(&mut nodes);
    let mut blocked_by_transfer =
        blocked_transfer_inverses(&live, &shim_births.refused, &nodes, &entry_guards);
    if !shim_births.unbound_alias_removals.is_empty() {
        blocked_by_transfer.extend(blocked_transfer_inverses(
            &live,
            &shim_births.unbound_alias_removals,
            &nodes,
            &entry_guards,
        ));
    }
    blocked_by_transfer.extend(dependent_inverses(
        missing_required,
        HashSet::new(),
        &nodes,
        &entry_guards,
    ));
    blocked_by_transfer.sort_unstable();
    blocked_by_transfer.dedup();

    UndoPlan {
        command,
        nodes,
        warnings,
        entry_guards,
        blocked_by_transfer,
    }
}

fn absent_births<'a>(
    events: &[&'a CaptureEvent],
    bindings: &std::collections::HashMap<crate::EventId, InodeRef>,
    probe: &dyn StateProbe,
) -> std::collections::BTreeSet<&'a Path> {
    // Journaled departures have their own inverses. An omitted departure
    // supplies no authority to recreate a missing entry or stage its children.
    let departures: HashSet<_> = events
        .iter()
        .filter_map(|row| match &row.kind {
            CaptureEventKind::TreeOp(TreeOp::Unlink { path, inode, .. }) => Some((path, *inode)),
            CaptureEventKind::TreeOp(TreeOp::Rename { from, inode, .. }) => Some((from, *inode)),
            _ => None,
        })
        .collect();
    events
        .iter()
        .filter_map(|row| {
            let CaptureEventKind::TreeOp(TreeOp::Create { path, inode, .. }) = &row.kind else {
                return None;
            };
            let &parent = bindings.get(&row.id)?;
            (!departures.contains(&(path, *inode))
                && matches!(probe.checked_stat(path), Ok(None))
                && probe.checked_parent_identity(path).ok().flatten() == Some(parent))
            .then_some(path.as_path())
        })
        .collect()
}

fn inverse_paths(op: &InverseOp) -> impl Iterator<Item = &Path> {
    let other = match op {
        InverseOp::Rename { from, .. } => Some(from.as_path()),
        InverseOp::CreateHardlink { source, .. } => Some(source.as_path()),
        _ => None,
    };
    [op.primary_path(), other].into_iter().flatten()
}

fn blocked_transfer_inverses(
    events: &[&CaptureEvent],
    refused: &std::collections::HashMap<crate::EventId, String>,
    nodes: &[PlanNode],
    guards: &BTreeMap<usize, Vec<EntryGuard>>,
) -> Vec<usize> {
    let mut paths = HashSet::new();
    let mut inodes = HashSet::new();
    for event in events
        .iter()
        .filter(|event| refused.contains_key(&event.id))
    {
        if let CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode }) = &event.kind {
            paths.extend([from.as_path(), to.as_path()]);
            inodes.extend(Some(*inode).filter(|inode| inode.inode != 0));
        } else if let CaptureEventKind::TreeOp(
            TreeOp::Unlink { path, .. } | TreeOp::Create { path, .. },
        ) = &event.kind
        {
            paths.insert(path);
        }
    }
    for event in events {
        match &event.kind {
            CaptureEventKind::TreeOp(TreeOp::Create { path, inode, .. })
                if inodes.contains(inode) =>
            {
                paths.insert(path);
            }
            CaptureEventKind::TreeOp(TreeOp::Link { target, source })
                if inodes.contains(source) =>
            {
                paths.insert(target);
            }
            _ => {}
        }
    }
    dependent_inverses(paths, inodes, nodes, guards)
}

fn dependent_inverses<'a>(
    mut paths: HashSet<&'a Path>,
    mut inodes: HashSet<InodeRef>,
    nodes: &'a [PlanNode],
    guards: &'a BTreeMap<usize, Vec<EntryGuard>>,
) -> Vec<usize> {
    if paths.is_empty() {
        return Vec::new();
    }

    let mut blocked = HashSet::new();
    loop {
        let before = (paths.len(), inodes.len());
        for (index, node) in nodes.iter().enumerate() {
            let op = &node.op;
            let guarded_paths = || {
                guards
                    .get(&index)
                    .into_iter()
                    .flatten()
                    .map(|guard| guard.path.as_path())
            };
            let has_second_path = matches!(
                op,
                InverseOp::Rename { .. } | InverseOp::CreateHardlink { .. }
            );
            let by_inode = op
                .primary_inode()
                .is_some_and(|inode| inodes.contains(&inode));
            if by_inode
                || inverse_paths(op)
                    .chain(guarded_paths())
                    .any(|path| paths.iter().any(|entry| paths_overlap(path, entry)))
            {
                blocked.insert(index);
                if has_second_path
                    || by_inode
                    || op
                        .primary_path()
                        .is_some_and(|path| paths.iter().any(|entry| path.starts_with(entry)))
                {
                    inodes.extend(op.primary_inode().filter(|inode| inode.inode != 0));
                }
                // Moving a binding, or giving it another name, spreads the
                // dependency to both endpoints. A plain ancestor operation
                // is skipped without blocking unrelated siblings.
                if by_inode
                    || has_second_path
                    || matches!(
                        op,
                        InverseOp::RecreatePath {
                            kind: FileKind::Directory,
                            ..
                        } | InverseOp::EnsureDir { .. }
                    )
                {
                    paths.extend(inverse_paths(op));
                }
                // A guarded transfer and its alias unlinks share a binding.
                if guards.get(&index).is_some_and(|guards| guards.len() > 1) {
                    paths.extend(inverse_paths(op).chain(guarded_paths()));
                }
            }
        }
        if before == (paths.len(), inodes.len()) {
            break;
        }
    }
    let mut blocked: Vec<_> = blocked.into_iter().collect();
    blocked.sort_unstable();
    blocked
}

pub(crate) fn emit_displaced_image(
    nodes: &mut Vec<PlanNode>,
    entry_guards: &mut BTreeMap<usize, Vec<EntryGuard>>,
    guards: Vec<EntryGuard>,
    parent: InodeRef,
    event: &CaptureEvent,
) {
    let CaptureEventKind::FilePreImage {
        inode,
        path,
        blob,
        meta,
        ..
    } = &event.kind
    else {
        unreachable!("entry resolver selected a non-image event");
    };
    entry_guards.insert(nodes.len(), guards);
    nodes.push(PlanNode {
        op: InverseOp::RestoreContent {
            inode: *inode,
            path: path.to_owned(),
            blob: *blob,
        },
        cohort: 0,
        conflict: None,
    });
    entry_guards.insert(
        nodes.len(),
        vec![EntryGuard {
            path: path.to_owned(),
            parent,
            expected: EntryBinding::Restored { blob: *blob },
        }],
    );
    nodes.push(PlanNode {
        op: InverseOp::RestoreMetadata {
            inode: *inode,
            path: path.to_owned(),
            target: meta.clone(),
        },
        cohort: 0,
        conflict: None,
    });
}

/// #214, #215: directories undo has to pass through but no op recreates.
///
/// The executor never makes a missing parent at the umask (#214). A
/// directory whose removal the command journaled gets its RecreatePath
/// from the per-event pass, but some have no inverse of their own:
///
/// - one the command created and removed is scratch, yet undo can pass
///   through it: `mkdir d; mv existing/f d/; rm -rf d` restores `d/f`
///   and moves it back to `existing/f` (#215);
/// - one whose Create and Unlink a rename shape folded away (BSD's
///   dir-diff Creates under a renamed tree).
///
/// For each such directory with a journaled mode (its removal's, else
/// for a directory the command made, its mkdir's), an `EnsureDir` with
/// that mode goes right before the first op under it. A directory
/// the command created also gets a `RemoveBornDir` after its last use
/// and ahead of any later ancestor removal. A removal is looked up at the path it was journaled
/// at and at that path mapped back through earlier renames of its
/// ancestors, since ops can land at either.
fn bracket_born_dirs(
    live: &[&CaptureEvent],
    proved_creates: &std::collections::HashMap<crate::EventId, InodeRef>,
    probe: &dyn StateProbe,
    nodes: &mut Vec<PlanNode>,
) {
    use crate::metadata::FileKind;

    // Chronological.
    let events: Vec<&CaptureEvent> = live.iter().rev().copied().collect();
    let mut removed: Vec<(PathBuf, u32)> = Vec::new();
    let mut born: Vec<PathBuf> = Vec::new();
    let mut unproved_creates = HashSet::new();
    let mut unproved_removed = std::collections::BTreeSet::new();
    let mut created_mode: std::collections::BTreeMap<PathBuf, u32> =
        std::collections::BTreeMap::new();
    for (i, e) in events.iter().enumerate() {
        match &e.kind {
            CaptureEventKind::TreeOp(TreeOp::Create {
                path,
                inode,
                kind: FileKind::Directory,
                ..
            }) if !proved_creates.contains_key(&e.id) && inode.inode != 0 => {
                unproved_creates.insert((path, *inode));
            }
            CaptureEventKind::TreeOp(TreeOp::Unlink {
                path,
                inode,
                kind: FileKind::Directory,
                ..
            }) if unproved_creates.contains(&(path, *inode)) => {
                unproved_removed.insert(path);
            }
            _ => {}
        }
        let (path, mode, is_create) = match &e.kind {
            CaptureEventKind::TreeOp(TreeOp::Unlink {
                path,
                kind: FileKind::Directory,
                mode,
                ..
            }) => (path, *mode, false),
            CaptureEventKind::TreeOp(TreeOp::Create {
                path,
                kind: FileKind::Directory,
                mode,
                ..
            }) if proved_creates.contains_key(&e.id) => (path, *mode, true),
            _ => continue,
        };
        let mut names = vec![path.clone()];
        let mut back = path.clone();
        for earlier in events[..i].iter().rev() {
            if let CaptureEventKind::TreeOp(TreeOp::Rename { from, to, .. }) = &earlier.kind
                && let Ok(rest) = back.strip_prefix(to)
            {
                back = if rest.as_os_str().is_empty() {
                    from.clone()
                } else {
                    from.join(rest)
                };
                names.push(back.clone());
            }
        }
        for n in names {
            if is_create {
                if !born.contains(&n) {
                    born.push(n.clone());
                }
                created_mode.insert(n, mode);
            } else {
                removed.push((n, mode));
            }
        }
    }
    // The last journaled removal of a path wins.
    let mut mode_of: std::collections::BTreeMap<PathBuf, u32> = std::collections::BTreeMap::new();
    let mut order: Vec<PathBuf> = Vec::new();
    for (p, m) in removed {
        if mode_of.insert(p.clone(), m).is_none() {
            order.push(p);
        }
    }
    // A born directory whose removal came without a kind or mode (the
    // LSM tier holds no fd on a directory made mid-command, so its
    // rmdir races and is journaled as a marker) uses the mode its mkdir
    // journaled. That mode is journaled too, and the scratch directory
    // is removed again at the end.
    for (p, m) in created_mode {
        if let std::collections::btree_map::Entry::Vacant(v) = mode_of.entry(p.clone()) {
            v.insert(m);
            order.push(p);
        }
    }
    // Shallow first, so a parent's EnsureDir is placed before its child's.
    order.sort_by_key(|d| d.components().count());

    let strictly_under = |op: &InverseOp, dir: &Path| -> bool {
        let under = |p: &Path| p != dir && p.starts_with(dir);
        match op {
            InverseOp::Rename { from, to } => under(from) || under(to),
            InverseOp::CreateHardlink { source, target } => under(source) || under(target),
            other => other.primary_path().is_some_and(under),
        }
    };
    let names = |op: &InverseOp, dir: &Path| -> bool {
        match op {
            InverseOp::Rename { from, to } => from == dir || to == dir,
            InverseOp::EnsureDir { .. } => false,
            other => other.primary_path() == Some(dir),
        }
    };
    let mut removals = Vec::new();
    for dir in &order {
        let Some(first) = nodes.iter().position(|n| strictly_under(&n.op, dir)) else {
            continue;
        };
        let earlier = &nodes[..first];
        if earlier.iter().any(|n| {
            matches!(
                &n.op,
                InverseOp::RecreatePath { path, .. } | InverseOp::EnsureDir { path, .. }
                    if path == dir
            ) || matches!(&n.op, InverseOp::Rename { to, .. } if to == dir)
        }) {
            continue;
        }
        // Present now and untouched by any op ahead of the first one
        // under it: nothing to put back.
        if probe.exists(dir) && !earlier.iter().any(|n| names(&n.op, dir)) {
            continue;
        }
        nodes.insert(
            first,
            PlanNode {
                op: InverseOp::EnsureDir {
                    path: dir.clone(),
                    mode: mode_of[dir],
                },
                cohort: 0,
                conflict: None,
            },
        );
        if born.contains(dir) && !nodes.iter().any(|n| names(&n.op, dir)) {
            removals.push(dir.clone());
        }
    }
    // A required removal of an ancestor needs the scratch subtree gone
    // by then. Also clean up before a later rename takes that ancestor away.
    removals.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for dir in removals {
        let last_child = nodes.iter().rposition(|n| strictly_under(&n.op, &dir));
        let first_later = last_child.map_or(0, |i| i + 1);
        let before_ancestor = nodes
            .iter()
            .enumerate()
            .skip(first_later)
            .find_map(|(i, n)| {
                let ancestor = match &n.op {
                    InverseOp::Unlink { path } | InverseOp::RemoveBornDir { path } => path,
                    InverseOp::Rename { from, .. } => from,
                    _ => return None,
                };
                (dir != *ancestor && dir.starts_with(ancestor)).then_some(i)
            });
        nodes.insert(
            before_ancestor.unwrap_or(nodes.len()),
            PlanNode {
                op: InverseOp::RemoveBornDir { path: dir },
                cohort: 0,
                conflict: None,
            },
        );
    }
    for dir in unproved_removed {
        if probe.exists(dir) || born.contains(dir) {
            continue;
        }
        let retained = nodes.iter().enumerate().any(|(index, node)| {
            matches!(&node.op, InverseOp::RestoreContent {path: child, .. }
                if child.starts_with(dir) && !nodes[index + 1..].iter().any(|later| match &later.op {
                    InverseOp::Rename { from, .. } => child.starts_with(from),
                    InverseOp::Unlink { path } | InverseOp::RemoveBornDir { path } => child.starts_with(path),
                    _ => false,
                }))
        });
        if retained {
            nodes.push(PlanNode {
                op: InverseOp::Refuse {
                    class: "unproved-retained-directory".into(),
                    reason: format!("Restoring the saved children of {} leaves a directory whose creation was not proved.", dir.display()),
                    remediation: None,
                },
                cohort: 0,
                conflict: None,
            });
        }
    }
}

/// L5 (review of #232, item 2): a shim capture-gap marker for `P` says
/// the shim could not read `P` before a write. Another tier may have:
/// when the command journaled a content pre-image of `P` that the shim
/// did not capture, undo restores the earliest pre-image of `P`
/// whichever open it came from, so the gap is covered and its refusal
/// is dropped. Otherwise the refusal stands.
///
/// Which pre-image covers which gap. Undo restores the earliest
/// pre-image of a path, so only that one is weighed. It covers the gap
/// when it holds the file's state from before the gapped write:
///
/// - it was journaled no later than the gap (an earlier open captured
///   the pre-command bytes), or
/// - (review of #232 medium review, item 1) its captured mtime is more
///   than [`GAP_MTIME_MARGIN_NANOS`] older than the daemon's wall clock
///   when it stamped the gap. The shim's note is stamped before the
///   write runs, while a kernel tier's capture of the same open is
///   stamped later, on receipt, so journal order cannot pair them. The
///   gapped write sets the file's mtime to a time after the gap was
///   stamped, so a capture taken after that write never passes. The
///   margin absorbs coarse filesystem timestamps; a file modified
///   within it just before the command keeps its refusal.
fn covered_capture_gaps(live: &[&CaptureEvent]) -> Vec<crate::events::EventId> {
    let mut earliest: std::collections::HashMap<&Path, (crate::time::TimePoint, i128)> =
        std::collections::HashMap::new();
    for e in live {
        if let CaptureEventKind::FilePreImage {
            path, source, meta, ..
        } = &e.kind
            && source.has_content()
            && !source.is_shim()
        {
            let this = (e.ts, meta.mtime_unix_nanos);
            earliest
                .entry(path.as_path())
                .and_modify(|cur| {
                    if this.0 < cur.0 {
                        *cur = this;
                    }
                })
                .or_insert(this);
        }
    }
    live.iter()
        .filter(|e| match &e.kind {
            CaptureEventKind::CaptureRefused { class, path, .. } if class == "capture-gap" => {
                earliest.get(path.as_path()).is_some_and(|(ts, mtime)| {
                    let stamped = i128::from(e.ts.wallclock_unix_nanos);
                    *ts <= e.ts
                        || (stamped > 0 && *mtime > 0 && *mtime + GAP_MTIME_MARGIN_NANOS < stamped)
                })
            }
            _ => false,
        })
        .map(|e| e.id)
        .collect()
}

/// See [`covered_capture_gaps`].
const GAP_MTIME_MARGIN_NANOS: i128 = 1_000_000_000;

fn emit_unless_skipped(
    ev: &CaptureEvent,
    probe: &dyn StateProbe,
    store: &dyn PlannerStore,
    class: &EventClassification,
    nodes: &mut Vec<PlanNode>,
    warnings: &mut Vec<PlanWarning>,
) {
    // L3: decided per event, because one path can hold several
    // generations within a command.
    if class.dropped_events.contains(&ev.id) {
        return;
    }
    if let Some(reason) = class.refused_unlinks.get(&ev.id) {
        nodes.push(PlanNode {
            op: InverseOp::Refuse {
                class: "unproven-move".to_string(),
                reason: reason.clone(),
                remediation: None,
            },
            cohort: 0,
            conflict: None,
        });
        return;
    }
    // W01.B.fix-rename-coalescing: skip the entire event if the
    // path is transient (Create+PreImage+Unlink AND gone at undo).
    if let Some(p) = event_path(ev)
        && class.transient_paths.contains(p)
    {
        return;
    }
    // W09.20: skip the entire event for the LIVE side of a
    // hardlink-aliased inode. bar in `ln foo bar; rm foo`
    // generated spurious FilePreImage + Unlink events (kqueue
    // NOTE_DELETE fires on every fd opened on the inode, not just
    // the unlinked-name fd), but bar is currently correct on
    // disk — emit nothing and leave it alone. The dead-side
    // events (foo) emit one CreateHardlink that aliases foo back
    // to bar.
    if let Some(p) = event_path(ev)
        && class.hardlink_live_paths.contains(p)
        && !is_flags_only_event(ev)
    {
        return;
    }
    emit_for_event(ev, probe, store, class, nodes, warnings);
}

/// M3 (#216): rows journaled before `ShimXattrPreMutation` existed hold an
/// xattr snapshot as a `ShimPreMutation` record whose blob is the empty
/// placeholder while the file it names has bytes. Planned as content they
/// truncate the file. A real content capture of a non-empty file never has
/// the empty blob, so such a row is re-tagged as the xattr record it is.
fn upgrade_legacy_xattr_record(ev: &mut CaptureEvent) {
    if let CaptureEventKind::FilePreImage {
        blob, meta, source, ..
    } = &mut ev.kind
        && matches!(source, FilePreImageSource::ShimPreMutation)
        && meta.size > 0
        && blob.as_bytes() == blake3::hash(b"").as_bytes()
    {
        *source = FilePreImageSource::ShimXattrPreMutation;
    }
}

/// Flags mutations apply to an inode, not one directory entry. A kqueue
/// unlink can mark a surviving hardlink alias as noise, but an explicit
/// chflags snapshot on that alias remains a real mutation and must survive
/// the hardlink-live event filter.
fn is_flags_only_event(ev: &CaptureEvent) -> bool {
    match &ev.kind {
        CaptureEventKind::FilePreImage { source, .. } => {
            // xattrs live on the inode too (#216).
            matches!(
                source,
                FilePreImageSource::ShimFlagsPreMutation | FilePreImageSource::ShimXattrPreMutation
            )
        }
        CaptureEventKind::MetadataChange { before, after, .. } => before.only_flags_changed(after),
        _ => false,
    }
}

/// Output of [`classify_replace_paths`].
#[derive(Debug, Default)]
struct EventClassification {
    atomic_replace_paths: HashSet<PathBuf>,
    transient_paths: HashSet<PathBuf>,
    proved_creates: HashSet<crate::EventId>,
    rename_subsumed_creates: HashSet<PathBuf>,
    /// M03.x.OPEN-UNDO — paths that have BOTH a `FilePreImage` AND a
    /// `TreeOp::Create` in the same command, but NO matching
    /// `TreeOp::Unlink`. This is the FSEvents-coexistence race on
    /// macOS: ES correctly emits `FilePreImage` for an
    /// `open(O_WRONLY)` against an existing file; FSEvents spuriously
    /// emits a `TreeOp::Create` for the same path (the kernel sets
    /// `ItemCreated` on the inode's flag bitmask for files created in
    /// the recent past, even past the FSEvents stream start). Without
    /// suppression the planner emits `RestoreContent + Unlink` and
    /// the latter wins on apply → file ends up deleted instead of
    /// restored. The FilePreImage's existence is authoritative
    /// evidence that the file existed pre-command; suppress the
    /// spurious Create's `Unlink` inverse.
    spurious_creates_with_preimage: HashSet<PathBuf>,
    /// W09.20 — paths that share an inode with another path AND
    /// still exist on disk at undo time. The pre-mutation events for
    /// these paths are spurious noise from kqueue NOTE_DELETE firing
    /// on every fd opened on the inode (not just the unlinked-name
    /// fd). Skip ALL inverses for live aliases — they're correct
    /// on disk.
    hardlink_live_paths: HashSet<PathBuf>,
    /// W09.20 — paths that share an inode with a `hardlink_live_paths`
    /// entry AND are NOT currently on disk. The unlinked-name half
    /// of a hardlink pair. Maps each dead path → the surviving alias
    /// the planner will hardlink it back to. Suppresses the dead
    /// path's normal RecreatePath/RestoreContent inverses; emits a
    /// single CreateHardlink instead.
    hardlink_dead_to_source: std::collections::HashMap<PathBuf, PathBuf>,
    /// L4b - device captures keyed by the id of the `Unlink` each one
    /// pairs with exactly (see [`pair_device_nodes`]).
    device_nodes: std::collections::HashMap<crate::events::EventId, crate::metadata::DeviceNode>,
    /// Shim chflags snapshots already covered by a kqueue
    /// `MetadataChange` for the same inode and pre-value.
    paired_flags_shims: HashSet<crate::events::EventId>,
    /// Events with no inverse: duplicate reports, unlinks a pre-image
    /// already covers, renames that did not happen, and what a refused
    /// move or a scratch entry leaves over.
    dropped_events: HashSet<crate::events::EventId>,
    /// Unlinks of moved data that undo cannot prove it can restore;
    /// each becomes a Refuse node with this reason.
    refused_unlinks: std::collections::HashMap<crate::events::EventId, String>,
    uncaptured_first_unlinks: HashSet<crate::EventId>,
}

fn classify_replace_paths(events: &[&CaptureEvent], probe: &dyn StateProbe) -> EventClassification {
    let disproved = disproved_renames(events, probe);
    let mut creates: HashSet<PathBuf> = HashSet::new();
    let mut unlinks: HashSet<PathBuf> = HashSet::new();
    let mut pre_images: HashSet<PathBuf> = HashSet::new();
    let mut rename_destinations: HashSet<PathBuf> = HashSet::new();
    // G01.B.3 — paths whose FilePreImage carries a strong "pre-command
    // snapshot" guarantee (set by capture paths that walk the watched
    // subtree at PreExec, like W02.B's LiveBaseline on FreeBSD). The
    // line-256 transient safety-net deliberately fires for the
    // Create+Unlink+PreImage shape when the pre-image is in-command
    // mid-state (correct on Linux's touch+echo+rm where the file
    // didn't exist pre-command). On BSD that same event shape can
    // arise from atomic-rename racing dir-diff for a file that DID
    // exist pre-command — and the captured bytes are genuinely
    // pre-command. The discriminator lets the classifier override
    // transient → atomic_replace in that case without changing
    // Linux behavior (LSM captures have source=Other).
    let mut pre_command_pre_images: HashSet<PathBuf> = HashSet::new();
    // W09.20 — collect (dev, inode) → set of paths from Unlink events
    // so we can detect hardlink groups: same inode appearing under
    // multiple names.
    let mut paths_by_inode: std::collections::HashMap<crate::inode::InodeRef, HashSet<PathBuf>> =
        std::collections::HashMap::new();
    // G01.5 — reverse map for the W09.5 atomic-replace branch's
    // hardlink-aware guard. When an unlinked path's captured inode
    // is part of a multi-name group (i.e. a hardlink alias), we
    // need to defer to the W09.20 CreateHardlink classifier
    // instead of forcing atomic_replace.
    let mut unlinks_with_inode: std::collections::HashMap<PathBuf, crate::inode::InodeRef> =
        std::collections::HashMap::new();
    for ev in events {
        match &ev.kind {
            CaptureEventKind::FilePreImage { path, source, .. } => {
                if source.has_content() {
                    // A flags-only shim event carries inline bytes solely
                    // because it reuses the FilePreImage wire. Treating it
                    // as a content preimage would suppress real Create or
                    // Rename inverses in mixed commands.
                    pre_images.insert(path.clone());
                    if source.is_trusted_pre_mutation() {
                        pre_command_pre_images.insert(path.clone());
                    }
                }
            }
            CaptureEventKind::TreeOp(TreeOp::Create { path, .. }) => {
                creates.insert(path.clone());
            }
            CaptureEventKind::TreeOp(TreeOp::Unlink { path, inode, .. }) => {
                unlinks.insert(path.clone());
                // W09.20 — only index real inodes. The shim's
                // Unlink path uses (0, 0) as a sentinel (it doesn't
                // know the inode of the path it intercepted), and
                // multiple unrelated shim-Unlinks under sentinel
                // (0, 0) would falsely appear as a "hardlink group"
                // in the classifier. Real inodes come from the
                // helper's kqueue NOTE_DELETE flow, which is the
                // only signal that meaningfully detects hardlink
                // aliasing.
                if inode.dev != 0 || inode.inode != 0 {
                    paths_by_inode
                        .entry(*inode)
                        .or_default()
                        .insert(path.clone());
                    unlinks_with_inode.insert(path.clone(), *inode);
                }
            }
            // AR01.1 follow-up: the Linux LSM `inode_rename` hook is
            // emitted by the helper as a single TreeOp::Rename plus a
            // CapturedPreImage(is_delete=true) for the clobbered
            // destination -- i.e. PreImage + Unlink on the destination
            // path with NO accompanying Create. The W01.B classifier
            // (Create + PreImage + Unlink) missed this shape and the
            // planner fell through to per-event inverses (RestoreContent +
            // RecreatePath + ReverseRename) which raced ordering at
            // apply time and intermittently deleted the destination
            // outright. Treating the rename's destination identically
            // to a Create for classification purposes closes the gap.
            CaptureEventKind::TreeOp(TreeOp::Rename { to, .. }) => {
                if !disproved.contains(&ev.id) {
                    rename_destinations.insert(to.clone());
                }
            }
            _ => {}
        }
    }
    // L4b - one place decides which device Unlink a capture belongs to;
    // Provenance's dedup keeps that one. Both L4b passes work in journal
    // order (ts, id); sort once.
    let mut chrono: Vec<&CaptureEvent> = events.to_vec();
    chrono.sort_by_key(|e| (e.ts, e.id));
    let (device_nodes, duplicate_device_unlinks) = device_pairing(&chrono);
    let paired: HashSet<crate::events::EventId> = device_nodes.keys().copied().collect();
    let provenance = Provenance::from_events(events, &disproved, &paired);
    let mut atomic = HashSet::new();
    let mut transient = HashSet::new();
    for p in creates.iter().chain(rename_destinations.iter()) {
        if !unlinks.contains(p) {
            continue;
        }
        // L3: a rename moved pre-command data onto `p` and a later
        // unlink removed it (`mv f build/; rm -rf build`). The
        // unlink's pre-image is that data, and the rename has to run
        // backwards after it is recreated, so leave all three events
        // to their per-event inverses. Neither the transient nor the
        // atomic-replace shape applies: both drop the reverse rename.
        if provenance.unlinked_moved_data.contains(p) {
            continue;
        }
        // Three shapes (two transient, one atomic) for paths with BOTH
        // Create AND Unlink events in the same command:
        //   - Create + Unlink, NO pre-image → pure scratch (e.g.
        //     .git/index.lock that never had prior content). Inverse
        //     is a no-op.
        //   - Create + Unlink + pre-image, path GONE at undo → file
        //     existed, was renamed away, never restored. Same no-op.
        //   - Create + Unlink + pre-image, path EXISTS at undo →
        //     atomic-replace: restore bytes over the current inode,
        //     suppress Tree-op inverses (which would rmdir/recreate
        //     and conflict with the new inode).
        if !pre_images.contains(p) {
            transient.insert(p.clone());
            continue;
        }
        if probe.stat(p).is_some() {
            atomic.insert(p.clone());
            continue;
        }
        // G01.3: path GONE at undo but parent dir exists →
        // still atomic_replace IF this is a rename destination
        // (the `git stash drop` shape: rename overwrites a file
        // with a captured pre-image, then later code deletes the
        // result). RestoreContent recreates the original from the
        // captured blob; ReverseRename + RecreatePath would fail.
        //
        // We deliberately do NOT extend to the pure
        // Create+Unlink+PreImage shape (e.g. touch+echo+rm in one
        // command). For that case the captured pre-image is the
        // file's IN-COMMAND content — not a pre-command snapshot —
        // and the user's expected post-undo state is "file
        // absent", i.e. transient.
        //
        // G01.B.3: the transient classification above bakes in
        // "captured pre-image == in-command bytes". That holds for
        // Linux's LSM-intercepted touch+echo+rm. It does NOT hold
        // for BSD's W02.B LiveBaseline path where the pre-image is
        // populated at PreExec from the watched subtree, then
        // promoted on first modification — by construction the
        // bytes are pre-command. When any FilePreImage for this
        // path carries `source = BaselineCachePromote`, the
        // pre-image IS a faithful pre-command snapshot and we
        // restore via atomic_replace (parent dir must be alive,
        // matching the rename-destination branch's same shape
        // requirement). Linux is unaffected — LSM captures emit
        // source=Other and the existing transient path fires.
        let is_rename_destination = rename_destinations.contains(p);
        let has_pre_command_snapshot = pre_command_pre_images.contains(p);
        let parent_alive = p
            .parent()
            .filter(|pp| !pp.as_os_str().is_empty())
            .and_then(|pp| probe.stat(pp))
            .is_some();
        if (is_rename_destination || has_pre_command_snapshot) && parent_alive {
            atomic.insert(p.clone());
        } else {
            transient.insert(p.clone());
        }
    }
    // Additional transient shape: pure TreeOp::Create whose path is
    // GONE at undo time. The capture layer's rename pairing on BSD
    // isn't always able to emit TreeOp::Unlink for the rename source
    // (kqueue races between the two NOTE_WRITE events on the parent
    // dir — the source disappearance can get coalesced into the
    // destination's appearance). Without this rule, the planner emits
    // an Unlink inverse for a path that's already gone, and the
    // orchestrator reports ConflictMissing at undo time. Real-world
    // example: git renames .git/index.lock → .git/index; the pump
    // captures only Create(index.lock), missing its Unlink. The user's
    // expectation is the lock path stays gone — same as transient.
    for p in &creates {
        if unlinks.contains(p) {
            continue;
        }
        if probe.stat(p).is_none() {
            transient.insert(p.clone());
        }
    }
    // M03.x.OPEN-UNDO — Create + PreImage with NO Unlink, path EXISTS
    // at undo. This is the FSEvents-on-macOS race: ES correctly
    // emitted FilePreImage for `dd conv=notrunc` (or any open(W)
    // against an existing file), and FSEvents independently emitted
    // TreeOp::Create for the same path because the kernel's
    // ItemCreated flag bit was still set on the inode from a
    // pre-watch-attach creation event. The FilePreImage's existence
    // is authoritative evidence that the file existed pre-command;
    // suppress the Create's Unlink inverse so RestoreContent can
    // rewrite the original bytes without a racing delete.
    //
    // CRITICAL — only suppress when the FilePreImage's source is a
    // TRUSTED pre-mutation snapshot (`BaselineCachePromote` or
    // `EsAuthPreMutation`). BSD's kqueue post-hoc capture emits
    // FilePreImage with source=Other for legitimately-new files
    // (e.g. `cp foo foo.bak` produces Create(foo.bak) +
    // FilePreImage(foo.bak, source=Other) where the captured bytes
    // are the just-cp'd content, NOT pre-command). Suppressing the
    // Create-inverse there would leave a new file behind on undo —
    // the regression that surfaced this guard
    // (`backup-and-modify-undo-fbsd.sh` on PR #122's first run).
    //
    // Guard with `probe.stat(p).is_some()` so we don't suppress the
    // Create-inverse for a path that's now gone (something else
    // deleted it post-create-mid-command; the user's expectation
    // there is "stay gone" via the existing transient rule above).
    let mut spurious_creates_with_preimage: HashSet<PathBuf> = HashSet::new();
    for p in &creates {
        if unlinks.contains(p) {
            continue;
        }
        // pre_command_pre_images is populated only when source is
        // BaselineCachePromote or EsAuthPreMutation — i.e. trusted
        // pre-mutation captures. Generic pre_images (any source)
        // would over-fire on BSD's post-hoc captures.
        if !pre_command_pre_images.contains(p) {
            continue;
        }
        if probe.stat(p).is_some() {
            spurious_creates_with_preimage.insert(p.clone());
        }
    }
    // W06.A.5: Create + Rename(to=path) with NO Unlink → the shim
    // and the kqueue dir-diff both observed the same mv. Surface
    // these to suppress the Create's Unlink-inverse; the Rename's
    // ReverseRename is authoritative.
    //
    // W09.9 extension: directory renames carry their contents.
    // When `mv srcdir dstdir` runs, the kqueue dir-diff sees:
    //   1. dstdir appearing in the parent cwd → Create(dstdir)
    //   2. dstdir/foo.txt, dstdir/bar.txt, ... appearing as entries
    //      in the newly-watched dstdir → Create(dstdir/foo.txt) etc.
    // These child Creates' Unlink inverses would race the Rename's
    // ReverseRename — if Unlinks fire first the children get deleted
    // BEFORE the directory is renamed back, leaving an empty
    // restored srcdir (data loss). Suppress any Create whose path
    // is a strict descendant of a rename destination.
    let mut rename_subsumed_creates: HashSet<PathBuf> = HashSet::new();
    for p in &creates {
        if unlinks.contains(p) {
            continue;
        }
        if rename_destinations.contains(p) {
            rename_subsumed_creates.insert(p.clone());
            continue;
        }
        // Strict descendant of any rename destination — the dir
        // rename inverse will carry it along.
        if p.ancestors()
            .skip(1)
            .any(|a| rename_destinations.contains(a))
        {
            rename_subsumed_creates.insert(p.clone());
        }
    }
    // W06.A.4: Rename(to=path) + PreImage(path) with NO Unlink → the
    // shim captured a pre-image of the rename destination's prior
    // content. Treat as atomic_replace: the RestoreContent inverse
    // from the PreImage restores the right bytes, and the Rename's
    // ReverseRename must be suppressed (it would move the new bytes
    // back to the tmpfile path instead of restoring the dst). This
    // is the `install(1)` / `mv` over-existing shape on FreeBSD.
    for p in &rename_destinations {
        if unlinks.contains(p) {
            continue;
        }
        if !pre_images.contains(p) {
            continue;
        }
        if probe.stat(p).is_some() {
            atomic.insert(p.clone());
        }
    }
    // W09.5: Unlink(P) + PreImage(P) with NO Create and NO Rename
    // AND P exists at undo time → the "unlink-then-create" shape
    // used by tar / cpio / gzip. The shim captured the pre-image at
    // unlink time (W09.5 interposer extension), then a subsequent
    // open(O_CREAT) recreated the path with new bytes — that open's
    // pre-image capture returned None (file gone) so no Create event
    // is journaled. Classify as atomic_replace: the FilePreImage's
    // RestoreContent restores the bytes; the Unlink's RecreatePath
    // inverse is suppressed (would race with RestoreContent or
    // create an empty file racing the restore).
    //
    // G01.3 update: we used to skip the file-gone-at-undo case
    // here, on the theory that `rm foo` undo wanted RecreatePath
    // (empty file with right mode) + RestoreContent (bytes) +
    // RestoreMetadata. Now that the orchestrator's RestoreContent
    // executor creates the target file from blob via tmpfile +
    // rename (G01.3 orchestrator relaxation), RecreatePath is
    // redundant and racy — RestoreContent + RestoreMetadata
    // together create the file with correct bytes and metadata in
    // two ops. Classifying gone-at-undo as atomic_replace
    // suppresses the now-redundant RecreatePath (which would
    // ConflictPhantom once RestoreContent has already created
    // the file). Real-world trigger: `git branch -D feat`
    // unlinks `.git/refs/heads/feat` entirely.
    for p in &unlinks {
        if !pre_images.contains(p) {
            continue;
        }
        if creates.contains(p) || rename_destinations.contains(p) {
            continue;
        }
        // G01.5: classify as atomic_replace regardless of whether
        // path / parent exist at undo time. The executor's
        // RestoreContent now `mkdir -p`s missing parents, so
        // restoring a deeply nested gone-with-gone-parent file
        // succeeds without RecreatePath. Keeping RecreatePath in
        // the plan would race RestoreContent and ConflictPhantom
        // (path already created by whichever fires first).
        //
        // EXCEPT for hardlink groups (W09.20). When the captured
        // inode is shared with another path that's still alive at
        // undo time, the right inverse is CreateHardlink (back to
        // the surviving alias), NOT RestoreContent which would
        // tmpfile+rename a fresh inode and break the alias chain.
        // Detect by walking the unlinked path's captured inode
        // and looking for a sibling in `paths_by_inode`. The
        // dedicated W09.20 hardlink classifier below will then
        // emit the CreateHardlink. If we mis-claim this as
        // atomic_replace, the FilePreImage arm's
        // `hardlink_dead_to_source` guard misses and we lose
        // hardlink-aware restore.
        let is_hardlink_dead = unlinks_with_inode
            .get(p)
            .and_then(|inode| paths_by_inode.get(inode))
            .is_some_and(|siblings| siblings.len() > 1);
        if is_hardlink_dead {
            continue;
        }
        atomic.insert(p.clone());
    }
    // W09.20 — hardlink classification. For each (dev, inode) group
    // with multiple paths (i.e. the original setup had a hardlink
    // alias), check which paths are alive on disk at undo time:
    //   - If ≥1 path is alive, the unlinked path was hardlinked to
    //     it. The dead paths get CreateHardlink inverses pointing
    //     back to the alive path. The alive path(s) get all their
    //     inverses skipped — they're correct on disk already.
    //   - If 0 paths are alive (all aliases were unlinked in the
    //     same command), don't classify as hardlink — fall through
    //     to the per-path RecreatePath + RestoreContent logic.
    //     Restoring inode aliasing in that case is a stage-2
    //     concern (would need post-RecreatePath link(2) chaining).
    let mut hardlink_live_paths: HashSet<PathBuf> = HashSet::new();
    let mut hardlink_dead_to_source: std::collections::HashMap<PathBuf, PathBuf> =
        std::collections::HashMap::new();
    for (captured_inode, paths) in &paths_by_inode {
        if paths.len() < 2 {
            continue;
        }
        // CONSERVATIVE GATE (W09.20.1) — a path qualifies as a live
        // alias ONLY if its CURRENT lstat inode matches the captured
        // inode_ref. Without this, ZFS-on-FreeBSD-14.2 (and likely
        // any FS that aggressively reuses freed st_ino under churn)
        // makes two unrelated event-time inode collisions look like
        // a hardlink group. `patch script.sh` surfaces this on CI:
        // patch's temp+rename sequence produces an Unlink event for
        // the OLD script.sh inode; if that inode is later reused by
        // an unrelated tempfile that gets its own Unlink, both
        // paths land under the same key and the alive-test (just
        // probe.exists) trips on the new script.sh. The current-
        // inode equality check pins the classifier to genuine
        // aliasing — at undo time, a real hardlink survivor still
        // carries the captured inode; a coincidental reuse won't.
        let alive_with_matching_inode: Vec<&PathBuf> = paths
            .iter()
            .filter(|p| match probe.stat(p) {
                Some(s) => s.inode == *captured_inode,
                None => false,
            })
            .collect();
        if alive_with_matching_inode.is_empty() {
            continue;
        }
        let mut alive_sorted: Vec<&PathBuf> = alive_with_matching_inode;
        alive_sorted.sort();
        let source = alive_sorted[0].clone();
        for p in &alive_sorted {
            hardlink_live_paths.insert((*p).clone());
        }
        for p in paths {
            // Dead = not alive WITH the matching inode. A path that
            // exists at undo time but with a different inode (the
            // patch case) is treated as dead-for-this-group, which
            // means the per-path RecreatePath+RestoreContent logic
            // owns its undo — exactly what we want.
            let alive_match = matches!(probe.stat(p), Some(s) if s.inode == *captured_inode);
            if alive_match {
                continue;
            }
            hardlink_dead_to_source.insert(p.clone(), source.clone());
        }
    }
    let mut dropped_events = provenance.dropped_events;
    dropped_events.extend(disproved);
    dropped_events.extend(duplicate_device_unlinks);
    dropped_events.extend(symlink_removal_markers(&chrono));
    let mut seen_paths = HashSet::new();
    let mut uncaptured_first_unlinks = HashSet::new();
    for event in chrono {
        if let CaptureEventKind::TreeOp(TreeOp::Rename { from, to, .. }) = &event.kind {
            seen_paths.extend([from.as_path(), to.as_path()]);
        } else if let Some(path) = event_path(event)
            && seen_paths.insert(path)
            && matches!(event.kind, CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode, kind: FileKind::Regular, mode, ..
            }) if inode.inode != 0 && FileKind::from_mode(mode) == Some(FileKind::Regular))
            && !pre_images.contains(path)
        {
            uncaptured_first_unlinks.insert(event.id);
        }
    }
    EventClassification {
        atomic_replace_paths: atomic,
        transient_paths: transient,
        proved_creates: HashSet::new(),
        rename_subsumed_creates,
        spurious_creates_with_preimage,
        hardlink_live_paths,
        hardlink_dead_to_source,
        device_nodes,
        paired_flags_shims: HashSet::new(),
        dropped_events,
        refused_unlinks: provenance.refused_unlinks,
        uncaptured_first_unlinks,
    }
}

/// Chronological event positions by every path an event names, so a
/// question about one subtree costs its own events, not the journal's.
struct EventPathIndex<'a> {
    chrono: Vec<&'a CaptureEvent>,
    by_path: std::collections::BTreeMap<PathBuf, Vec<usize>>,
}

impl<'a> EventPathIndex<'a> {
    /// `events` is in reverse-chronological order (as `plan` sorts it).
    fn new(events: &[&'a CaptureEvent]) -> Self {
        let chrono: Vec<&CaptureEvent> = events.iter().rev().copied().collect();
        let mut by_path: std::collections::BTreeMap<PathBuf, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (i, ev) in chrono.iter().enumerate() {
            match &ev.kind {
                CaptureEventKind::TreeOp(TreeOp::Rename { from, to, .. }) => {
                    by_path.entry(from.clone()).or_default().push(i);
                    by_path.entry(to.clone()).or_default().push(i);
                }
                CaptureEventKind::TreeOp(TreeOp::Link { target, .. }) => {
                    by_path.entry(target.clone()).or_default().push(i);
                }
                _ => {
                    if let Some(p) = event_path(ev) {
                        by_path.entry(p.clone()).or_default().push(i);
                    }
                }
            }
        }
        Self { chrono, by_path }
    }

    /// Sorted positions of events naming `root` or anything under it,
    /// and of Renames moving an ancestor of `root`.
    fn touching(&self, root: &Path) -> Vec<usize> {
        let mut out: Vec<usize> = btree_subtree(&self.by_path, root)
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect();
        for a in root.ancestors().skip(1) {
            if let Some(ids) = self.by_path.get(a) {
                out.extend(ids.iter().copied().filter(|i| {
                    matches!(
                        self.chrono[*i].kind,
                        CaptureEventKind::TreeOp(TreeOp::Rename { .. })
                    )
                }));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// `root` and the keys under it. `Path` orders by component, so they are
/// contiguous.
fn btree_subtree<'m, V>(
    map: &'m std::collections::BTreeMap<PathBuf, V>,
    root: &'m Path,
) -> impl Iterator<Item = (&'m PathBuf, &'m V)> {
    use std::ops::Bound;
    map.range::<Path, _>((Bound::Included(root), Bound::Unbounded))
        .take_while(move |(p, _)| p.starts_with(root))
}

/// Renames the journal shows did not happen. The shim journals a Rename
/// before the syscall and nothing retracts it, so `mv f /other-fs/g`
/// leaves a Rename behind although rename(2) failed with EXDEV and mv
/// copied instead. A reverse rename of that can never run, and aborts
/// the undo.
///
/// Disproved takes both of: `from` and `to` are on different devices,
/// and a later event shows `from` still held its entry (a pre-image or
/// unlink, with nothing recreated there first). Either alone is not
/// enough: an unjournaled recreate looks like the second, and `st_dev`
/// can differ between capture tiers on one filesystem (btrfs subvolumes)
/// which looks like the first. Without both the Rename stands, and a
/// reverse rename that cannot run is a loud conflict.
fn disproved_renames(
    events: &[&CaptureEvent],
    probe: &dyn StateProbe,
) -> HashSet<crate::events::EventId> {
    let mut out = HashSet::new();
    if !events
        .iter()
        .any(|ev| matches!(ev.kind, CaptureEventKind::TreeOp(TreeOp::Rename { .. })))
    {
        return out;
    }
    let mut dev_by_path: std::collections::BTreeMap<PathBuf, u64> =
        std::collections::BTreeMap::new();
    for ev in events {
        let seen = match &ev.kind {
            CaptureEventKind::FilePreImage { path, inode, .. }
            | CaptureEventKind::TreeOp(TreeOp::Unlink { path, inode, .. }) => Some((path, inode)),
            _ => None,
        };
        if let Some((path, inode)) = seen
            && inode.dev != 0
        {
            dev_by_path.insert(path.clone(), inode.dev);
        }
    }
    let dev_at = |root: &Path| btree_subtree(&dev_by_path, root).next().map(|(_, d)| *d);
    // Chronological position, id and source of each cross-device Rename.
    let mut cross_device = Vec::new();
    for (i, ev) in events.iter().rev().enumerate() {
        let CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode }) = &ev.kind else {
            continue;
        };
        let Some(from_dev) = dev_at(from) else {
            continue;
        };
        let to_dev = dev_at(to)
            .or_else(|| (inode.dev != 0).then_some(inode.dev))
            .or_else(|| probe.stat(to).map(|s| s.inode.dev).filter(|dev| *dev != 0));
        if to_dev.is_some_and(|d| d != from_dev) {
            cross_device.push((i, ev.id, from));
        }
    }
    if cross_device.is_empty() {
        return out;
    }
    let index = EventPathIndex::new(events);
    for (i, id, from) in cross_device {
        for later in index.touching(from).into_iter().filter(|j| *j > i) {
            match &index.chrono[later].kind {
                CaptureEventKind::FilePreImage { source, .. } if source.has_content() => {
                    out.insert(id);
                    break;
                }
                CaptureEventKind::TreeOp(TreeOp::Unlink { .. }) => {
                    out.insert(id);
                    break;
                }
                CaptureEventKind::FilePreImage { .. } => {}
                _ => break,
            }
        }
    }
    out
}

/// One entry's life at a path, from what made it to the next entry
/// there. Capture tiers report out of order and more than once, so the
/// decision waits until every event for the entry has been seen.
#[derive(Debug, Default)]
struct EntryHistory {
    /// A journaled Create, Symlink or Link made it in this command.
    /// Otherwise a Rename moved it here from a path with none.
    born: bool,
    /// The events that made it.
    creates: Vec<crate::events::EventId>,
    /// The renames that brought it here, oldest first.
    renames: Vec<crate::events::EventId>,
    /// Where the last of them moved it from.
    moved_from: Option<PathBuf>,
    /// Content pre-images taken at its path, once there.
    pre_images: Vec<crate::events::EventId>,
    /// One of them is a trusted pre-mutation snapshot: the entry existed
    /// before the command whatever the Create says.
    trusted_pre_image: bool,
    /// L5: an ancestor directory's journaled rename carried it to its
    /// current path (it has no rename of its own for that move).
    carried: bool,
    /// Its unlinks, with the kind each reports. More than one tier can
    /// report the same unlink: the shim's with the (0, 0) inode sentinel
    /// is not merged with the helper's by `journal_unlink_idempotent`.
    unlinks: Vec<(crate::events::EventId, crate::metadata::FileKind)>,
    /// Path at its first unlink.
    unlinked_at: Option<PathBuf>,
}

/// Where the entry at a path came from, replayed in event order.
///
/// The undo-time probe cannot answer this: it says what is on disk now,
/// which cannot tell a scratch file from user data a later step deleted.
#[derive(Debug, Default)]
struct Provenance {
    /// Paths unlinked while they held an entry a rename had moved there
    /// from a path with no Create earlier in the command.
    unlinked_moved_data: HashSet<PathBuf>,
    /// See [`EventClassification::dropped_events`].
    dropped_events: HashSet<crate::events::EventId>,
    /// See [`EventClassification::refused_unlinks`].
    refused_unlinks: std::collections::HashMap<crate::events::EventId, String>,
    /// L4b - device Unlinks a DeviceNodeMeta paired with
    /// ([`device_pairing`]); the no-bytes dedup keeps one of these.
    paired_device_unlinks: HashSet<crate::events::EventId>,
}

impl Provenance {
    /// `events` is in reverse-chronological order (as `plan` sorts it).
    fn from_events(
        events: &[&CaptureEvent],
        disproved: &HashSet<crate::events::EventId>,
        paired_device_unlinks: &HashSet<crate::events::EventId>,
    ) -> Self {
        let mut live: std::collections::BTreeMap<PathBuf, EntryHistory> =
            std::collections::BTreeMap::new();
        let mut out = Self {
            paired_device_unlinks: paired_device_unlinks.clone(),
            ..Self::default()
        };
        for ev in events.iter().rev() {
            match &ev.kind {
                CaptureEventKind::FilePreImage { path, source, .. } if source.has_content() => {
                    if let Some(h) = live.get_mut(path) {
                        h.pre_images.push(ev.id);
                        h.trusted_pre_image |= source.is_trusted_pre_mutation();
                    }
                }
                CaptureEventKind::TreeOp(
                    TreeOp::Create { path, .. }
                    | TreeOp::Symlink { path, .. }
                    | TreeOp::Link { target: path, .. },
                ) => match live.get_mut(path) {
                    // Holding moved data with no unlink since: another
                    // tier reporting the same rename (BSD's dir-diff).
                    Some(h) if !h.born && h.unlinks.is_empty() => {
                        out.dropped_events.insert(ev.id);
                    }
                    _ => {
                        if let Some(old) = live.remove(path) {
                            out.finish(old);
                        }
                        live.insert(
                            path.clone(),
                            EntryHistory {
                                born: true,
                                creates: vec![ev.id],
                                ..EntryHistory::default()
                            },
                        );
                    }
                },
                CaptureEventKind::TreeOp(TreeOp::Rename { from, to, .. }) => {
                    if disproved.contains(&ev.id) {
                        continue;
                    }
                    // The same rename again, with nothing at `from` and
                    // nothing else having happened at `to`: a second tier
                    // reporting it. Its inverse could only conflict.
                    if !live.contains_key(from)
                        && live.get(to).is_some_and(|h| {
                            h.moved_from.as_deref() == Some(from.as_path())
                                && h.unlinks.is_empty()
                                && h.pre_images.is_empty()
                        })
                    {
                        out.dropped_events.insert(ev.id);
                        continue;
                    }
                    // A directory rename carries the tracked entries
                    // under it along.
                    let under: Vec<PathBuf> = btree_subtree(&live, from)
                        .map(|(k, _)| k.clone())
                        .filter(|k| k != from)
                        .collect();
                    for k in under {
                        if let (Some(mut h), Ok(rel)) = (live.remove(&k), k.strip_prefix(from)) {
                            h.carried = true;
                            if let Some(old) = live.insert(to.join(rel), h) {
                                out.finish(old);
                            }
                        }
                    }
                    let moved = match live.remove(from) {
                        Some(h) if h.unlinks.is_empty() => Some(h),
                        Some(gone) => {
                            out.finish(gone);
                            None
                        }
                        None => None,
                    };
                    let mut h = moved.unwrap_or_default();
                    h.renames.push(ev.id);
                    h.moved_from = Some(from.clone());
                    if let Some(old) = live.insert(to.clone(), h) {
                        out.finish(old);
                    }
                }
                CaptureEventKind::TreeOp(TreeOp::Unlink { path, kind, .. }) => {
                    if let Some(h) = live.get_mut(path) {
                        h.unlinks.push((ev.id, *kind));
                        h.unlinked_at.get_or_insert_with(|| path.clone());
                    }
                }
                // L4b - the shim reports a removed symlink as
                // SymlinkRemoved; for provenance it is that entry's unlink.
                CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved { path, .. }) => {
                    if let Some(h) = live.get_mut(path) {
                        h.unlinks.push((ev.id, crate::metadata::FileKind::Symlink));
                        h.unlinked_at.get_or_insert_with(|| path.clone());
                    }
                }
                _ => {}
            }
        }
        for (_, h) in live {
            out.finish(h);
        }
        out
    }

    fn finish(&mut self, h: EntryHistory) {
        use crate::metadata::FileKind;
        let Some(path) = h.unlinked_at else {
            return;
        };
        if h.born {
            // Nothing captured and nothing that was there before: scratch.
            // L5: so is a born entry that was renamed before its unlink
            // (`echo > w/t; mv w/t w/x; rm -rf w`, pip's temp files): its
            // pre-images are of bytes this command wrote. The transient
            // rule covers that shape at one path, but not the reverse
            // rename, which would hit a missing source.
            // Review round 4, item 4: moved by its directory's rename
            // counts as moved (`mkdir w; echo x > w/t; mv w w2; rm -rf
            // w2`). Only its own events go; the directory's Rename is the
            // directory's to decide.
            let moved = !h.renames.is_empty() || h.carried;
            if h.pre_images.is_empty() || (moved && !h.trusted_pre_image) {
                self.dropped_events.extend(h.pre_images);
                self.dropped_events.extend(h.creates);
                self.dropped_events.extend(h.renames);
                self.dropped_events
                    .extend(h.unlinks.iter().map(|(id, _)| *id));
            }
            return;
        }
        self.unlinked_moved_data.insert(path.clone());
        // An empty directory, fifo or socket needs no bytes: RecreatePath
        // is its whole restore, once. A second tier's report of the same
        // unlink would hit a Phantom, and a tier that lost the race to
        // stat it reported the wire's Regular default.
        let no_bytes = |k: &FileKind| {
            matches!(
                k,
                FileKind::Directory
                    | FileKind::Fifo
                    | FileKind::Socket
                    | FileKind::BlockDevice
                    | FileKind::CharDevice
                    | FileKind::Symlink
            )
        };
        // A device Unlink that carries a capture is the one to keep; the
        // others are its twins (device_pairing drops those too).
        let keep = h
            .unlinks
            .iter()
            .find(|(id, _)| self.paired_device_unlinks.contains(id))
            .or_else(|| h.unlinks.iter().find(|(_, k)| no_bytes(k)));
        if let Some((keep, _)) = keep {
            self.dropped_events
                .extend(h.unlinks.iter().map(|(id, _)| *id).filter(|id| id != keep));
            return;
        }
        if h.pre_images.is_empty() {
            let mut unlinks = h.unlinks.iter().map(|(id, _)| *id);
            if let Some(first) = unlinks.next() {
                self.refused_unlinks.insert(
                    first,
                    format!(
                        "{} was moved and deleted with no pre-image; its bytes were not \
                         captured, so the moved file is not restored",
                        path.display()
                    ),
                );
            }
            self.dropped_events.extend(unlinks);
            self.dropped_events.extend(h.renames);
            return;
        }
        // RestoreContent creates the file from the blob, however many
        // tiers reported the unlink and in whatever order against the
        // pre-images. A RecreatePath would race it into a Phantom.
        self.dropped_events
            .extend(h.unlinks.iter().map(|(id, _)| *id));
    }
}

/// Path the event targets (for the event-level skip in the transient
/// case). Returns `None` for events with no single path (env diffs,
/// tier ops, Rename which has two paths, Link which targets an inode
/// not a path). The caller's only use is "is this path in the
/// transient set?" — non-path events fall through naturally.
///
/// **MUST stay aligned with `emit_for_event`'s match arms.** If an
/// event kind emits an inverse that targets a path, the skip pass
/// must be able to see that path here — otherwise inverses leak
/// through for transient paths and the orchestrator hits
/// ConflictMissing at undo. W02.B surfaced this for MetadataChange:
/// vim's swap file gets created + a stat captured + unlinked all
/// in one command, the classifier correctly flagged it transient,
/// but the skip pass missed the MetadataChange event so a
/// RestoreMetadata inverse leaked through and tripped ConflictMissing
/// because the swap path is gone at undo time.
pub(crate) fn event_path(ev: &CaptureEvent) -> Option<&PathBuf> {
    match &ev.kind {
        CaptureEventKind::FilePreImage { path, .. } => Some(path),
        CaptureEventKind::MetadataChange { path, .. } => Some(path),
        CaptureEventKind::FileAppendPreStash { path, .. } => Some(path),
        CaptureEventKind::TreeOp(TreeOp::Create { path, .. })
        | CaptureEventKind::TreeOp(TreeOp::Unlink { path, .. })
        | CaptureEventKind::TreeOp(TreeOp::Symlink { path, .. })
        | CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved { path, .. }) => Some(path),
        _ => None,
    }
}

fn emit_for_event(
    ev: &CaptureEvent,
    probe: &dyn StateProbe,
    store: &dyn PlannerStore,
    class: &EventClassification,
    nodes: &mut Vec<PlanNode>,
    warnings: &mut Vec<PlanWarning>,
) {
    let atomic_replace_paths = &class.atomic_replace_paths;
    match &ev.kind {
        CaptureEventKind::FilePreImage {
            inode,
            path,
            blob,
            meta,
            post_content_hash,
            source,
        } => {
            // B09 — the chflags shim reuses its inline FilePreImage
            // payload to carry the pre-syscall stat fields, but bytes and
            // unrelated metadata are not part of this mutation. Emit the
            // field-specific inverse before any blob checks: the blob is
            // intentionally irrelevant to flags restoration.
            if matches!(source, FilePreImageSource::ShimFlagsPreMutation) {
                if class.paired_flags_shims.contains(&ev.id) {
                    return;
                }
                // chflags mutates the inode. If this pathname was later
                // unlinked but another hardlink survives, restore through
                // that live alias rather than conflict on the dead name.
                let restore_path = class.hardlink_dead_to_source.get(path).unwrap_or(path);
                nodes.push(PlanNode {
                    op: InverseOp::RestoreFlags {
                        inode: *inode,
                        path: restore_path.clone(),
                        flags: meta.flags,
                    },
                    cohort: 0,
                    conflict: file_path_conflict(restore_path, *inode, probe),
                });
                return;
            }
            // M3 (#216): an xattr snapshot has no file content (its blob
            // is an empty placeholder). Restore the metadata, which holds
            // the xattr's old value, and never the bytes.
            if matches!(source, FilePreImageSource::ShimXattrPreMutation) {
                // The shim could not stat the file before the call, so the
                // record has no identity to check.
                if *inode == InodeRef::new(0, 0) {
                    nodes.push(PlanNode {
                        op: InverseOp::Refuse {
                            class: "xattr-unknown-inode".to_string(),
                            reason: format!(
                                "{}: the shim could not stat the file before the xattr change, \
                                 so the file cannot be identified and its xattrs are not restored",
                                path.display()
                            ),
                            remediation: None,
                        },
                        cohort: 0,
                        conflict: None,
                    });
                    return;
                }
                let restore_path = class.hardlink_dead_to_source.get(path).unwrap_or(path);
                // An atomic replace gives the path a new inode by design:
                // only existence matters, as for content records.
                let conflict = if atomic_replace_paths.contains(path) {
                    probe.stat(restore_path).map_or_else(
                        || {
                            Some(Conflict::Missing {
                                detail: format!("{} no longer exists", restore_path.display()),
                            })
                        },
                        |_| None,
                    )
                } else {
                    file_path_conflict(restore_path, *inode, probe)
                };
                nodes.push(PlanNode {
                    op: InverseOp::RestoreMetadata {
                        inode: *inode,
                        path: restore_path.clone(),
                        target: meta.clone(),
                    },
                    cohort: 0,
                    conflict,
                });
                return;
            }
            // W09.20 — for the dead side of a hardlink pair, the
            // surviving alias has the right content already; the
            // CreateHardlink emitted from the Unlink branch will
            // re-alias. Skip RestoreContent + RestoreMetadata here
            // so we don't tmpfile+rename a fresh inode at `path`
            // (which would defeat the hardlink restoration).
            if class.hardlink_dead_to_source.contains_key(path) {
                return;
            }
            // W01.B.fix-rename-coalescing: skip the inode-match check
            // for atomic-replace paths. The captured inode IS supposed
            // to differ from what's on disk now — that's the signature.
            // We still check existence below by re-probing, but G01.3
            // relaxes the gone-path branch: if the parent dir exists,
            // RestoreContent can recreate the file from the captured
            // blob (write tmpfile + rename into place is the existing
            // executor path). Only mark Missing when the parent is
            // gone too — that's the truly unrecoverable shape.
            let mut conflict = if atomic_replace_paths.contains(path) {
                if probe.stat(path).is_some() {
                    None
                } else {
                    let parent_alive = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .and_then(|p| probe.stat(p))
                        .is_some();
                    if parent_alive {
                        None
                    } else {
                        Some(Conflict::Missing {
                            detail: format!("{} no longer exists", path.display()),
                        })
                    }
                }
            } else {
                file_path_conflict(path, *inode, probe)
            };
            if matches!(source, FilePreImageSource::ShimPreMutation)
                && let Some(Conflict::Phantom { detail }) = &conflict
            {
                conflict = Some(Conflict::Hard {
                    detail: detail.clone(),
                });
            }
            if conflict.is_none() && store.blob_size_hint(*blob).is_none() {
                conflict = Some(Conflict::Missing {
                    detail: format!("blob {blob} no longer in store (GC'd or evicted)"),
                });
            }
            // Post-image check: if the capture tier recorded the post-mutation
            // content hash and the current content doesn't match, the user has
            // edited the file since our command — applying the restore would
            // clobber those edits. Surface as Hard so the user must opt in.
            if let Some(expected_post) = post_content_hash {
                match probe.checked_content_hash(path) {
                    Ok(Some(current)) if &current != expected_post => {
                        conflict = Some(Conflict::Hard {
                            detail: format!(
                                "{} has been modified since the original command; \
                                 restore would overwrite the later edits",
                                path.display()
                            ),
                        });
                    }
                    // The planning probe records the failure with its path.
                    Err(_) => return,
                    _ => {}
                }
            }
            nodes.push(PlanNode {
                op: InverseOp::RestoreContent {
                    inode: *inode,
                    path: path.clone(),
                    blob: *blob,
                },
                cohort: 0,
                conflict: conflict.clone(),
            });
            nodes.push(PlanNode {
                op: InverseOp::RestoreMetadata {
                    inode: *inode,
                    path: path.clone(),
                    target: meta.clone(),
                },
                cohort: 0,
                conflict,
            });
        }
        CaptureEventKind::MetadataChange {
            inode,
            path,
            before,
            after,
        } => {
            let conflict = file_path_conflict(path, *inode, probe);
            if before.only_flags_changed(after) {
                // FreeBSD may also have a synchronous shim snapshot for
                // this mutation; the paired shim event is dropped in
                // `class.paired_flags_shims` (one-to-one pairing, so
                // repeated or cyclic mutations are unaffected).
                let restore_path = class.hardlink_dead_to_source.get(path).unwrap_or(path);
                nodes.push(PlanNode {
                    op: InverseOp::RestoreFlags {
                        inode: *inode,
                        path: restore_path.clone(),
                        flags: before.flags,
                    },
                    cohort: 0,
                    conflict: file_path_conflict(restore_path, *inode, probe),
                });
                return;
            }
            nodes.push(PlanNode {
                op: InverseOp::RestoreMetadata {
                    inode: *inode,
                    path: path.clone(),
                    target: before.clone(),
                },
                cohort: 0,
                conflict,
            });
        }
        CaptureEventKind::FileAppendPreStash {
            inode,
            path,
            pre_size,
        } => {
            // AU27 — `cmd >> file` undo is just truncate-back-to-
            // pre_size; the bytes that need restoring are still
            // on disk in the [0..pre_size] range. The inode-match
            // conflict check guards against rotation between
            // capture and undo (logrotate moving the file out of
            // the way mid-session would otherwise have us truncate
            // the WRONG file). `apply_file_extend` includes a
            // defensive grow-refusal guard, so a malformed
            // pre_size > current_size errors at execute time
            // rather than silently growing.
            let conflict = file_path_conflict(path, *inode, probe);
            nodes.push(PlanNode {
                op: InverseOp::FileExtendWithInode {
                    inode: *inode,
                    path: path.clone(),
                    truncate_to: *pre_size,
                },
                cohort: 0,
                conflict,
            });
        }
        CaptureEventKind::TreeOp(op) => emit_for_tree_op(ev.id, op, probe, class, nodes),
        CaptureEventKind::ShellStateDiff {
            pwd_before,
            pwd_after,
            opts,
            aliases,
            funcs,
        } => {
            // AR06.1/.2/.3 — pwd + set-opts + aliases (+ funcs in
            // AR06.4). Snippets rendered for bash + zsh + fish via
            // the shared helper. fish stays informational on the
            // apply path (DR-30: no safe precmd-queue equivalent),
            // but the rendered body is useful for `shit show` and
            // for users to copy-paste manually.
            let pwd_changed = pwd_before != pwd_after;
            if !pwd_changed && opts.is_empty() && aliases.is_empty() && funcs.is_empty() {
                return; // Defensive: daemon shouldn't journal empty diffs.
            }
            let pwd_for_render: Option<&std::path::Path> = if pwd_changed {
                Some(pwd_before.as_path())
            } else {
                None
            };
            let opts_diff: Vec<crate::inverse::OptDiff> = opts
                .iter()
                .map(|(name, pre, post)| crate::inverse::OptDiff {
                    name: name.clone(),
                    pre: pre.clone(),
                    post: post.clone(),
                })
                .collect();
            let aliases_diff: Vec<crate::inverse::AliasDiff> = aliases
                .iter()
                .map(|(name, pre, post)| crate::inverse::AliasDiff {
                    name: name.clone(),
                    pre: pre.clone(),
                    post: post.clone(),
                })
                .collect();
            let funcs_diff: Vec<crate::inverse::FuncDiff> = funcs
                .iter()
                .map(|(name, pre, post)| crate::inverse::FuncDiff {
                    name: name.clone(),
                    pre: pre.clone(),
                    post: post.clone(),
                })
                .collect();
            let snippet_bash = crate::shell_state_render::render_bash(
                pwd_for_render,
                &opts_diff,
                &aliases_diff,
                &funcs_diff,
            );
            let snippet_zsh = crate::shell_state_render::render_zsh(
                pwd_for_render,
                &opts_diff,
                &aliases_diff,
                &funcs_diff,
            );
            let snippet_fish = crate::shell_state_render::render_fish(
                pwd_for_render,
                &opts_diff,
                &aliases_diff,
                &funcs_diff,
            );
            nodes.push(PlanNode {
                op: InverseOp::ShellStateRestore {
                    pwd_before: if pwd_changed {
                        Some(pwd_before.clone())
                    } else {
                        None
                    },
                    opts_diff,
                    aliases_diff,
                    funcs_diff,
                    snippet_bash: Some(snippet_bash),
                    snippet_zsh: Some(snippet_zsh),
                    snippet_fish: Some(snippet_fish),
                },
                cohort: 0,
                conflict: None,
            });
        }
        CaptureEventKind::EnvDiff {
            added,
            removed,
            modified,
        } => {
            // Inverse: unset what was added, restore what was removed,
            // restore old value for modified.
            for name in added.keys() {
                nodes.push(PlanNode {
                    op: InverseOp::UnsetEnv { name: name.clone() },
                    cohort: 0,
                    conflict: None,
                });
            }
            for (name, old_value) in removed {
                nodes.push(PlanNode {
                    op: InverseOp::SetEnv {
                        name: name.clone(),
                        value: old_value.clone(),
                    },
                    cohort: 0,
                    conflict: None,
                });
            }
            for (name, (before, _after)) in modified {
                nodes.push(PlanNode {
                    op: InverseOp::SetEnv {
                        name: name.clone(),
                        value: before.clone(),
                    },
                    cohort: 0,
                    conflict: None,
                });
            }
        }
        CaptureEventKind::PackageOp {
            manager,
            op,
            packages_before,
            packages_after,
            repo_state_hint,
        } => {
            // C02.7: when the capture tier supplied a manager-native
            // transaction id (apt 3.2 `apt_tx_id`, dnf `dnf_history_id`),
            // emit a delegation hint so the executor runs the native
            // rollback verb instead of synthesizing per-package
            // install/remove. Falls through to `None` for managers and
            // versions that don't support native rollback.
            let delegation = native_delegation_for(*manager, repo_state_hint.as_deref());
            nodes.push(PlanNode {
                op: InverseOp::PackageRollback {
                    manager: *manager,
                    original_op: *op,
                    packages_before: packages_before.clone(),
                    packages_after: packages_after.clone(),
                    repo_state_hint: repo_state_hint.clone(),
                    delegation,
                },
                cohort: 0,
                conflict: None,
            });
        }
        CaptureEventKind::NetworkOp {
            tool,
            before_state,
            after_state,
            inverse_invocations,
        } => {
            // DR-46: for DiffApply tools the capture path leaves
            // inverse_invocations empty; synthesise them from the
            // pre/after JSON dumps here. FullReload tools (iptables,
            // nft, pfctl) reload before_state directly so we don't
            // synthesise. DR-47: ufw is DiffApplyWithReset — its
            // synthesiser decides between per-rule delete/add and a
            // single `ufw --force reset` + reapply based on a
            // threshold.
            let mut invs = inverse_invocations.clone();
            if invs.is_empty() {
                match crate::network::restore_method(*tool) {
                    crate::network::RestoreMethod::DiffApply => {
                        invs = crate::network_diff::synthesise_diff_apply_inverse(
                            *tool,
                            before_state,
                            after_state,
                        );
                    }
                    crate::network::RestoreMethod::DiffApplyWithReset => {
                        if matches!(*tool, crate::events::NetworkTool::Ufw) {
                            invs = crate::network_diff::synthesise_ufw_inverse(
                                before_state,
                                after_state,
                            );
                        }
                    }
                    _ => {}
                }
                if invs.is_empty() {
                    warnings.push(PlanWarning::Informational {
                        tier: crate::inverse::InverseTier::Network,
                        message: format!(
                            "no DiffApply inverse synthesised for {tool:?}; \
                             review captured before/after states for manual rollback"
                        ),
                    });
                }
            }
            nodes.push(PlanNode {
                op: InverseOp::NetworkRollback {
                    tool: *tool,
                    before_state: before_state.clone(),
                    inverse_invocations: invs,
                },
                cohort: 0,
                conflict: None,
            });
        }
        CaptureEventKind::SystemdOp {
            scope,
            unit,
            before,
            after,
        } => {
            nodes.push(PlanNode {
                op: InverseOp::SystemdRollback {
                    scope: *scope,
                    unit: unit.clone(),
                    before: before.clone(),
                    after: after.clone(),
                },
                cohort: 0,
                conflict: None,
            });
        }
        CaptureEventKind::ProcessOp {
            argv,
            cwd,
            env_summary,
            ..
        } => {
            nodes.push(PlanNode {
                op: InverseOp::ProcessNote {
                    argv: argv.clone(),
                    cwd: cwd.clone(),
                    env_summary: env_summary.clone(),
                    message: "process lifecycle is informational — undo cannot resurrect"
                        .to_string(),
                },
                cohort: 0,
                conflict: None,
            });
            warnings.push(PlanWarning::Informational {
                tier: crate::inverse::InverseTier::Processes,
                message: "process events cannot be mechanically undone".to_string(),
            });
        }
        CaptureEventKind::DbOp {
            engine,
            target,
            statements,
            transaction_state,
        } => {
            // DR-58: every DbOp becomes an InverseOp::DbNote. For
            // sqlite3 the file tier captures the database file
            // separately, so the rollback hint just records the path;
            // the actual restore happens via the file tier's
            // RestoreContent op. For psql/mysql the hint is
            // informational only — the planner never executes SQL.
            let inverse_engine = match engine {
                crate::events::DbEngine::Postgres => crate::inverse::DbEngine::Postgres,
                crate::events::DbEngine::Mysql => crate::inverse::DbEngine::Mysql,
                crate::events::DbEngine::Sqlite3 => crate::inverse::DbEngine::Sqlite3,
            };
            let rollback_hint = match engine {
                crate::events::DbEngine::Postgres => crate::inverse::RollbackHint::Postgres {
                    pitr_recommended: matches!(
                        transaction_state,
                        crate::events::DbTxState::Committed
                    ),
                    wal_position: None,
                    statements_for_review: statements.clone(),
                },
                crate::events::DbEngine::Mysql => crate::inverse::RollbackHint::Mysql {
                    binlog_position: None,
                    statements_for_review: statements.clone(),
                },
                crate::events::DbEngine::Sqlite3 => crate::inverse::RollbackHint::Sqlite {
                    path: std::path::PathBuf::from(target),
                    file_blob: None,
                },
            };
            // If the engine explicitly observed a rollback, skip
            // emitting the hint — there's nothing to undo. We still
            // surface the tier in warnings so the renderer can say
            // "DB statements were observed but engine rolled back."
            if *transaction_state == crate::events::DbTxState::RolledBack {
                warnings.push(PlanWarning::Informational {
                    tier: crate::inverse::InverseTier::Database,
                    message: format!(
                        "{} statements observed against `{target}` but engine rolled back",
                        engine_label(*engine)
                    ),
                });
                return;
            }
            nodes.push(PlanNode {
                op: InverseOp::DbNote {
                    engine: inverse_engine,
                    target: target.clone(),
                    statements: statements.clone(),
                    rollback_hint,
                },
                cohort: 0,
                conflict: None,
            });
            warnings.push(PlanWarning::Informational {
                tier: crate::inverse::InverseTier::Database,
                message: format!(
                    "{} statements against `{target}` need manual rollback review",
                    engine_label(*engine)
                ),
            });
        }
        CaptureEventKind::ContainerOp {
            runtime,
            op,
            captured_config,
            stash_image,
            stash_tarball,
        } => {
            // DR-CR-26: 1:1 mapping from the capture-side ContainerOp
            // event to the executor-side ContainerRestore InverseOp.
            // The helper subcommand already snapshotted state +
            // registered the stash; the planner's job here is purely
            // to forward the descriptors.
            //
            // Rm specifically: requires_confirmation=true since
            // DR-CR-22's full inverse synthesis from inspect JSON is
            // still deferred (stage-1 informational per C04.5).
            nodes.push(PlanNode {
                op: InverseOp::ContainerRestore {
                    runtime: *runtime,
                    op: op.clone(),
                    captured_config: captured_config.clone(),
                    stash_image: stash_image.clone(),
                    stash_tarball: *stash_tarball,
                    requires_confirmation: matches!(op, ContainerOp::Rm { .. }),
                },
                cohort: 0,
                conflict: None,
            });
        }
        CaptureEventKind::KubectlOp {
            context,
            namespace,
            op,
            captured_yaml,
        } => {
            // AR04.3: 1:1 mapping from KubectlOp event → KubectlReverse
            // inverse op. The helper captured `kubectl get -o yaml`
            // before the user's destructive verb; the executor pipes
            // it back via `kubectl apply -f -`. Context guard at
            // execute time refuses if kube-context drifted.
            nodes.push(PlanNode {
                op: InverseOp::KubectlReverse {
                    context: context.clone(),
                    namespace: namespace.clone(),
                    op: op.clone(),
                    captured_yaml: captured_yaml.clone(),
                    requires_confirmation: true,
                },
                cohort: 0,
                conflict: None,
            });
        }
        CaptureEventKind::TerraformOp {
            workdir,
            op,
            prior_state,
        } => {
            // AR04 PR-A: 1:1 mapping from the capture-side TerraformOp
            // event to the executor-side TerraformReverse InverseOp.
            // The helper-side cloud-event wrapper already captured
            // `terraform state pull` before the user's apply/destroy
            // ran; the planner just forwards.
            //
            // requires_confirmation=true for Apply/Destroy since the
            // reverse is destructive (state push + apply -refresh-only
            // can clobber intervening user changes); StateRm/Import
            // ride the executor's informational-skip path.
            nodes.push(PlanNode {
                op: InverseOp::TerraformReverse {
                    workdir: workdir.clone(),
                    op: *op,
                    prior_state: prior_state.clone(),
                    plan_json: None,
                    requires_confirmation: true,
                },
                cohort: 0,
                conflict: None,
            });
        }
        CaptureEventKind::GhOp { op, captured_json } => {
            // AR04.4: 1:1 mapping from GhOp event → GhReverse inverse
            // op. Helper captured the resource metadata before the
            // destructive verb; the executor dispatches per-op
            // (release delete → re-create with captured tag+body,
            // issue close → reopen, etc).
            nodes.push(PlanNode {
                op: InverseOp::GhReverse {
                    op: op.clone(),
                    captured_json: captured_json.clone(),
                    requires_confirmation: true,
                },
                cohort: 0,
                conflict: None,
            });
        }
        // L5 (PR B): read by `rename_calls`; no inverse of their own.
        CaptureEventKind::RenameCall { .. }
        | CaptureEventKind::RenameOutcome { .. }
        | CaptureEventKind::EntryEvidence(_)
        | CaptureEventKind::FilePreImageObservation { .. }
        | CaptureEventKind::FolderCheckpoint { .. } => {}
        CaptureEventKind::CaptureRefused {
            class,
            path,
            detail,
        } => {
            // AU10 — the daemon's shim_listener journaled a structured
            // refusal because the shim's canonicalize tripped (or a
            // future capture-incomplete failure mode landed). Surface
            // it as an InverseOp::Refuse node so the CLI's undo
            // report carries an explicit "Refused (capture
            // incomplete): <path>" line.
            //
            // Unlike refuse.rs's command-class catalog match (which
            // emits a SINGLE Refuse per command), this is per-event:
            // one journaled CaptureRefused -> one Refuse node. A
            // command that hit multiple silent-fallback paths will
            // surface each refusal independently.
            nodes.push(PlanNode {
                op: InverseOp::Refuse {
                    class: class.clone(),
                    reason: format!("capture incomplete for {}: {}", path.display(), detail),
                    remediation: Some(if class == crate::events::COMMAND_CAPTURE_GAP {
                        // L5: the whole command, not one path.
                        "shit could not capture some of this command's changes (the reason \
                         is above), so undo cannot reverse them; check what the command \
                         changed and undo those parts by hand."
                            .to_string()
                    } else if class == "capture-gap" {
                        // L5: an existing file was written without its
                        // bytes (over the inline cap, unreadable), or the
                        // shim's notes could not be read at all.
                        "shit could not capture this path's earlier state before the command \
                         changed it (the reason is above); restore it from a backup if you \
                         need it."
                            .to_string()
                    } else {
                        "Re-run the command from a directory whose parent path exists; \
                         shit cannot reverse this path because the shim could not resolve \
                         an absolute path to attribute the captured pre-image to."
                            .to_string()
                    }),
                },
                cohort: 0,
                conflict: None,
            });
        }
    }
}

fn engine_label(e: crate::events::DbEngine) -> &'static str {
    match e {
        crate::events::DbEngine::Postgres => "psql",
        crate::events::DbEngine::Mysql => "mysql",
        crate::events::DbEngine::Sqlite3 => "sqlite3",
    }
}

/// C02.7: synthesize a `NativeDelegation` from the captured transaction
/// id when the manager exposes a native rollback verb. Returns `None`
/// to fall through to the per-package synthesis path in the package
/// executor (the historical behavior).
///
/// Native verbs covered:
/// - apt ≥3.2: `apt history-rollback <id>`. The inspector emits the id
///   under `extras["apt_tx_id"]` (gated on `apt --version` ≥ 3.2); the
///   daemon forwards it into `repo_state_hint`.
/// - dnf: `dnf history undo -y <id>`. Inspector key `dnf_history_id`
///   (DR-26, S14.6).
///
/// Brew / pacman / pkg do not have a native transaction-id-keyed
/// rollback, so they always synthesize.
///
/// The guard re-queries the manager's history to confirm the captured
/// transaction is still the most recent. If a subsequent install
/// happened in the interim, the rollback would also undo it
/// (transaction history is a stack), so we refuse rather than corrupt.
fn native_delegation_for(
    manager: PackageManager,
    repo_state_hint: Option<&str>,
) -> Option<NativeDelegation> {
    let id = repo_state_hint?;
    let id = id.trim();
    if id.is_empty() {
        return None;
    }
    match manager {
        PackageManager::Apt => Some(NativeDelegation {
            argv: vec![
                "apt".to_string(),
                "history-rollback".to_string(),
                id.to_string(),
            ],
            privileged: true,
            guard_command: Some(vec![
                "apt".to_string(),
                "history".to_string(),
                "list".to_string(),
            ]),
            // `apt history list` prints lines like `<id>: <date> ...`;
            // we look for the captured id as the most-recent entry.
            guard_match: Some(format!("{id}:")),
        }),
        PackageManager::Dnf => Some(NativeDelegation {
            argv: vec![
                "dnf".to_string(),
                "history".to_string(),
                "undo".to_string(),
                "-y".to_string(),
                id.to_string(),
            ],
            privileged: true,
            guard_command: Some(vec![
                "dnf".to_string(),
                "history".to_string(),
                "list".to_string(),
                "--reverse".to_string(),
            ]),
            // `dnf history list --reverse` prints the most-recent first;
            // the first column is the id. Confirm the captured id is
            // still the top entry by looking for `^ *<id> ` shape.
            guard_match: Some(format!("{id} ")),
        }),
        PackageManager::Dpkg
        | PackageManager::Pacman
        | PackageManager::Brew
        | PackageManager::Pkg => None,
    }
}

/// L4b - pair each `DeviceNodeMeta` with the `Unlink` it was journaled
/// after. A pair needs the same nonzero `(dev, ino)`, the same path, a
/// kind that agrees with the captured mode, and a nonzero rdev; the
/// meta takes the latest such `Unlink` before it in journal order
/// (`(ts, id)`) that no earlier meta took. A zero inode (the shim's
/// sentinel) never pairs: an `Unlink` with no exact pair carries no
/// device and is refused at undo.
#[cfg(test)]
pub(crate) fn pair_device_nodes(
    events: &[&CaptureEvent],
) -> std::collections::HashMap<crate::events::EventId, crate::metadata::DeviceNode> {
    let mut chrono: Vec<&CaptureEvent> = events.to_vec();
    chrono.sort_by_key(|e| (e.ts, e.id));
    device_pairing(&chrono).0
}

/// [`pair_device_nodes`], plus the device `Unlink`s that are a second
/// tier's report of a paired removal: same identity and path as a
/// paired `Unlink`, with nothing else journaled at that path between
/// the two. The shim (pre-call lstat) and the LSM tier both report one
/// `rm`; only one `RecreatePath` may come of it.
fn device_pairing(
    events: &[&CaptureEvent],
) -> (
    std::collections::HashMap<crate::events::EventId, crate::metadata::DeviceNode>,
    Vec<crate::events::EventId>,
) {
    use crate::metadata::{DeviceNode, FileKind};
    // `events` is in journal order (ts, id).
    let ordered = events;
    let none = InodeRef::new(0, 0);
    type Open = std::collections::HashMap<(InodeRef, PathBuf), (crate::events::EventId, FileKind)>;
    let mut open: Open = std::collections::HashMap::new();
    let mut out = std::collections::HashMap::new();
    let device_unlink = |ev: &CaptureEvent| match &ev.kind {
        CaptureEventKind::TreeOp(TreeOp::Unlink {
            inode, path, kind, ..
        }) if *inode != none && matches!(kind, FileKind::BlockDevice | FileKind::CharDevice) => {
            Some((*inode, path.clone(), *kind))
        }
        _ => None,
    };
    for ev in ordered {
        if let Some((inode, path, kind)) = device_unlink(ev) {
            open.insert((inode, path), (ev.id, kind));
            continue;
        }
        if let CaptureEventKind::TreeOp(TreeOp::DeviceNodeMeta {
            inode,
            path,
            rdev,
            mode,
            uid,
            gid,
            token,
            untrusted,
        }) = &ev.kind
            && *inode != none
            && *rdev != 0
        {
            let Some((unlink_id, unlink_kind)) = open.remove(&(*inode, path.clone())) else {
                continue;
            };
            if FileKind::from_mode(*mode) != Some(unlink_kind) {
                continue;
            }
            out.insert(
                unlink_id,
                DeviceNode {
                    rdev: *rdev,
                    mode: *mode,
                    uid: *uid,
                    gid: *gid,
                    inode: *inode,
                    removed_by: ev.command,
                    token: *token,
                    untrusted: *untrusted,
                },
            );
        }
    }
    // Duplicates: walk each (identity, path) run in journal order. A run
    // is broken by any other event at that path.
    let mut duplicates = Vec::new();
    let mut run: std::collections::HashMap<PathBuf, (InodeRef, Vec<crate::events::EventId>)> =
        std::collections::HashMap::new();
    let mut close = |r: (InodeRef, Vec<crate::events::EventId>)| {
        if r.1.iter().any(|id| out.contains_key(id)) {
            duplicates.extend(r.1.into_iter().filter(|id| !out.contains_key(id)));
        }
    };
    for ev in ordered {
        if let Some((inode, path, _)) = device_unlink(ev) {
            match run.get_mut(&path) {
                Some((i, ids)) if *i == inode => ids.push(ev.id),
                _ => {
                    if let Some(r) = run.insert(path, (inode, vec![ev.id])) {
                        close(r);
                    }
                }
            }
            continue;
        }
        // DeviceNodeMeta has no event_path, so a meta never breaks a run.
        if let Some(p) = event_path(ev).cloned()
            && let Some(r) = run.remove(&p)
        {
            close(r);
        }
    }
    for (_, r) in run {
        close(r);
    }
    (out, duplicates)
}

/// L4b - the helper's marker-only `Unlink` (mode 0: it lost the race to
/// stat the entry) that is the other tier's report of a `SymlinkRemoved`:
/// the next event at that path in journal order (the shim's report is
/// stamped before the syscall, the marker during it). The shim's `SymlinkRemoved` is the
/// whole restore; the marker would recreate a regular file where the
/// link was. A mode-0 Unlink of a later entry at the same path is kept.
/// `events` is in journal order (ts, id).
pub(crate) fn symlink_removal_markers(events: &[&CaptureEvent]) -> Vec<crate::events::EventId> {
    let ordered = events;
    let mut by_path: std::collections::HashMap<&PathBuf, Vec<&CaptureEvent>> =
        std::collections::HashMap::new();
    for ev in ordered {
        if let Some(p) = event_path(ev) {
            by_path.entry(p).or_default().push(ev);
        }
    }
    let is_marker = |e: &CaptureEvent| {
        matches!(
            &e.kind,
            CaptureEventKind::TreeOp(TreeOp::Unlink { mode: 0, .. })
        )
    };
    let mut out = Vec::new();
    for seq in by_path.values() {
        let mut taken = HashSet::new();
        for (i, ev) in seq.iter().enumerate() {
            if !matches!(
                &ev.kind,
                CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved { .. })
            ) {
                continue;
            }
            // The shim's SymlinkRemoved is stamped before the call and the
            // kernel tier's marker during it, so the twin is the next event
            // at the path. A marker before it belongs to an earlier entry.
            let next = seq
                .get(i + 1)
                .filter(|e| is_marker(e) && !taken.contains(&e.id));
            if let Some(m) = next {
                taken.insert(m.id);
                out.push(m.id);
            }
        }
    }
    out
}

fn emit_for_tree_op(
    id: crate::events::EventId,
    op: &TreeOp,
    probe: &dyn StateProbe,
    class: &EventClassification,
    nodes: &mut Vec<PlanNode>,
) {
    let atomic_replace_paths = &class.atomic_replace_paths;
    let rename_subsumed_creates = &class.rename_subsumed_creates;
    match op {
        TreeOp::Create { path, .. } => {
            // W01.B.fix-rename-coalescing: if this path was atomically
            // replaced (Create + PreImage + Unlink all observed for one
            // logical edit), the FilePreImage's RestoreContent handles
            // the full undo. Emitting an Unlink here would race with it.
            if atomic_replace_paths.contains(path) {
                return;
            }
            // W06.A.5: a sibling TreeOp::Rename already covers this
            // destination path. The Rename's ReverseRename moves the
            // file back to its origin; an Unlink inverse here would
            // either race and delete the moved-back file or beat the
            // rename to it and leave the original location empty.
            if rename_subsumed_creates.contains(path) && !class.proved_creates.contains(&id) {
                return;
            }
            // M03.x.OPEN-UNDO: FSEvents-on-macOS race — Create observed
            // alongside FilePreImage for the same path, no Unlink, path
            // still on disk. The FilePreImage's RestoreContent will
            // rewrite the original bytes; an Unlink here would race
            // and delete the file the user actually wants restored.
            if class.spurious_creates_with_preimage.contains(path) {
                return;
            }
            // The user's command created this path; inverse is unlink.
            // Phantom conflict if the path was *deleted* since capture
            // (an unlink of a non-existent path will succeed-or-noop).
            let conflict = match probe.stat(path) {
                None => Some(Conflict::Missing {
                    detail: format!("{} already gone; unlink will no-op", path.display()),
                }),
                Some(_) => None,
            };
            nodes.push(PlanNode {
                op: InverseOp::Unlink { path: path.clone() },
                cohort: 0,
                conflict,
            });
        }
        TreeOp::Unlink {
            path, kind, mode, ..
        } => {
            // W01.B.fix-rename-coalescing: ditto Create's note above —
            // atomic-replace paths get their inverse from FilePreImage.
            if atomic_replace_paths.contains(path) {
                return;
            }
            // W09.20 — hardlink-aware restoration. If this unlinked
            // path is part of a hardlink group whose other alias is
            // alive on disk at undo time, emit a single
            // `CreateHardlink { source: alive_alias, target: path }`
            // — preserves the inode aliasing instead of giving the
            // restored path a fresh inode via RecreatePath/RestoreContent.
            // The companion FilePreImage's RestoreContent was already
            // suppressed at the emit_for_event entry above.
            if let Some(source) = class.hardlink_dead_to_source.get(path) {
                // Phantom only if the path is currently present (it
                // should be gone — it's the dead side of the pair).
                let conflict = probe.stat(path).map(|_| Conflict::Phantom {
                    detail: format!(
                        "{} exists now but didn't expect it to; hardlink restore aborted",
                        path.display()
                    ),
                });
                nodes.push(PlanNode {
                    op: InverseOp::CreateHardlink {
                        source: source.clone(),
                        target: path.clone(),
                    },
                    cohort: 0,
                    conflict,
                });
                return;
            }
            if class.uncaptured_first_unlinks.contains(&id) {
                nodes.push(PlanNode {
                    op: InverseOp::Refuse {
                        class: "file-content-uncaptured".into(),
                        reason: format!(
                            "{} was removed before its bytes were captured.",
                            path.display()
                        ),
                        remediation: None,
                    },
                    cohort: 0,
                    conflict: None,
                });
                return;
            }
            // G02: use the helper-captured kind + mode (LSM tier's
            // fstat-on-held-fd before unlink commits) so a deleted
            // directory restores as a directory with its original
            // mode bits, not a regular file with default 0o644.
            // Real-world fix for `git clean -fd` removing untracked
            // dirs with non-default modes. For BSD's kqueue tier or
            // older journals that didn't plumb kind+mode through,
            // the events.rs serde defaults fall back to Regular /
            // 0o100644 — matching the pre-G02 hard-coded behavior.
            let conflict = probe.stat(path).map(|_| Conflict::Phantom {
                detail: format!("{} exists now but didn't expect it to", path.display()),
            });
            nodes.push(PlanNode {
                op: InverseOp::RecreatePath {
                    path: path.clone(),
                    kind: *kind,
                    mode: *mode,
                    device: class.device_nodes.get(&id).copied(),
                },
                cohort: 0,
                conflict,
            });
        }
        TreeOp::Rename { from, to, .. } => {
            // AR01.1 follow-up: if the rename's destination is in
            // atomic_replace_paths (Rename + PreImage + Unlink + path
            // present at undo), the FilePreImage's RestoreContent
            // overwrites the destination with the OLD content -- a
            // ReverseRename here would race with that and either
            // un-clobber to the source side (leaving an orphan at
            // `from`) OR delete the destination outright if the
            // RestoreContent applies first. The atomic-replace path
            // doesn't need the rename inverse: the source side is
            // a transient lock file whose Create + Unlink already
            // classify as transient (no inverse) and whose path is
            // gone at undo time anyway. Same suppression principle as
            // TreeOp::Create above.
            if atomic_replace_paths.contains(to) {
                return;
            }
            // Inverse of `from -> to` is `to -> from`.
            nodes.push(PlanNode {
                op: InverseOp::Rename {
                    from: to.clone(),
                    to: from.clone(),
                },
                cohort: 0,
                conflict: None,
            });
        }
        TreeOp::Link { target, .. } => {
            nodes.push(PlanNode {
                op: InverseOp::Unlink {
                    path: target.clone(),
                },
                cohort: 0,
                conflict: None,
            });
        }
        TreeOp::Symlink { path, .. } => {
            nodes.push(PlanNode {
                op: InverseOp::Unlink { path: path.clone() },
                cohort: 0,
                conflict: None,
            });
        }
        // Consumed by the path's Unlink above; no inverse of its own.
        TreeOp::DeviceNodeMeta { .. } => {}
        // L4b - the shim could not read the removed link's target (an
        // empty target cannot exist): refuse rather than guess.
        TreeOp::SymlinkRemoved { target, path } if target.is_empty() => {
            nodes.push(PlanNode {
                op: InverseOp::Refuse {
                    class: "symlink-target-unknown".to_string(),
                    reason: format!(
                        "{} was a symlink whose target was not captured, so it is not recreated",
                        path.display()
                    ),
                    remediation: None,
                },
                cohort: 0,
                conflict: None,
            });
        }
        TreeOp::SymlinkRemoved { target, path } => {
            // W09.16.1 — the OLD symlink at `path` was removed
            // (by `ln -sf` or `rm + ln -s`); recreate it. The
            // paired Create event for the NEW symlink at the
            // same path produced an Unlink inverse that runs
            // BEFORE this one (reverse-event-order), so the
            // path is free by the time we get here.
            nodes.push(PlanNode {
                op: InverseOp::CreateSymlink {
                    target: target.clone(),
                    path: path.clone(),
                },
                cohort: 0,
                conflict: None,
            });
        }
    }
}

fn file_path_conflict(
    path: &Path,
    expected_inode: InodeRef,
    probe: &dyn StateProbe,
) -> Option<Conflict> {
    match probe.checked_captured_inode(path).ok().flatten() {
        None => Some(Conflict::Missing {
            detail: format!("{} no longer exists", path.display()),
        }),
        Some(inode) if inode != expected_inode => Some(Conflict::Phantom {
            detail: format!(
                "{} now points at inode {} (was {})",
                path.display(),
                inode,
                expected_inode
            ),
        }),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{CaptureEvent, CaptureEventKind, CommandId, EventId};
    use crate::inode::{BlobHash, InodeRef};
    use crate::metadata::FileMetadata;
    use crate::probe::ProbeStat;
    use crate::probe::mock::InMemoryProbe;
    use crate::store::mock::InMemoryStore;
    use crate::time::TimePoint;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use uuid::Uuid;

    #[test]
    fn refused_transfer_blocks_source_destination_and_dependent_moves() {
        let event = CaptureEvent {
            id: EventId(1),
            command: dummy_command().command,
            ts: TimePoint::min(),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                from: "/d/source".into(),
                to: "/d/destination".into(),
                inode: InodeRef::new(5, 7),
            }),
        };
        let nodes = [
            InverseOp::Unlink {
                path: "/carried".into(),
            },
            InverseOp::Rename {
                from: "/d/source".into(),
                to: "/carried".into(),
            },
            InverseOp::Unlink {
                path: "/d/destination".into(),
            },
            InverseOp::Unlink {
                path: "/d/sibling".into(),
            },
        ]
        .map(|op| PlanNode {
            op,
            cohort: 0,
            conflict: None,
        });

        assert_eq!(
            blocked_transfer_inverses(
                &[&event],
                &[(event.id, String::new())].into(),
                &nodes,
                &BTreeMap::new(),
            ),
            [0, 1, 2]
        );
    }

    #[test]
    fn refused_transfer_keeps_alias_when_its_destination_restore_is_blocked() {
        let event = CaptureEvent {
            id: EventId(1),
            command: dummy_command().command,
            ts: TimePoint::min(),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                from: "/g/tmp/file-1".into(),
                to: "/out/dest-1".into(),
                inode: InodeRef::new(5, 7),
            }),
        };
        let nodes = [
            InverseOp::RestoreContent {
                path: "/out/dest-0".into(),
                inode: InodeRef::new(5, 8),
                blob: BlobHash::from_bytes([0; 32]),
            },
            InverseOp::Unlink {
                path: "/g/alias".into(),
            },
            InverseOp::Unlink {
                path: "/out/unrelated".into(),
            },
        ]
        .map(|op| PlanNode {
            op,
            cohort: 0,
            conflict: None,
        });
        let alias = EntryGuard {
            path: "/g/alias".into(),
            parent: InodeRef::new(5, 1),
            expected: EntryBinding::Present {
                inode: InodeRef::new(5, 9),
                kind: FileKind::Regular,
            },
        };
        let guards = BTreeMap::from([
            (
                0,
                vec![
                    EntryGuard {
                        path: "/g/tmp".into(),
                        parent: alias.parent,
                        expected: EntryBinding::Absent,
                    },
                    alias.clone(),
                ],
            ),
            (1, vec![alias]),
        ]);
        assert_eq!(
            blocked_transfer_inverses(
                &[&event],
                &[(event.id, String::new())].into(),
                &nodes,
                &guards
            ),
            [0, 1]
        );
    }

    fn meta(size: u64) -> FileMetadata {
        FileMetadata {
            mode: 0o100644,
            uid: 1000,
            gid: 1000,
            size,
            mtime_unix_nanos: 0,
            xattrs: BTreeMap::new(),
            acl: None,
            flags: 0,
        }
    }

    fn dummy_command() -> CommandRecord {
        CommandRecord {
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            cmd_string: Some("touch /tmp/x".to_string()),
            cwd: PathBuf::from("/tmp"),
            pid: 0,
            shell_kind: shit_proto::ShellKind::Bash,
            started_at: TimePoint::new(1, 0),
            ended_at: Some(TimePoint::new(2, 0)),
            exit_code: Some(0),
            event_ids: vec![EventId(1)],
        }
    }

    #[test]
    fn empty_events_yields_empty_plan() {
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let plan = plan(dummy_command(), &[], &probe, &store);
        assert!(plan.is_empty());
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn refuse_list_short_circuits_per_event_analysis() {
        // AR07.1: a command matching the refuse-list catalog produces
        // a single Refuse node, regardless of what events were
        // captured. The events would normally drive per-event
        // inverses; the refuse path skips them.
        let mut cmd = dummy_command();
        cmd.cmd_string = Some("git push origin main".to_string());
        // Construct a FilePreImage event that — if not short-
        // circuited — would normally emit a RestoreContent op.
        let event = CaptureEvent {
            id: EventId(1),
            command: cmd.command,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode: InodeRef::new(64, 1234),
                path: PathBuf::from("/tmp/refuse-probe.txt"),
                blob: BlobHash::from_bytes([0u8; 32]),
                meta: meta(10),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let p = plan(cmd, &[event], &probe, &store);
        assert_eq!(p.nodes.len(), 1, "expected exactly one Refuse node");
        match &p.nodes[0].op {
            InverseOp::Refuse { class, reason, .. } => {
                assert_eq!(class, "remote-push");
                assert!(!reason.is_empty());
            }
            other => panic!("expected Refuse, got {other:?}"),
        }
        assert!(
            p.warnings.is_empty(),
            "refuse short-circuit should not emit warnings"
        );
    }

    #[test]
    fn non_refused_command_still_processes_events_normally() {
        // Sanity: a normal command (touch /tmp/x — not on the refuse
        // list) goes through the per-event pipeline as before. This
        // anchors the test that the short-circuit is gated on a
        // catalog match, not always-on.
        let cmd = dummy_command(); // cmd_string is "touch /tmp/x"
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let p = plan(cmd, &[], &probe, &store);
        assert!(
            !p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::Refuse { .. })),
            "non-refused command should never emit Refuse nodes"
        );
    }

    /// Time to plan `n` files, each created then renamed, best of three.
    fn plan_time_for_renames(n: u64) -> std::time::Duration {
        let cmd = dummy_command();
        let mut events = Vec::new();
        for i in 0..n {
            let t = PathBuf::from(format!("/w/t{i}"));
            let u = PathBuf::from(format!("/w/u{i}"));
            let ev = |id: u64, kind| CaptureEvent {
                id: crate::events::EventId(id),
                command: cmd.command,
                ts: crate::time::TimePoint::new(id, 0),
                partial: false,
                kind,
            };
            events.push(ev(
                i * 2 + 1,
                CaptureEventKind::TreeOp(TreeOp::Create {
                    inode: crate::inode::InodeRef::new(1, i),
                    path: t.clone(),
                    kind: crate::metadata::FileKind::Regular,
                    mode: 0o100644,
                }),
            ));
            events.push(ev(
                i * 2 + 2,
                CaptureEventKind::TreeOp(TreeOp::Rename {
                    from: t,
                    to: u,
                    inode: crate::inode::InodeRef::new(1, i),
                }),
            ));
        }
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        (0..3)
            .map(|_| {
                let start = std::time::Instant::now();
                let p = plan(cmd.clone(), &events, &probe, &store);
                assert!(!p.nodes.is_empty());
                start.elapsed()
            })
            .min()
            .unwrap()
    }

    /// Doubling the renames must not quadruple the plan time. A ratio, so
    /// a slow runner does not fail it; quadratic replay gives about 4.
    #[test]
    fn plan_time_doubles_with_the_number_of_renames() {
        let n = plan_time_for_renames(4_000);
        let two_n = plan_time_for_renames(8_000);
        assert!(
            two_n.as_secs_f64() < n.as_secs_f64() * 3.0,
            "N: {n:?}, 2N: {two_n:?}"
        );
    }

    #[test]
    fn unclosed_command_warns() {
        let mut cmd = dummy_command();
        cmd.ended_at = None;
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let plan = plan(cmd, &[], &probe, &store);
        assert!(
            plan.warnings
                .iter()
                .any(|w| matches!(w, PlanWarning::UnclosedCommand))
        );
    }

    #[test]
    fn partial_events_are_dropped_with_warning() {
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: true,
            kind: CaptureEventKind::FilePreImage {
                inode: InodeRef::new(1, 1),
                path: PathBuf::from("/tmp/x"),
                blob: BlobHash::from_bytes([1; 32]),
                meta: meta(0),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert!(p.is_empty());
        assert!(
            p.warnings
                .iter()
                .any(|w| matches!(w, PlanWarning::PartialEvents { dropped: 1 }))
        );
    }

    /// Review of #232, item 2: a shim gap marker and, optionally, a
    /// pre-image of the same path from `source`. Returns the plan's
    /// capture-gap refusals.
    fn capture_gap_refusals(pre: Option<crate::FilePreImageSource>) -> usize {
        capture_gap_refusals_at(pre, 1)
    }

    /// The gap is stamped 2; the pre-image `pre_ts`.
    fn capture_gap_refusals_at(pre: Option<crate::FilePreImageSource>, pre_ts: u64) -> usize {
        capture_gap_refusals_wall(pre, pre_ts, 0)
    }

    /// As [`capture_gap_refusals_at`], with the gap's wall clock set to
    /// `gap_wall`. The pre-image's captured mtime is 0 (unknown).
    fn capture_gap_refusals_wall(
        pre: Option<crate::FilePreImageSource>,
        pre_ts: u64,
        gap_wall: u64,
    ) -> usize {
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 5);
        let blob = BlobHash::from_bytes([0xAB; 32]);
        let path = PathBuf::from("/tmp/big.bin");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(100),
            },
            None,
        );
        store.put_blob(blob, 50);
        let command = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let mut events = vec![CaptureEvent {
            id: EventId(2),
            command,
            ts: TimePoint::new(2, gap_wall),
            partial: false,
            kind: CaptureEventKind::CaptureRefused {
                class: "capture-gap".into(),
                path: path.clone(),
                detail: "the file existed before the write".into(),
            },
        }];
        if let Some(source) = pre {
            events.push(CaptureEvent {
                id: EventId(1),
                command,
                ts: TimePoint::new(pre_ts, 0),
                partial: false,
                kind: CaptureEventKind::FilePreImage {
                    inode,
                    path: path.clone(),
                    blob,
                    meta: meta(50),
                    post_content_hash: None,
                    source,
                },
            });
        }
        plan(dummy_command(), &events, &probe, &store)
            .nodes
            .iter()
            .filter(|n| matches!(&n.op, InverseOp::Refuse { class, .. } if class == "capture-gap"))
            .count()
    }

    /// Review of #232 medium review, item 6: a command-scoped refusal reads
    /// as one about the command, not about one path's earlier state.
    #[test]
    fn command_capture_gap_has_command_level_wording() {
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::CaptureRefused {
                class: crate::events::COMMAND_CAPTURE_GAP.into(),
                path: PathBuf::from("/tmp"),
                detail: "a shim from an older version".into(),
            },
        };
        let p = plan(
            dummy_command(),
            &[ev],
            &InMemoryProbe::new(),
            &InMemoryStore::new(),
        );
        let [node] = p.nodes.as_slice() else {
            panic!("{:#?}", p.nodes);
        };
        let InverseOp::Refuse { remediation, .. } = &node.op else {
            panic!("{node:#?}");
        };
        let text = remediation.as_deref().unwrap();
        assert!(text.contains("this command's changes"), "{text}");
        assert!(!text.contains("this path"), "{text}");
    }

    /// Low re-review of #232: a pre-image with an unknown mtime (0) taken
    /// after the gap cannot show it predates the gapped write, so the
    /// refusal stands.
    #[test]
    fn unknown_mtime_does_not_cover_a_later_gap() {
        assert_eq!(
            capture_gap_refusals_wall(
                Some(crate::FilePreImageSource::Other),
                3,
                1_800_000_000_000_000_000,
            ),
            1
        );
    }

    #[test]
    fn kernel_tier_pre_image_covers_a_shim_capture_gap() {
        assert_eq!(
            capture_gap_refusals(Some(crate::FilePreImageSource::Other)),
            0
        );
        assert_eq!(
            capture_gap_refusals(Some(crate::FilePreImageSource::EsAuthPreMutation)),
            0
        );
    }

    /// Review of #232 round 2, item 3: `open(O_TRUNC)` the shim could not
    /// capture (gap at 2), then a later rewrite the kernel tier captured
    /// (pre-image at 5, of the already-truncated file). The later bytes
    /// are not the pre-command state: the refusal stands.
    #[test]
    fn a_kernel_pre_image_after_the_gap_does_not_cover_it() {
        assert_eq!(
            capture_gap_refusals_at(Some(crate::FilePreImageSource::Other), 5),
            1
        );
        assert_eq!(
            capture_gap_refusals_at(Some(crate::FilePreImageSource::Other), 2),
            0
        );
    }

    #[test]
    fn capture_gap_stands_when_no_other_tier_captured_the_path() {
        assert_eq!(capture_gap_refusals(None), 1);
        // A shim pre-image of the path (another open, or the rename walk)
        // is no evidence the gapped write was covered.
        assert_eq!(
            capture_gap_refusals(Some(crate::FilePreImageSource::ShimPreMutation)),
            1
        );
        assert_eq!(
            capture_gap_refusals(Some(crate::FilePreImageSource::ShimRenameSubtree)),
            1
        );
    }

    #[test]
    fn file_pre_image_emits_content_and_metadata() {
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 5);
        let blob = BlobHash::from_bytes([0xAB; 32]);
        let path = PathBuf::from("/tmp/foo");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(100),
            },
            None,
        );
        store.put_blob(blob, 50);
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: path.clone(),
                blob,
                meta: meta(50),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert_eq!(p.nodes.len(), 2);
        assert!(matches!(p.nodes[0].op, InverseOp::RestoreContent { .. }));
        assert!(matches!(p.nodes[1].op, InverseOp::RestoreMetadata { .. }));
        assert!(p.nodes[0].conflict.is_none(), "{:?}", p.nodes[0].conflict);
        assert!(!p.has_blocking_conflicts());
        assert_eq!(p.content_restore_count(), 1);
    }

    fn flags_pre_image(inode: InodeRef, path: &str, flags: u32, logical: u64) -> CaptureEvent {
        let mut captured = meta(0);
        captured.flags = flags;
        CaptureEvent {
            id: EventId(logical),
            command: dummy_command().command,
            ts: TimePoint::new(logical, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: PathBuf::from(path),
                blob: BlobHash::from_bytes([logical as u8; 32]),
                meta: captured,
                post_content_hash: None,
                source: crate::FilePreImageSource::ShimFlagsPreMutation,
            },
        }
    }

    #[test]
    fn shim_flags_preimage_emits_only_restore_flags() {
        let inode = InodeRef::new(1, 5);
        let path = PathBuf::from("/tmp/flags-only");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let p = plan(
            dummy_command(),
            &[flags_pre_image(inode, path.to_str().unwrap(), 0, 1)],
            &probe,
            &InMemoryStore::new(),
        );
        assert_eq!(p.nodes.len(), 1, "{:#?}", p.nodes);
        assert!(matches!(
            p.nodes[0].op,
            InverseOp::RestoreFlags { flags: 0, .. }
        ));
        assert_eq!(p.content_restore_count(), 0);
    }

    #[test]
    fn shim_flags_preimage_does_not_suppress_created_path_unlink() {
        let inode = InodeRef::new(1, 6);
        let path = PathBuf::from("/tmp/created-then-flagged");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let create = CaptureEvent {
            id: EventId(1),
            command: dummy_command().command,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let flags = flags_pre_image(inode, path.to_str().unwrap(), 0, 2);
        let p = plan(
            dummy_command(),
            &[create, flags],
            &probe,
            &InMemoryStore::new(),
        );
        assert_eq!(p.nodes.len(), 2, "{:#?}", p.nodes);
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreFlags { .. }))
        );
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::Unlink { .. }))
        );
        assert!(!p.nodes.iter().any(|n| matches!(
            n.op,
            InverseOp::RestoreContent { .. } | InverseOp::RestoreMetadata { .. }
        )));
    }

    #[test]
    fn shim_flags_preimage_does_not_suppress_reverse_rename() {
        let inode = InodeRef::new(1, 7);
        let from = PathBuf::from("/tmp/flags-before-rename");
        let to = PathBuf::from("/tmp/flags-after-rename");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            to.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let rename = CaptureEvent {
            id: EventId(1),
            command: dummy_command().command,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                from: from.clone(),
                to: to.clone(),
                inode,
            }),
        };
        let flags = flags_pre_image(inode, to.to_str().unwrap(), 0, 2);
        let p = plan(
            dummy_command(),
            &[rename, flags],
            &probe,
            &InMemoryStore::new(),
        );
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreFlags { .. }))
        );
        assert!(p.nodes.iter().any(|n| matches!(
            &n.op,
            InverseOp::Rename { from: f, to: t } if f == &to && t == &from
        )));
    }

    fn xattr_pre_image(inode: InodeRef, path: &str, logical: u64) -> CaptureEvent {
        let mut captured = meta(0);
        captured.xattrs.insert("user.k".into(), b"old".to_vec());
        CaptureEvent {
            id: EventId(logical),
            command: dummy_command().command,
            ts: TimePoint::new(logical, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: PathBuf::from(path),
                blob: BlobHash::from_bytes([logical as u8; 32]),
                meta: captured,
                post_content_hash: None,
                source: crate::FilePreImageSource::ShimXattrPreMutation,
            },
        }
    }

    #[test]
    fn shim_xattr_preimage_restores_metadata_never_content() {
        let inode = InodeRef::new(1, 20);
        let path = PathBuf::from("/tmp/xattr-only");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(9),
            },
            None,
        );
        let p = plan(
            dummy_command(),
            &[xattr_pre_image(inode, path.to_str().unwrap(), 1)],
            &probe,
            &InMemoryStore::new(),
        );
        assert_eq!(p.nodes.len(), 1, "{:#?}", p.nodes);
        assert!(matches!(
            &p.nodes[0].op,
            InverseOp::RestoreMetadata { target, .. } if target.xattrs.contains_key("user.k")
        ));
        assert_eq!(p.content_restore_count(), 0);
        assert!(!p.has_blocking_conflicts(), "{:#?}", p.nodes);
    }

    #[test]
    fn shim_xattr_preimage_does_not_count_as_a_content_pre_image() {
        // #216: a moved file with only an xattr record has no pre-image,
        // so the rename is reversed and no bytes are restored.
        let inode = InodeRef::new(1, 21);
        let from = PathBuf::from("/tmp/xattr-before-rename");
        let to = PathBuf::from("/tmp/xattr-after-rename");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            to.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let rename = CaptureEvent {
            id: EventId(1),
            command: dummy_command().command,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                from: from.clone(),
                to: to.clone(),
                inode,
            }),
        };
        let xattr = xattr_pre_image(inode, to.to_str().unwrap(), 2);
        let p = plan(
            dummy_command(),
            &[rename, xattr],
            &probe,
            &InMemoryStore::new(),
        );
        assert_eq!(p.content_restore_count(), 0, "{:#?}", p.nodes);
        assert!(p.nodes.iter().any(|n| matches!(
            &n.op,
            InverseOp::Rename { from: f, to: t } if f == &to && t == &from
        )));
        assert!(
            !p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreContent { .. }))
        );
    }

    #[test]
    fn shim_xattr_restore_keeps_the_recorded_st_flags() {
        let inode = InodeRef::new(1, 22);
        let path = PathBuf::from("/tmp/xattr-hidden");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let mut ev = xattr_pre_image(inode, path.to_str().unwrap(), 1);
        if let CaptureEventKind::FilePreImage { meta, .. } = &mut ev.kind {
            meta.flags = 0x8000; // UF_HIDDEN
        }
        let p = plan(dummy_command(), &[ev], &probe, &InMemoryStore::new());
        assert!(matches!(
            &p.nodes[0].op,
            InverseOp::RestoreMetadata { target, .. } if target.flags == 0x8000
        ));
    }

    #[test]
    fn shim_xattr_record_survives_atomic_replace_without_blocking() {
        // setxattr, then `sed -i` style: a content pre-image of the old
        // inode and an unlink, with a new inode at the path at undo.
        let old = InodeRef::new(1, 23);
        let new = InodeRef::new(1, 24);
        let path = PathBuf::from("/tmp/xattr-replaced");
        let blob = BlobHash::from_bytes([0xCD; 32]);
        let mut store = InMemoryStore::new();
        store.put_blob(blob, 5);
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode: new,
                meta: meta(3),
            },
            None,
        );
        let content = CaptureEvent {
            id: EventId(2),
            command: dummy_command().command,
            ts: TimePoint::new(2, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode: old,
                path: path.clone(),
                blob,
                meta: meta(5),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let unlink = CaptureEvent {
            id: EventId(3),
            command: dummy_command().command,
            ts: TimePoint::new(3, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode: old,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let events = vec![
            xattr_pre_image(old, path.to_str().unwrap(), 1),
            content,
            unlink,
        ];
        let p = plan(dummy_command(), &events, &probe, &store);
        assert!(!p.has_blocking_conflicts(), "{:#?}", p.nodes);
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreMetadata { .. })),
            "{:#?}",
            p.nodes
        );
    }

    #[test]
    fn shim_xattr_record_with_unknown_inode_refuses_only_itself() {
        let known = InodeRef::new(1, 25);
        let other = PathBuf::from("/tmp/xattr-other-flags");
        let unknown_path = PathBuf::from("/tmp/xattr-unknown");
        let mut probe = InMemoryProbe::new();
        for (p, i) in [(&other, known), (&unknown_path, InodeRef::new(1, 26))] {
            probe.insert(
                p.clone(),
                ProbeStat {
                    inode: i,
                    meta: meta(0),
                },
                None,
            );
        }
        let events = vec![
            flags_pre_image(known, other.to_str().unwrap(), 0, 1),
            xattr_pre_image(InodeRef::new(0, 0), unknown_path.to_str().unwrap(), 2),
        ];
        let p = plan(dummy_command(), &events, &probe, &InMemoryStore::new());
        assert!(!p.has_blocking_conflicts(), "{:#?}", p.nodes);
        assert!(p.nodes.iter().any(|n| matches!(
            &n.op,
            InverseOp::Refuse { class, reason, .. }
                if class == "xattr-unknown-inode" && reason.contains("xattr-unknown")
        )));
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreFlags { .. }))
        );
    }

    #[test]
    fn xattr_restore_survives_hardlink_live_alias_filter() {
        // ln a b; setxattr b; rm a; rm b
        let inode = InodeRef::new(1, 27);
        let dead = PathBuf::from("/tmp/xattr-hardlink-dead");
        let live = PathBuf::from("/tmp/xattr-hardlink-live");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            live.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let unlink = |id: u64, path: PathBuf| CaptureEvent {
            id: EventId(id),
            command: dummy_command().command,
            ts: TimePoint::new(id, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path,
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let events = vec![
            xattr_pre_image(inode, live.to_str().unwrap(), 1),
            unlink(2, dead.clone()),
            unlink(3, live.clone()),
        ];
        let p = plan(dummy_command(), &events, &probe, &InMemoryStore::new());
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreMetadata { .. })),
            "{:#?}",
            p.nodes
        );
    }

    #[test]
    fn legacy_xattr_row_with_empty_blob_never_restores_content() {
        // Journaled before ShimXattrPreMutation: ShimPreMutation, the
        // empty blob, and a file that has bytes.
        let inode = InodeRef::new(1, 28);
        let path = PathBuf::from("/tmp/xattr-legacy");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(9),
            },
            None,
        );
        let mut ev = xattr_pre_image(inode, path.to_str().unwrap(), 1);
        if let CaptureEventKind::FilePreImage {
            blob, meta, source, ..
        } = &mut ev.kind
        {
            *blob = BlobHash::from_bytes(*blake3::hash(b"").as_bytes());
            meta.size = 9;
            *source = crate::FilePreImageSource::ShimPreMutation;
        }
        let p = plan(dummy_command(), &[ev], &probe, &InMemoryStore::new());
        assert_eq!(p.content_restore_count(), 0, "{:#?}", p.nodes);
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreMetadata { .. }))
        );
    }

    #[test]
    fn shim_and_kqueue_flags_events_emit_one_restore_flags() {
        let inode = InodeRef::new(1, 8);
        let path = PathBuf::from("/tmp/flags-dedupe");
        let mut probe = InMemoryProbe::new();
        let mut current = meta(0);
        current.flags = 2;
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: current,
            },
            None,
        );
        let before = meta(0);
        let mut after = before.clone();
        after.flags = 2;
        let helper = CaptureEvent {
            id: EventId(2),
            command: dummy_command().command,
            ts: TimePoint::new(2, 0),
            partial: false,
            kind: CaptureEventKind::MetadataChange {
                inode,
                path: path.clone(),
                before,
                after,
            },
        };
        let p = plan(
            dummy_command(),
            &[flags_pre_image(inode, path.to_str().unwrap(), 0, 1), helper],
            &probe,
            &InMemoryStore::new(),
        );
        assert_eq!(
            p.nodes
                .iter()
                .filter(|n| matches!(n.op, InverseOp::RestoreFlags { .. }))
                .count(),
            1,
            "{:#?}",
            p.nodes
        );
        assert!(
            !p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreMetadata { .. }))
        );
    }

    #[test]
    fn repeated_cyclic_flags_changes_preserve_reverse_order() {
        let inode = InodeRef::new(1, 82);
        let path = PathBuf::from("/tmp/flags-cycle");
        let mut probe = InMemoryProbe::new();
        let mut current = meta(0);
        current.flags = 2;
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: current,
            },
            None,
        );
        let metadata_event = |id: u64, before_flags: u32, after_flags: u32| {
            let mut before = meta(0);
            before.flags = before_flags;
            let mut after = before.clone();
            after.flags = after_flags;
            CaptureEvent {
                id: EventId(id),
                command: dummy_command().command,
                ts: TimePoint::new(id, 0),
                partial: false,
                kind: CaptureEventKind::MetadataChange {
                    inode,
                    path: path.clone(),
                    before,
                    after,
                },
            }
        };

        // Two helper-only mutations cycle 0 -> 1 -> 0, followed by a
        // shimmed 0 -> 2 mutation that kqueue also observes. A global
        // `(inode, pre_flags)` dedupe would incorrectly suppress both
        // helper events whose pre-value is 0 and leave undo at 1.
        let events = vec![
            metadata_event(1, 0, 1),
            metadata_event(2, 1, 0),
            flags_pre_image(inode, path.to_str().unwrap(), 0, 3),
            metadata_event(4, 0, 2),
        ];
        let p = plan(dummy_command(), &events, &probe, &InMemoryStore::new());
        let targets: Vec<u32> = p
            .nodes
            .iter()
            .filter_map(|n| match &n.op {
                InverseOp::RestoreFlags { flags, .. } => Some(*flags),
                _ => None,
            })
            .collect();
        assert_eq!(targets, vec![0, 1, 0], "{:#?}", p.nodes);
    }

    #[test]
    fn pure_flags_metadata_change_uses_field_specific_inverse() {
        let inode = InodeRef::new(1, 80);
        let path = PathBuf::from("/tmp/flags-helper-only");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let mut before = meta(0);
        before.flags = 1;
        let mut after = before.clone();
        after.flags = 2;
        let event = CaptureEvent {
            id: EventId(1),
            command: dummy_command().command,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::MetadataChange {
                inode,
                path,
                before,
                after,
            },
        };
        let p = plan(dummy_command(), &[event], &probe, &InMemoryStore::new());
        assert!(matches!(
            p.nodes.as_slice(),
            [PlanNode {
                op: InverseOp::RestoreFlags { flags: 1, .. },
                ..
            }]
        ));
    }

    #[test]
    fn flags_then_unlink_keeps_captured_inode_guard() {
        let inode = InodeRef::new(1, 81);
        let path = PathBuf::from("/tmp/flags-then-unlink");
        let unlink = CaptureEvent {
            id: EventId(2),
            command: dummy_command().command,
            ts: TimePoint::new(2, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let events = vec![flags_pre_image(inode, path.to_str().unwrap(), 0, 1), unlink];
        let p = plan(
            dummy_command(),
            &events,
            &InMemoryProbe::new(),
            &InMemoryStore::new(),
        );
        assert!(matches!(
            p.nodes.first().map(|n| &n.op),
            Some(InverseOp::RecreatePath { path: p, .. }) if p == &path
        ));
        assert!(p.nodes.iter().any(|n| matches!(
            &n.op,
            InverseOp::RestoreFlags {
                inode: captured,
                path: p,
                ..
            } if p == &path && captured == &inode
        )));
    }

    #[test]
    fn flags_restore_survives_hardlink_live_alias_filter() {
        let inode = InodeRef::new(1, 9);
        let dead = PathBuf::from("/tmp/flags-hardlink-dead");
        let live = PathBuf::from("/tmp/flags-hardlink-live");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            live.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let unlink = |id: u64, path: PathBuf| CaptureEvent {
            id: EventId(id),
            command: dummy_command().command,
            ts: TimePoint::new(id, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path,
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let events = vec![
            flags_pre_image(inode, live.to_str().unwrap(), 0, 1),
            unlink(2, dead.clone()),
            unlink(3, live.clone()),
        ];
        let p = plan(dummy_command(), &events, &probe, &InMemoryStore::new());
        assert!(
            p.nodes
                .iter()
                .any(|n| matches!(n.op, InverseOp::RestoreFlags { .. }))
        );
        assert!(p.nodes.iter().any(|n| matches!(
            &n.op,
            InverseOp::CreateHardlink { source, target }
                if source == &live && target == &dead
        )));
    }

    #[test]
    fn flags_restore_on_unlinked_alias_routes_through_survivor() {
        let inode = InodeRef::new(1, 10);
        let dead = PathBuf::from("/tmp/flags-hardlink-dead-source");
        let live = PathBuf::from("/tmp/flags-hardlink-survivor");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            live.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let unlink = |id: u64, path: PathBuf| CaptureEvent {
            id: EventId(id),
            command: dummy_command().command,
            ts: TimePoint::new(id, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path,
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let events = vec![
            flags_pre_image(inode, dead.to_str().unwrap(), 0, 1),
            unlink(2, dead.clone()),
            unlink(3, live.clone()),
        ];
        let p = plan(dummy_command(), &events, &probe, &InMemoryStore::new());
        assert!(p.nodes.iter().any(|n| matches!(
            &n.op,
            InverseOp::RestoreFlags { path, .. } if path == &live
        )));
    }

    #[test]
    fn missing_blob_yields_missing_conflict() {
        let mut probe = InMemoryProbe::new();
        let store = InMemoryStore::new(); // no blobs inserted
        let inode = InodeRef::new(1, 5);
        let path = PathBuf::from("/tmp/foo");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(100),
            },
            None,
        );
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path,
                blob: BlobHash::from_bytes([0xFF; 32]),
                meta: meta(50),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert!(matches!(
            p.nodes[0].conflict,
            Some(Conflict::Missing { .. })
        ));
    }

    #[test]
    fn missing_path_yields_missing_conflict() {
        let probe = InMemoryProbe::new(); // path not inserted
        let mut store = InMemoryStore::new();
        let blob = BlobHash::from_bytes([0xCD; 32]);
        store.put_blob(blob, 10);
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode: InodeRef::new(1, 5),
                path: PathBuf::from("/tmp/gone"),
                blob,
                meta: meta(10),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert!(matches!(
            p.nodes[0].conflict,
            Some(Conflict::Missing { .. })
        ));
    }

    #[test]
    fn inode_changed_yields_phantom_conflict() {
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let captured_inode = InodeRef::new(1, 5);
        let current_inode = InodeRef::new(1, 999); // different
        let path = PathBuf::from("/tmp/x");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode: current_inode,
                meta: meta(100),
            },
            None,
        );
        let blob = BlobHash::from_bytes([0xAA; 32]);
        store.put_blob(blob, 10);
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode: captured_inode,
                path,
                blob,
                meta: meta(50),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert!(matches!(
            p.nodes[0].conflict,
            Some(Conflict::Phantom { .. })
        ));
        assert!(p.has_blocking_conflicts());
    }

    #[test]
    fn reverse_chronological_order_puts_unlink_before_preimage() {
        // Simulate `rm foo`: T1 = FilePreImage, T2 = TreeOp::Unlink.
        //
        // G01.5: the planner now classifies Unlink+PreImage with no
        // Create/Rename as atomic_replace regardless of whether the
        // path or its parent exist at undo time. The executor's
        // RestoreContent recreates missing parents via `mkdir -p`
        // and creates the target via tmpfile + rename, so a
        // dedicated RecreatePath inverse is redundant + racy.
        // The plan is now: RestoreContent + RestoreMetadata.
        let probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 7);
        let blob = BlobHash::from_bytes([1; 32]);
        store.put_blob(blob, 10);
        let path = PathBuf::from("/tmp/foo");
        let pre = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: path.clone(),
                blob,
                meta: meta(50),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let unlink = CaptureEvent {
            id: EventId(2),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(2, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(dummy_command(), &[pre, unlink], &probe, &store);
        assert!(
            matches!(p.nodes[0].op, InverseOp::RestoreContent { .. }),
            "expected RestoreContent first; got {:?}",
            p.nodes[0].op
        );
        assert!(
            matches!(p.nodes[1].op, InverseOp::RestoreMetadata { .. }),
            "expected RestoreMetadata second; got {:?}",
            p.nodes.get(1).map(|n| &n.op)
        );
        assert_eq!(
            p.nodes.len(),
            2,
            "expected exactly 2 ops (atomic-replace shape); got: {:?}",
            p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn directory_unlink_emits_recreate_with_directory_kind() {
        // G02 — a TreeOp::Unlink with kind=Directory must produce
        // a RecreatePath whose kind is Directory (and whose mode
        // is the captured mode), not the pre-G02 hard-coded
        // Regular/0o100644. Without this, `git clean -fd` undo
        // recreates removed untracked dirs as regular files.
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let inode = InodeRef::new(1, 42);
        let path = PathBuf::from("/scratch/junk");
        let unlink_dir = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Directory,
                mode: 0o040700,
            }),
        };
        let p = plan(dummy_command(), &[unlink_dir], &probe, &store);
        let node = p
            .nodes
            .iter()
            .find(|n| matches!(&n.op, InverseOp::RecreatePath { path: p, .. } if p == &path));
        let node = node.expect("expected RecreatePath for the unlinked dir");
        match &node.op {
            InverseOp::RecreatePath {
                kind: emitted_kind,
                mode: emitted_mode,
                ..
            } => {
                assert_eq!(
                    *emitted_kind,
                    crate::metadata::FileKind::Directory,
                    "RecreatePath kind should be Directory"
                );
                assert_eq!(
                    *emitted_mode & 0o7777,
                    0o0700,
                    "RecreatePath mode should preserve captured perm bits (0o700)"
                );
            }
            other => panic!("expected RecreatePath, got {other:?}"),
        }
    }

    #[test]
    fn regular_file_unlink_with_only_mode_captured_refuses() {
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let inode = InodeRef::new(1, 43);
        let path = PathBuf::from("/scratch/script.sh");
        let unlink_exec = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100755,
            }),
        };
        let p = plan(dummy_command(), &[unlink_exec], &probe, &store);
        assert!(matches!(&p.nodes[..], [PlanNode {
            op: InverseOp::Refuse { class, reason, .. }, ..
        }] if class == "file-content-uncaptured" && reason.contains(path.to_str().unwrap())));
    }

    #[test]
    fn atomic_rename_coalesces_to_single_restore() {
        // W01.B.fix-rename-coalescing — the signature is:
        //   TreeOp::Create at P (new inode appears via rename)
        //   FilePreImage of P (OLD inode bytes, captured pre-unlink)
        //   TreeOp::Unlink at P (old inode disappears)
        // The user wrote "modify P"; the inverse is just RestoreContent(P).
        // We must NOT emit Unlink (from Create) or RecreatePath (from
        // Unlink) for that path — they'd race with RestoreContent and
        // trip the orchestrator's precondition_conflict.
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let old_inode = InodeRef::new(1, 100);
        let new_inode = InodeRef::new(1, 200);
        let path = PathBuf::from("/tmp/atomic-replace");
        // Current state on disk: the NEW inode lives at the path
        // (mirrors what's on disk after the user's atomic-rename).
        probe.insert(
            path.clone(),
            ProbeStat {
                inode: new_inode,
                meta: meta(60),
            },
            None,
        );
        let blob = BlobHash::from_bytes([0xCC; 32]);
        store.put_blob(blob, 42);

        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let create = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode: new_inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let pre = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(11, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode: old_inode,
                path: path.clone(),
                blob,
                meta: meta(50),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let unlink = CaptureEvent {
            id: EventId(3),
            command: cmd,
            ts: TimePoint::new(12, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode: old_inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(dummy_command(), &[create, pre, unlink], &probe, &store);

        // Expect ONLY RestoreContent + RestoreMetadata (from FilePreImage).
        // NO Unlink (from Create) and NO RecreatePath (from Unlink).
        let has_restore_content = p
            .nodes
            .iter()
            .any(|n| matches!(n.op, InverseOp::RestoreContent { .. }));
        let has_restore_metadata = p
            .nodes
            .iter()
            .any(|n| matches!(n.op, InverseOp::RestoreMetadata { .. }));
        let has_unlink = p.nodes.iter().any(|n| matches!(&n.op, InverseOp::Unlink { path: p } if p == &PathBuf::from("/tmp/atomic-replace")));
        let has_recreate = p.nodes.iter().any(|n| matches!(&n.op, InverseOp::RecreatePath { path: p, .. } if p == &PathBuf::from("/tmp/atomic-replace")));

        assert!(has_restore_content, "RestoreContent inverse missing");
        assert!(has_restore_metadata, "RestoreMetadata inverse missing");
        assert!(
            !has_unlink,
            "atomic-replace path should NOT get a Unlink inverse"
        );
        assert!(
            !has_recreate,
            "atomic-replace path should NOT get a RecreatePath inverse"
        );
        assert!(
            !p.has_blocking_conflicts(),
            "plan should not have blocking conflicts"
        );
    }

    #[test]
    fn race_loss_marker_create_still_emits_unlink_inverse() {
        // AR01.2 race-loss marker — `handle_lsm_create` lost the
        // post-open/fstat race; the dentry is gone by the time
        // userspace fstats it. The helper still emits a TreeOp::Create
        // with dev=0 / inode=0 (marker shape) so the planner has
        // *some* event to invert. The file may or may not be on disk
        // at undo-time; the inverse Unlink either deletes it or
        // no-ops via the Missing-conflict path. Either way, the
        // planner MUST NOT drop the event silently — that would
        // leave the freshly-created file on disk post-undo.
        let mut probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let path = PathBuf::from("/tmp/race-loss-target");
        // Simulate: by undo time, the file is back on disk (the
        // helper's fstat race lost, but the kernel completed the
        // create syscall — the file exists with a real inode now).
        // The marker's inode-0 isn't load-bearing; the path is.
        let live_inode = InodeRef::new(1, 9999);
        probe.insert(
            path.clone(),
            ProbeStat {
                inode: live_inode,
                meta: meta(0),
            },
            None,
        );

        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let marker_create = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode: InodeRef::new(0, 0),
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0,
            }),
        };

        let p = plan(dummy_command(), &[marker_create], &probe, &store);

        let has_unlink = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::Unlink { path: pp } if pp == &path));
        assert!(
            has_unlink,
            "race-loss marker TreeOp::Create (dev=0/inode=0) must still emit an Unlink inverse keyed by path"
        );
        assert!(
            !p.has_blocking_conflicts(),
            "race-loss marker plan should be conflict-free when the path is live on disk"
        );
    }

    #[test]
    fn lsm_rename_target_clobber_coalesces_to_single_restore() {
        // AR01.1 follow-up — the Linux LSM `inode_rename` hook
        // produces a different shape than BSD kqueue:
        //   TreeOp::Rename(.lock -> P)           (existing rename emit)
        //   FilePreImage of P (OLD inode bytes)  (fix-rename-target-preimage)
        //   TreeOp::Unlink at P (OLD inode)      (is_delete=true paired)
        // i.e. PreImage + Unlink on the destination path with NO
        // Create. The W01.B classifier missed this and the planner
        // emitted RestoreContent + RecreatePath + ReverseRename, all
        // three of which raced ordering and intermittently deleted P
        // outright (PR #29 forensics). Treating the rename's
        // destination identically to a Create for classification
        // purposes closes the gap: classify_replace_paths buckets
        // P as atomic_replace, and the Rename + Unlink inverses get
        // suppressed.
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let old_inode = InodeRef::new(1, 100);
        let new_inode = InodeRef::new(1, 200);
        let dest = PathBuf::from("/tmp/.git/HEAD");
        let src = PathBuf::from("/tmp/.git/HEAD.lock");
        // Current on-disk state: NEW inode lives at the destination
        // (post-rename) and the source path is gone.
        probe.insert(
            dest.clone(),
            ProbeStat {
                inode: new_inode,
                meta: meta(60),
            },
            None,
        );
        let blob = BlobHash::from_bytes([0xDD; 32]);
        store.put_blob(blob, 42);

        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let pre = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode: old_inode,
                path: dest.clone(),
                blob,
                meta: meta(50),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let unlink = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(11, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode: old_inode,
                path: dest.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let rename = CaptureEvent {
            id: EventId(3),
            command: cmd,
            ts: TimePoint::new(12, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                inode: new_inode,
                from: src.clone(),
                to: dest.clone(),
            }),
        };
        let p = plan(dummy_command(), &[pre, unlink, rename], &probe, &store);

        // Expect ONLY RestoreContent + RestoreMetadata for the dest.
        // The Unlink and Rename inverses must be suppressed.
        let has_restore_content = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::RestoreContent { path, .. } if path == &dest));
        let has_recreate = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::RecreatePath { path, .. } if path == &dest));
        let has_reverse_rename = p.nodes.iter().any(
            |n| matches!(&n.op, InverseOp::Rename { from, to } if from == &dest && to == &src),
        );
        assert!(has_restore_content, "RestoreContent inverse missing");
        assert!(
            !has_recreate,
            "rename-destination atomic-replace must NOT emit RecreatePath inverse"
        );
        assert!(
            !has_reverse_rename,
            "rename-destination atomic-replace must NOT emit ReverseRename inverse"
        );
        assert!(
            !p.has_blocking_conflicts(),
            "plan should not have blocking conflicts"
        );
    }

    #[test]
    fn transient_lock_pattern_suppresses_all_inverses() {
        // Signature: TreeOp::Create + FilePreImage + TreeOp::Unlink
        // for one path, AND the path is gone at undo time. Real-world
        // example: git's `.git/index.lock` — created, written,
        // renamed-away within one command. The user has no
        // meaningful state to undo here. We should produce ZERO
        // inverses for this path.
        let probe = InMemoryProbe::new(); // NOTE: path NOT inserted.
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 333);
        let path = PathBuf::from("/tmp/git/index.lock");
        let blob = BlobHash::from_bytes([0xDD; 32]);
        store.put_blob(blob, 0);

        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let create = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let pre = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(11, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: path.clone(),
                blob,
                meta: meta(50),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let unlink = CaptureEvent {
            id: EventId(3),
            command: cmd,
            ts: TimePoint::new(12, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(dummy_command(), &[create, pre, unlink], &probe, &store);

        let nodes_for_path: Vec<_> = p
            .nodes
            .iter()
            .filter(|n| {
                matches!(&n.op,
                    InverseOp::RestoreContent { path: p, .. }
                    | InverseOp::RestoreMetadata { path: p, .. }
                    | InverseOp::Unlink { path: p }
                    | InverseOp::RecreatePath { path: p, .. }
                    if p == &PathBuf::from("/tmp/git/index.lock")
                )
            })
            .collect();
        assert!(
            nodes_for_path.is_empty(),
            "transient lock should produce zero inverses, got: {:?}",
            nodes_for_path.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn scratch_file_no_preimage_suppresses_inverses() {
        // A file created AND unlinked in the same command with NO
        // pre-image (it never existed before): the inverse is a no-op.
        // Real-world example: git creates `.git/index.lock` as a
        // brand-new file then renames it onto `.git/index`. The lock
        // path itself has no pre-existing content to restore — the
        // planner used to emit Unlink+RecreatePath, the latter
        // tripping ConflictMissing because we have no bytes for it.
        let probe = InMemoryProbe::new(); // path absent at undo
        let store = InMemoryStore::new();
        let inode = InodeRef::new(1, 999);
        let path = PathBuf::from("/tmp/git/index.lock");
        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let create = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let unlink = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(11, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(dummy_command(), &[create, unlink], &probe, &store);
        let nodes_for_path: Vec<_> = p
            .nodes
            .iter()
            .filter(|n| {
                matches!(&n.op,
                    InverseOp::Unlink { path: p } | InverseOp::RecreatePath { path: p, .. }
                    if p == &PathBuf::from("/tmp/git/index.lock")
                )
            })
            .collect();
        assert!(
            nodes_for_path.is_empty(),
            "scratch file with no pre-image should produce zero inverses, got: {:?}",
            nodes_for_path.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn pure_create_still_gets_unlink_inverse() {
        // Coalescing should ONLY trigger when the path is also gone
        // at undo time. A pure TreeOp::Create whose path STILL EXISTS
        // (the command genuinely created something that survived)
        // keeps its Unlink inverse.
        let inode = InodeRef::new(1, 42);
        let path = PathBuf::from("/tmp/newdir");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let store = InMemoryStore::new();
        let create = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Directory,
                mode: 0o040755,
            }),
        };
        let p = plan(dummy_command(), &[create], &probe, &store);
        assert!(matches!(p.nodes[0].op, InverseOp::Unlink { .. }));
    }

    #[test]
    fn rename_plus_duplicate_create_suppresses_unlink_inverse() {
        // W06.A.5: on FreeBSD, an LD_PRELOAD'd `mv` fires the shim's
        // rename interposer (TreeOp::Rename) AND the kqueue dir-diff
        // observes the new file appearing (TreeOp::Create) — two
        // views of one logical move. Pre-W06.A.5 the planner emitted
        // both inverses; ReverseRename moved the file back to src
        // and the duplicate Unlink then deleted it, leaving src
        // empty. This test pins the suppression: when Create.path ==
        // Rename.to and no Unlink fires, drop the Create's Unlink
        // inverse and let the Rename inverse handle restoration.
        let dst = PathBuf::from("/tmp/dst/file.txt");
        let src = PathBuf::from("/tmp/src/file.txt");
        let inode = InodeRef::new(1, 42);
        let mut probe = InMemoryProbe::new();
        probe.insert(
            dst.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let store = InMemoryStore::new();
        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let rename = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                from: src.clone(),
                to: dst.clone(),
                inode,
            }),
        };
        let create = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(11, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode,
                path: dst.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(dummy_command(), &[rename, create], &probe, &store);
        let unlinks_for_dst: Vec<_> = p
            .nodes
            .iter()
            .filter(|n| matches!(&n.op, InverseOp::Unlink { path } if path == &dst))
            .collect();
        assert!(
            unlinks_for_dst.is_empty(),
            "duplicate Create at rename destination should NOT emit Unlink; got: {:?}",
            unlinks_for_dst.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
        // The Rename's inverse must still be present (Rename inverse
        // moves dst → src to undo the user's mv).
        let has_reverse_rename = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::Rename { from, to } if from == &dst && to == &src));
        assert!(
            has_reverse_rename,
            "Rename inverse missing; nodes: {:?}",
            p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn rename_carries_children_via_subsumed_creates() {
        // W09.9: `mv srcdir dstdir` renames a directory. The kqueue
        // dir-diff observes the new dir's entries appearing in cwd:
        //   - Create(dstdir) — the renamed-in dir itself
        //   - Create(dstdir/foo.txt), Create(dstdir/bar.txt) — the
        //     contained files (they moved with the dir, but dir-diff
        //     sees them as fresh entries in the newly-watched dstdir)
        // Without the W09.9 rule, the children's Unlink inverses race
        // the Rename's ReverseRename — if Unlinks fire first the
        // children are deleted, leaving an empty srcdir post-undo
        // (data loss). The rename_subsumed_creates set must include
        // strict descendants of every rename destination so child
        // Unlink inverses are suppressed.
        let src = PathBuf::from("/w/srcdir");
        let dst = PathBuf::from("/w/dstdir");
        let foo = dst.join("foo.txt");
        let bar = dst.join("bar.txt");
        let dir_inode = InodeRef::new(1, 100);
        let foo_inode = InodeRef::new(1, 101);
        let bar_inode = InodeRef::new(1, 102);

        let mut probe = InMemoryProbe::new();
        probe.insert(
            dst.clone(),
            ProbeStat {
                inode: dir_inode,
                meta: meta(0),
            },
            None,
        );
        probe.insert(
            foo.clone(),
            ProbeStat {
                inode: foo_inode,
                meta: meta(10),
            },
            None,
        );
        probe.insert(
            bar.clone(),
            ProbeStat {
                inode: bar_inode,
                meta: meta(10),
            },
            None,
        );
        let store = InMemoryStore::new();
        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let rename = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                from: src.clone(),
                to: dst.clone(),
                inode: dir_inode,
            }),
        };
        let create_dir = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(11, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode: dir_inode,
                path: dst.clone(),
                kind: crate::metadata::FileKind::Directory,
                mode: 0o040755,
            }),
        };
        let create_foo = CaptureEvent {
            id: EventId(3),
            command: cmd,
            ts: TimePoint::new(12, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode: foo_inode,
                path: foo.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let create_bar = CaptureEvent {
            id: EventId(4),
            command: cmd,
            ts: TimePoint::new(13, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode: bar_inode,
                path: bar.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(
            dummy_command(),
            &[rename, create_dir, create_foo, create_bar],
            &probe,
            &store,
        );

        // NO Unlink inverse for foo or bar — they're carried by the
        // dir rename.
        for child in [&foo, &bar] {
            let has_unlink = p
                .nodes
                .iter()
                .any(|n| matches!(&n.op, InverseOp::Unlink { path } if path == child));
            assert!(
                !has_unlink,
                "Unlink({}) leaked through; would race ReverseRename — nodes: {:?}",
                child.display(),
                p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
            );
        }
        // The Rename inverse IS present (rename dstdir → srcdir).
        let has_reverse_rename = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::Rename { from, to } if from == &dst && to == &src));
        assert!(
            has_reverse_rename,
            "ReverseRename missing — undo can't restore srcdir; nodes: {:?}",
            p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn rename_with_preimage_dest_classifies_as_atomic_replace() {
        // W06.A.4: install(1) writes a tmpfile then renames it
        // over an existing destination. The shim emits BOTH a
        // TreeOp::Rename(from=tmpfile, to=dst) AND a FilePreImage
        // for `dst` with the old bytes. Without this fix, the
        // planner emits ReverseRename(dst→tmpfile) + RestoreContent
        // — the rename moves the new bytes back to the tmpfile path
        // and leaves dst empty, racing with RestoreContent. The fix
        // routes the dst path through atomic_replace_paths: the
        // Rename inverse is suppressed, the FilePreImage's
        // RestoreContent does all the work.
        let dst = PathBuf::from("/target/bin/hello");
        let tmpfile = PathBuf::from("/target/bin/INS@x3p");
        let inode = InodeRef::new(1, 7777);
        let blob = BlobHash::from_bytes([0xAB; 32]);

        let mut store = InMemoryStore::new();
        store.put_blob(blob, 11);

        // Dst exists at undo time (it's the post-rename state,
        // holding the new bytes).
        let mut probe = InMemoryProbe::new();
        probe.insert(
            dst.clone(),
            ProbeStat {
                inode,
                meta: meta(11),
            },
            None,
        );

        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let rename = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Rename {
                from: tmpfile.clone(),
                to: dst.clone(),
                inode,
            }),
        };
        let pre_image = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(11, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: dst.clone(),
                blob,
                meta: meta(11),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[rename, pre_image], &probe, &store);

        // ReverseRename for dst MUST NOT be emitted — it would
        // race with RestoreContent.
        let has_reverse_rename = p.nodes.iter().any(
            |n| matches!(&n.op, InverseOp::Rename { from, to } if from == &dst && to == &tmpfile),
        );
        assert!(
            !has_reverse_rename,
            "ReverseRename for atomic-replace dst leaked through; nodes: {:?}",
            p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
        // RestoreContent for dst MUST be emitted.
        let has_restore = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::RestoreContent { path, .. } if path == &dst));
        assert!(
            has_restore,
            "RestoreContent missing; nodes: {:?}",
            p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn unlink_plus_preimage_path_exists_classifies_as_atomic_replace() {
        // W09.5: tar / cpio / gzip use unlink(P) then open(P, O_CREAT)
        // to replace a file's content. The shim captures the
        // pre-image at unlink time; the subsequent open's pre-image
        // capture returns None (file already gone) so no Create event
        // is journaled. At undo time P exists with the NEW bytes.
        //
        // The planner must classify this Unlink+PreImage shape as
        // atomic_replace: suppress the Unlink's RecreatePath (would
        // race / create empty file), let the FilePreImage's
        // RestoreContent restore the old bytes.
        let dst = PathBuf::from("/dst/alpha.txt");
        let inode = InodeRef::new(1, 7777);
        let blob = BlobHash::from_bytes([0xAB; 32]);

        let mut store = InMemoryStore::new();
        store.put_blob(blob, 20);

        // Path exists at undo (post-tar, with new bytes).
        let mut probe = InMemoryProbe::new();
        probe.insert(
            dst.clone(),
            ProbeStat {
                inode,
                meta: meta(20),
            },
            None,
        );

        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let unlink = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(10, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: dst.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let pre_image = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(9, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: dst.clone(),
                blob,
                meta: meta(20),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[pre_image, unlink], &probe, &store);

        // RecreatePath for dst MUST NOT fire — would race with
        // RestoreContent and possibly land an empty file.
        let has_recreate_path = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::RecreatePath { path, .. } if path == &dst));
        assert!(
            !has_recreate_path,
            "RecreatePath leaked through for atomic-replace shape; nodes: {:?}",
            p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
        // RestoreContent for dst MUST be present.
        let has_restore = p
            .nodes
            .iter()
            .any(|n| matches!(&n.op, InverseOp::RestoreContent { path, .. } if path == &dst));
        assert!(
            has_restore,
            "RestoreContent missing; nodes: {:?}",
            p.nodes.iter().map(|n| &n.op).collect::<Vec<_>>()
        );
    }

    #[test]
    fn env_diff_emits_inverses_with_old_values() {
        let probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let mut added = BTreeMap::new();
        added.insert("NEW".to_string(), "v".to_string());
        let mut removed = BTreeMap::new();
        removed.insert("OLD".to_string(), "was-here".to_string());
        let mut modified = BTreeMap::new();
        modified.insert(
            "CHANGED".to_string(),
            ("pre".to_string(), "post".to_string()),
        );
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::EnvDiff {
                added,
                removed,
                modified,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert_eq!(p.nodes.len(), 3);

        let has = |needle: &InverseOp| p.nodes.iter().any(|n| &n.op == needle);
        assert!(has(&InverseOp::UnsetEnv {
            name: "NEW".to_string(),
        }));
        assert!(has(&InverseOp::SetEnv {
            name: "OLD".to_string(),
            value: "was-here".to_string(),
        }));
        assert!(has(&InverseOp::SetEnv {
            name: "CHANGED".to_string(),
            value: "pre".to_string(),
        }));
    }

    #[test]
    fn post_image_match_no_conflict() {
        // Captured post_hash matches current content → undo is safe; the
        // file is still in the post-mutation state.
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 5);
        let blob = BlobHash::from_bytes([0xAA; 32]); // pre-image content
        let post = BlobHash::from_bytes([0xBB; 32]); // post-mutation content
        let path = PathBuf::from("/tmp/foo");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(50),
            },
            Some(post), // current content matches expected post
        );
        store.put_blob(blob, 50);
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path,
                blob,
                meta: meta(100),
                post_content_hash: Some(post),
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert!(p.nodes[0].conflict.is_none(), "{:?}", p.nodes[0].conflict);
    }

    #[test]
    fn post_image_mismatch_yields_hard_conflict() {
        // Captured post_hash differs from current content → user has edited
        // the file since the original command. Hard conflict.
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 5);
        let blob = BlobHash::from_bytes([0xAA; 32]);
        let expected_post = BlobHash::from_bytes([0xBB; 32]);
        let current = BlobHash::from_bytes([0xCC; 32]); // != expected_post
        let path = PathBuf::from("/tmp/foo");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(50),
            },
            Some(current),
        );
        store.put_blob(blob, 50);
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path,
                blob,
                meta: meta(100),
                post_content_hash: Some(expected_post),
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert!(matches!(p.nodes[0].conflict, Some(Conflict::Hard { .. })));
        assert!(p.has_blocking_conflicts());
    }

    #[test]
    fn post_image_none_disables_check() {
        // Degraded tier: no post_content_hash recorded. Even if current
        // content is "wrong", we can't detect it; plan proceeds without
        // Hard conflict.
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 5);
        let blob = BlobHash::from_bytes([0xAA; 32]);
        let path = PathBuf::from("/tmp/foo");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(50),
            },
            Some(BlobHash::from_bytes([0xFF; 32])),
        );
        store.put_blob(blob, 50);
        let ev = CaptureEvent {
            id: EventId(1),
            command: CommandId {
                session: Uuid::nil(),
                seq: 1,
            },
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path,
                blob,
                meta: meta(100),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert!(p.nodes[0].conflict.is_none());
    }

    // ----- C02.7: native_delegation_for -----

    #[test]
    fn delegation_for_apt_with_tx_id_emits_history_rollback() {
        let d = native_delegation_for(PackageManager::Apt, Some("42")).unwrap();
        assert_eq!(d.argv, vec!["apt", "history-rollback", "42"]);
        assert!(d.privileged);
        assert!(d.guard_command.is_some());
        assert_eq!(d.guard_match.as_deref(), Some("42:"));
    }

    #[test]
    fn delegation_for_dnf_with_history_id_emits_history_undo() {
        let d = native_delegation_for(PackageManager::Dnf, Some("7")).unwrap();
        assert_eq!(d.argv, vec!["dnf", "history", "undo", "-y", "7"]);
        assert!(d.privileged);
        assert_eq!(d.guard_match.as_deref(), Some("7 "));
    }

    #[test]
    fn delegation_for_managers_without_native_rollback_is_none() {
        for mgr in [
            PackageManager::Dpkg,
            PackageManager::Pacman,
            PackageManager::Brew,
            PackageManager::Pkg,
        ] {
            assert!(
                native_delegation_for(mgr, Some("99")).is_none(),
                "expected None for {mgr:?}"
            );
        }
    }

    #[test]
    fn delegation_for_missing_hint_is_none_even_for_supported_manager() {
        assert!(native_delegation_for(PackageManager::Apt, None).is_none());
        assert!(native_delegation_for(PackageManager::Dnf, None).is_none());
    }

    #[test]
    fn delegation_for_empty_or_whitespace_hint_is_none() {
        assert!(native_delegation_for(PackageManager::Apt, Some("")).is_none());
        assert!(native_delegation_for(PackageManager::Dnf, Some("   ")).is_none());
    }

    // G01.B.3 — Shape B: Create + PreImage + Unlink, file gone at
    // undo time, parent dir alive, NOT a rename destination. The
    // pre-existing classifier (correctly for Linux) folds this into
    // the transient safety-net under the assumption that the
    // pre-image is in-command mid-state — but on BSD's W02.B
    // LiveBaseline path the pre-image carries
    // `source = BaselineCachePromote` which guarantees it's a
    // pre-command snapshot. The classifier must then override to
    // atomic_replace so RestoreContent fires.
    //
    // This reproduces the `git stash drop` event sequence that
    // motivated the discriminator (see
    // git-stash-drop-undo-fbsd.sh smoke).
    #[test]
    fn baseline_promote_source_overrides_transient_for_shape_b() {
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 42);
        let blob = BlobHash::from_bytes([0xAA; 32]);
        let path = PathBuf::from("/repo/.git/logs/refs/stash");
        let parent = PathBuf::from("/repo/.git/logs/refs");
        // Parent alive; the unlinked path is GONE post-workload.
        probe.insert(
            parent.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 100),
                meta: meta(0),
            },
            None,
        );
        store.put_blob(blob, 50);
        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        // Event sequence Shape B: Create, PreImage (from W02.B
        // baseline promote), Unlink. Same path. file gone.
        let create = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let pre_image = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(2, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: path.clone(),
                blob,
                meta: meta(50),
                post_content_hash: None,
                // The discriminator under test.
                source: crate::FilePreImageSource::BaselineCachePromote,
            },
        };
        let unlink = CaptureEvent {
            id: EventId(3),
            command: cmd,
            ts: TimePoint::new(3, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(
            dummy_command(),
            &[create, pre_image, unlink],
            &probe,
            &store,
        );
        // Expect RestoreContent + RestoreMetadata for the gone-path,
        // NO conflict (parent alive + baseline-promote source
        // guarantees we have genuine pre-command bytes).
        let has_restore_content = p
            .nodes
            .iter()
            .any(|n| matches!(n.op, InverseOp::RestoreContent { .. }) && n.conflict.is_none());
        assert!(
            has_restore_content,
            "expected RestoreContent without conflict; got nodes {:#?}",
            p.nodes
        );
        // No ConflictMissing should leak through.
        let has_missing = p
            .nodes
            .iter()
            .any(|n| matches!(n.conflict, Some(Conflict::Missing { .. })));
        assert!(
            !has_missing,
            "expected no ConflictMissing; got nodes {:#?}",
            p.nodes
        );
    }

    // G01.B.3 — Inverse test: same Shape B but with the default
    // `source = Other` (Linux LSM-intercepted touch+echo+rm). The
    // classifier MUST still classify this as transient — the
    // pre-image's bytes are in-command, not pre-command, and
    // restoring would create a file the user expects to be absent.
    // This is the load-bearing Linux-no-regression test.
    #[test]
    fn other_source_keeps_transient_safety_net_for_shape_b() {
        let mut probe = InMemoryProbe::new();
        let mut store = InMemoryStore::new();
        let inode = InodeRef::new(1, 42);
        let blob = BlobHash::from_bytes([0xAA; 32]);
        let path = PathBuf::from("/tmp/foo");
        let parent = PathBuf::from("/tmp");
        probe.insert(
            parent.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 100),
                meta: meta(0),
            },
            None,
        );
        store.put_blob(blob, 0);
        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let create = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Create {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let pre_image = CaptureEvent {
            id: EventId(2),
            command: cmd,
            ts: TimePoint::new(2, 0),
            partial: false,
            kind: CaptureEventKind::FilePreImage {
                inode,
                path: path.clone(),
                blob,
                meta: meta(0),
                post_content_hash: None,
                source: crate::FilePreImageSource::Other,
            },
        };
        let unlink = CaptureEvent {
            id: EventId(3),
            command: cmd,
            ts: TimePoint::new(3, 0),
            partial: false,
            kind: CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode,
                path: path.clone(),
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
            }),
        };
        let p = plan(
            dummy_command(),
            &[create, pre_image, unlink],
            &probe,
            &store,
        );
        // Transient: no RestoreContent should fire (file is expected
        // to stay absent post-undo; touch+echo+rm semantics).
        let has_restore_content = p
            .nodes
            .iter()
            .any(|n| matches!(n.op, InverseOp::RestoreContent { .. }));
        assert!(
            !has_restore_content,
            "expected no RestoreContent (Other source must keep transient); got nodes {:#?}",
            p.nodes
        );
    }

    /// AU27 — FileAppendPreStash event with `pre_size = 100`
    /// emits exactly one `InverseOp::FileExtendWithInode { truncate_to:
    /// 100 }` plan node, with no Conflict when the inode at
    /// undo time matches the captured one.
    #[test]
    fn file_append_pre_stash_emits_file_extend() {
        let mut probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let inode = InodeRef::new(1, 42);
        let path = PathBuf::from("/tmp/log");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode,
                meta: meta(0),
            },
            None,
        );
        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let ev = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FileAppendPreStash {
                inode,
                path: path.clone(),
                pre_size: 100,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert_eq!(p.nodes.len(), 1, "expected exactly one plan node");
        match &p.nodes[0].op {
            InverseOp::FileExtendWithInode {
                inode: captured,
                path: p,
                truncate_to,
            } => {
                assert_eq!(*captured, inode);
                assert_eq!(*p, path);
                assert_eq!(*truncate_to, 100);
            }
            other => panic!("expected FileExtendWithInode, got {other:?}"),
        }
        assert!(
            p.nodes[0].conflict.is_none(),
            "expected no conflict when inode matches, got {:?}",
            p.nodes[0].conflict
        );
    }

    /// AU27 — when the file's inode at undo time differs from
    /// the captured one (rotation race), the planner annotates
    /// a conflict so we don't truncate the wrong file.
    #[test]
    fn file_append_pre_stash_inode_mismatch_conflicts() {
        let mut probe = InMemoryProbe::new();
        let store = InMemoryStore::new();
        let captured_inode = InodeRef::new(1, 42);
        let rotated_inode = InodeRef::new(1, 999);
        let path = PathBuf::from("/tmp/log");
        probe.insert(
            path.clone(),
            ProbeStat {
                inode: rotated_inode, // file at path is now a DIFFERENT inode
                meta: meta(0),
            },
            None,
        );
        let cmd = CommandId {
            session: Uuid::nil(),
            seq: 1,
        };
        let ev = CaptureEvent {
            id: EventId(1),
            command: cmd,
            ts: TimePoint::new(1, 0),
            partial: false,
            kind: CaptureEventKind::FileAppendPreStash {
                inode: captured_inode,
                path,
                pre_size: 100,
            },
        };
        let p = plan(dummy_command(), &[ev], &probe, &store);
        assert_eq!(p.nodes.len(), 1);
        assert!(
            p.nodes[0].conflict.is_some(),
            "expected conflict when inode differs"
        );
    }
}
