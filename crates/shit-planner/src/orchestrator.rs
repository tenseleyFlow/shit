// SPDX-License-Identifier: AGPL-3.0-or-later

//! Plan execution orchestrator (S11 stage 1 — sequential).
//!
//! Takes an [`UndoPlan`] and a per-tier executor; walks the plan's
//! topologically-ordered nodes; emits an [`ExecutionReport`].
//!
//! ## Stage 1 scope
//!
//! - **Sequential traversal.** Cohorts exist in `PlanNode.cohort` but
//!   stage 1 doesn't run cohort siblings concurrently. Parallel-within-
//!   cohort lands in stage 2 (see DR-14 in `DEFERRED-RUNTIME.md`).
//! - **Conflict re-detection at execute time.** Before each op, probe
//!   the live state and check the op's preconditions. Existence-based
//!   detection only in stage 1 (Missing / Phantom); content-hash-based
//!   Hard conflicts need post-content-hash plumbing through `InverseOp`
//!   — deferred along with the runtime capture pipeline.
//! - **Single tier (Files).** A real tier-router lands once the
//!   package / env / network executors exist (S14+).

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use crate::events::{CaptureEvent, CommandRecord};
use crate::executor::{
    ConflictPolicy, ExecutionOutcome, ExecutionRecord, ExecutionReport, InverseOpExecutor,
    OutcomeKind, PlanSummary,
};
use crate::executors::file::StagingDirectories;
use crate::inode::InodeRef;
use crate::inverse::{
    Conflict, EntryBinding, EntryGuard, InverseOp, InverseTier, PlanNode, UndoPlan,
};
use crate::probe::StateProbe;
use crate::projected::{ProjectedState, is_dir};
use crate::store::PlannerStore;

/// Default cap on cohort-parallel concurrency per the S11/S12 sprint
/// plans. Operators tune via the orchestrator constructor (S12 CLI:
/// `--parallel N` once we wire it through; for now this is the only
/// knob).
pub const DEFAULT_COHORT_PARALLELISM: usize = 4;

/// DR-17 helper: compile a list of glob patterns (`shit undo --paths
/// '/etc/**' --paths '/var/log/**'`) into the
/// [`globset::GlobSet`] the orchestrator's `with_paths_filter`
/// expects.
///
/// Returns:
/// - `Ok(None)` when `patterns` is empty — caller passes that to
///   `with_paths_filter` to clear the filter.
/// - `Ok(Some(set))` when at least one pattern compiled.
/// - `Err` when a pattern is malformed; the error names the bad
///   pattern so the CLI can render it back to the user.
pub fn compile_paths_filter(
    patterns: &[String],
) -> Result<Option<globset::GlobSet>, PathsFilterError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = globset::GlobSetBuilder::new();
    for pat in patterns {
        let glob = globset::Glob::new(pat).map_err(|e| PathsFilterError {
            pattern: pat.clone(),
            source: e,
        })?;
        builder.add(glob);
    }
    let set = builder.build().map_err(|e| PathsFilterError {
        pattern: patterns.join(", "),
        source: e,
    })?;
    Ok(Some(set))
}

/// Compilation failure for a `--paths` pattern.
#[derive(Debug, thiserror::Error)]
#[error("invalid --paths pattern `{pattern}`: {source}")]
pub struct PathsFilterError {
    pub pattern: String,
    #[source]
    pub source: globset::Error,
}

/// Group plan-node indices by cohort, preserving cohort order. The
/// planner emits cohorts in non-decreasing order, so the result here
/// is the natural traversal sequence for `run_parallel`.
fn group_by_cohort(nodes: &[PlanNode]) -> Vec<(u32, Vec<usize>)> {
    let mut groups: Vec<(u32, Vec<usize>)> = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        match groups.last_mut() {
            Some((c, idx)) if *c == node.cohort => idx.push(i),
            _ => groups.push((node.cohort, vec![i])),
        }
    }
    groups
}

/// Options for one complete undo request.
#[derive(Debug, Default)]
pub struct UndoOptions {
    pub dry_run: bool,
    pub policy: ConflictPolicy,
    pub paths_filter: Option<globset::GlobSet>,
    pub allow_partial: bool,
}

fn pair_temporary_parent_removals(
    commands: &mut [(CommandRecord, Vec<CaptureEvent>)],
    probe: &dyn StateProbe,
) {
    use crate::events::{CaptureEventKind, TreeOp};
    use std::path::Path;

    let touches = |row: &CaptureEvent, dir: &Path| {
        let overlaps = |path: &Path| path.starts_with(dir) || dir.starts_with(path);
        match &row.kind {
            CaptureEventKind::TreeOp(TreeOp::Rename { from, to, .. }) => {
                overlaps(from) || overlaps(to)
            }
            CaptureEventKind::TreeOp(TreeOp::Link { target, .. }) => overlaps(target),
            CaptureEventKind::TreeOp(TreeOp::DeviceNodeMeta { path, .. }) => overlaps(path),
            CaptureEventKind::CaptureRefused { path, .. } => overlaps(path),
            _ => crate::plan::event_path(row).is_some_and(|path| overlaps(path)),
        }
    };

    for index in 0..commands.len() {
        let (newer, earlier) = commands.split_at_mut(index + 1);
        let (command, events) = &mut newer[index];
        if command.ended_at.is_none() {
            continue;
        }
        let mut paired = Vec::new();
        for removal in events.iter() {
            let CaptureEventKind::TreeOp(TreeOp::Unlink {
                path: dir,
                kind: crate::FileKind::Directory,
                ..
            }) = &removal.kind
            else {
                continue;
            };
            if removal.partial
                || removal.command != command.command
                || events
                    .iter()
                    .any(|row| row.id != removal.id && touches(row, dir))
            {
                continue;
            }
            let mut next = command.command;
            for (candidate, prior) in earlier.iter_mut() {
                if candidate.ended_at.is_none()
                    || candidate.command.session != next.session
                    || candidate.command.seq.checked_add(1) != Some(next.seq)
                {
                    break;
                }
                if crate::birth::proves_removed_transfer_parent(prior, removal, probe) {
                    // Both directory receipts are in this undo range. They
                    // cancel at the same path even when a filter excludes
                    // restoring the transfer's destination.
                    prior.push(removal.clone());
                    paired.push(removal.id);
                    break;
                }
                if prior.iter().any(|row| touches(row, dir)) {
                    break;
                }
                next = candidate.command;
            }
        }
        events.retain(|event| !paired.contains(&event.id));
    }
}

/// A projected request retains one plan per command so the caller can
/// route shell-state operations to the correct session. The gate covers
/// all of the plans together, before any of them dispatch an inverse.
pub fn run_undo_request<E: InverseOpExecutor, P: StateProbe>(
    commands: impl IntoIterator<Item = (CommandRecord, Vec<CaptureEvent>)>,
    store: &dyn PlannerStore,
    blobs: &dyn crate::BlobReader,
    probe: &P,
    executor_for: impl Fn(&CommandRecord) -> E,
    options: &UndoOptions,
) -> Vec<ExecutionReport> {
    let mut state = ProjectedState::new(probe).with_blobs(Some(blobs));
    let mut prepared = Vec::new();
    let mut commands: Vec<_> = commands.into_iter().collect();
    pair_temporary_parent_removals(&mut commands, &state);
    let mut newer_left_undone = false;
    for (command, events) in commands {
        let executor = executor_for(&command);
        let plan = crate::plan::plan_for_paths(
            command,
            &events,
            &state,
            store,
            options.paths_filter.as_ref(),
        );
        let orch =
            Orchestrator::new(&executor, probe).with_paths_filter(options.paths_filter.clone());
        let preflight = if newer_left_undone {
            Preflight::left_undone(&plan, "a newer command was left undone")
        } else if options.allow_partial {
            let preflight = orch.prepare_partial(&plan, &mut state, options.policy, &events);
            newer_left_undone = options.policy != ConflictPolicy::Force && preflight.has_blockers();
            preflight
        } else {
            orch.prepare(
                &plan,
                &mut state,
                options.policy,
                Dispatch::Serial,
                &events,
                &BTreeMap::new(),
            )
        };
        prepared.push((plan, executor, preflight));
    }

    if !options.allow_partial {
        let refused: Vec<_> = prepared
            .iter()
            .filter_map(|(plan, _, preflight)| {
                preflight.refusal_report(plan, options.dry_run, options.policy)
            })
            .collect();
        if !refused.is_empty() {
            return refused;
        }
    }

    let mut reports = Vec::new();
    let dispatch_state = DispatchState::default();
    let mut prepared = prepared.into_iter();
    while let Some((plan, executor, preflight)) = prepared.next() {
        let orch =
            Orchestrator::new(&executor, probe).with_paths_filter(options.paths_filter.clone());
        let report = orch.run_prepared(
            &plan,
            &preflight,
            &dispatch_state,
            options.dry_run,
            options.policy,
            options.allow_partial,
        );
        // If a file operation diverged from its projection, an older plan
        // can no longer assume the stated starting tree.
        let diverged = !options.dry_run && preflight.diverged(&report);
        reports.push(report);
        if diverged {
            reports.extend(prepared.filter_map(|(plan, _, preflight)| {
                if options.allow_partial {
                    let records = plan
                        .nodes
                        .iter()
                        .enumerate()
                        .map(|(index, node)| {
                            preflight.records[index].clone().unwrap_or_else(|| {
                                skipped_record(index, &node.op, "a newer command was left undone")
                            })
                        })
                        .collect();
                    Some(ExecutionReport {
                        plan_summary: PlanSummary::from_plan(&plan),
                        records,
                        dry_run: options.dry_run,
                        policy: options.policy,
                    })
                } else {
                    preflight.refusal_report(&plan, options.dry_run, options.policy)
                }
            }));
            break;
        }
    }
    dispatch_state.staging.finish();
    reports
}

#[derive(Default)]
struct DispatchState {
    restored: Mutex<HashMap<InodeRef, InodeRef>>,
    staging: StagingDirectories,
}

#[derive(Default)]
struct Preflight {
    records: Vec<Option<ExecutionRecord>>,
    conflicts: Vec<Option<Conflict>>,
    file_effects: Vec<usize>,
    restored_by_op: BTreeMap<usize, InodeRef>,
    restores_required_by_guard: BTreeMap<(usize, usize), InodeRef>,
    parents_required_by_guard: BTreeMap<(usize, usize), InodeRef>,
}

fn directory_removals(events: &[CaptureEvent]) -> BTreeMap<&std::path::Path, Option<InodeRef>> {
    use crate::events::{CaptureEventKind, TreeOp};
    let mut removals = BTreeMap::new();
    for event in events.iter().filter(|event| !event.partial) {
        if let CaptureEventKind::TreeOp(TreeOp::Unlink {
            path,
            inode,
            kind: crate::FileKind::Directory,
            mode,
        }) = &event.kind
            && inode.inode != 0
            && crate::FileKind::from_mode(*mode) == Some(crate::FileKind::Directory)
        {
            removals
                .entry(path.as_path())
                .and_modify(|entry| *entry = None)
                .or_insert(Some(*inode));
        }
    }
    removals
}

#[derive(Clone, Copy)]
enum Dispatch {
    Serial,
    Parallel,
}

impl Dispatch {
    fn abort_boundary(self, nodes: &[PlanNode], index: usize) -> usize {
        match self {
            Self::Serial => index + 1,
            Self::Parallel => {
                let cohort = nodes[index].cohort;
                index
                    + nodes[index..]
                        .iter()
                        .take_while(|n| n.cohort == cohort)
                        .count()
            }
        }
    }
}

fn content_dependency(nodes: &[PlanNode], index: usize) -> Option<usize> {
    let previous = index.checked_sub(1)?;
    let InverseOp::RestoreMetadata { path, inode, .. } = &nodes[index].op else {
        return None;
    };
    matches!(
        &nodes[previous].op,
        InverseOp::RestoreContent { path: content_path, inode: content_inode, .. }
            if path == content_path && inode == content_inode
    )
    .then_some(previous)
}

impl Preflight {
    fn has_blockers(&self) -> bool {
        self.records
            .iter()
            .flatten()
            .any(|record| matches!(record.op, InverseOp::Refuse { .. }))
            || self.conflicts.iter().flatten().any(|conflict| {
                matches!(conflict, Conflict::Hard { .. } | Conflict::Phantom { .. })
            })
    }

    fn left_undone(plan: &UndoPlan, reason: &str) -> Self {
        Self {
            records: plan
                .nodes
                .iter()
                .enumerate()
                .map(|(index, node)| Some(skipped_record(index, &node.op, reason)))
                .collect(),
            conflicts: vec![None; plan.nodes.len()],
            ..Self::default()
        }
    }
    fn refusal_report(
        &self,
        plan: &UndoPlan,
        dry_run: bool,
        policy: ConflictPolicy,
    ) -> Option<ExecutionReport> {
        let records: Vec<_> = self
            .records
            .iter()
            .flatten()
            .filter(|r| matches!(r.op, InverseOp::Refuse { .. }))
            .cloned()
            .collect();
        if records.is_empty() {
            return None;
        }
        Some(ExecutionReport {
            plan_summary: PlanSummary::from_plan(plan),
            records,
            dry_run,
            policy,
        })
    }

    fn diverged(&self, report: &ExecutionReport) -> bool {
        let missed_effect = self.file_effects.iter().any(|&index| {
            report
                .records
                .binary_search_by_key(&index, |r| r.op_index)
                .ok()
                .is_none_or(|i| report.records[i].outcome_kind != OutcomeKind::Applied)
        });
        missed_effect
            || report.records.iter().any(|r| {
                r.tier == InverseTier::Files
                    && r.outcome_kind == OutcomeKind::Applied
                    && self.file_effects.binary_search(&r.op_index).is_err()
            })
    }
}

fn skipped_record(op_index: usize, op: &InverseOp, reason: &str) -> ExecutionRecord {
    ExecutionRecord {
        op_index,
        op: op.clone(),
        tier: op.tier(),
        outcome_kind: OutcomeKind::Skipped,
        detail: Some(reason.into()),
    }
}

fn bindings_for(plan: &UndoPlan, index: usize) -> impl Iterator<Item = &std::path::Path> {
    let op = &plan.nodes[index].op;
    let other = match op {
        InverseOp::Rename { from, .. } | InverseOp::CreateHardlink { source: from, .. } => {
            Some(from.as_path())
        }
        _ => None,
    };
    [op.primary_path(), other].into_iter().flatten().chain(
        plan.entry_guards
            .get(&index)
            .into_iter()
            .flatten()
            .map(|guard| guard.path.as_path()),
    )
}

fn refusal_record(
    op_index: usize,
    class: &str,
    reason: String,
    remediation: Option<String>,
) -> ExecutionRecord {
    let detail = match &remediation {
        Some(rem) => format!("refused ({class}): {reason}. Remediation: {rem}"),
        None => format!("refused ({class}): {reason}"),
    };
    ExecutionRecord {
        op_index,
        tier: InverseTier::Refuse,
        op: InverseOp::Refuse {
            class: class.into(),
            reason,
            remediation,
        },
        outcome_kind: OutcomeKind::Skipped,
        detail: Some(detail),
    }
}

fn directory_leftover(state: &ProjectedState<'_>, path: &std::path::Path) -> Option<String> {
    match state.first_child_after_staging_cleanup(path) {
        Ok(None) => None,
        Ok(Some(entry)) => Some(format!(
            "{}: no planned removal or move out for {}",
            path.display(),
            entry.display(),
        )),
        Err(e) => Some(format!(
            "{}: cannot list directory before undo: {e}",
            path.display()
        )),
    }
}

/// The thing that walks an [`UndoPlan`] and applies it.
///
/// Borrows the executor + probe; the orchestrator holds no state of
/// its own across calls. Re-entrant by design.
///
/// **Path filter (DR-17 — partial undo):** when set, ops whose
/// `primary_path()` doesn't match any of the patterns are recorded
/// as `Skipped { reason: "filtered out" }`. Ops without a path
/// (env, network, etc.) are not affected — they pass the filter
/// unconditionally so a `--paths '/etc/**'` doesn't accidentally
/// silence environment changes.
pub struct Orchestrator<'a, E: InverseOpExecutor, P: StateProbe> {
    executor: &'a E,
    probe: &'a P,
    paths_filter: Option<globset::GlobSet>,
}

impl<'a, E: InverseOpExecutor, P: StateProbe> Orchestrator<'a, E, P> {
    pub fn new(executor: &'a E, probe: &'a P) -> Self {
        Self {
            executor,
            probe,
            paths_filter: None,
        }
    }

    /// Restrict execution to ops whose path matches at least one
    /// pattern. Pass `None` to clear.
    pub fn with_paths_filter(mut self, set: Option<globset::GlobSet>) -> Self {
        self.paths_filter = set;
        self
    }

    /// True when this op should be skipped because its path doesn't
    /// match the filter. Ops without a path bypass the filter.
    fn filtered_out(&self, op: &InverseOp) -> bool {
        let Some(set) = &self.paths_filter else {
            return false;
        };
        match op.primary_path() {
            Some(p) => !set.is_match(p),
            None => false,
        }
    }

    /// Verify sources and project the selected inverses in execution order.
    /// This pass is read-only and runs for every command before dispatch.
    fn prepare(
        &self,
        plan: &UndoPlan,
        state: &mut ProjectedState<'_>,
        policy: ConflictPolicy,
        dispatch: Dispatch,
        events: &[CaptureEvent],
        suppressed: &BTreeMap<usize, ExecutionRecord>,
    ) -> Preflight {
        let mut preflight = Preflight {
            records: vec![None; plan.nodes.len()],
            conflicts: vec![None; plan.nodes.len()],
            ..Preflight::default()
        };
        let mut abort_at = plan.nodes.len();
        let removals = directory_removals(events);
        for (op_index, node) in plan.nodes.iter().enumerate() {
            let op = &node.op;
            if self.filtered_out(op) {
                continue;
            }
            if let Some(record) = suppressed.get(&op_index) {
                preflight.records[op_index] = Some(record.clone());
                continue;
            }
            if let InverseOp::Refuse {
                class,
                reason,
                remediation,
            } = op
            {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    class,
                    reason.clone(),
                    remediation.clone(),
                ));
                continue;
            }
            if plan.blocked_by_transfer.binary_search(&op_index).is_ok() {
                preflight.records[op_index] = Some(ExecutionRecord {
                    op_index,
                    op: op.clone(),
                    tier: op.tier(),
                    outcome_kind: OutcomeKind::Skipped,
                    detail: Some("depends on a refused transfer".into()),
                });
                continue;
            }
            if let Some(dependency) = content_dependency(&plan.nodes, op_index)
                && preflight.records[dependency]
                    .as_ref()
                    .is_some_and(|r| matches!(r.op, InverseOp::Refuse { .. }))
            {
                preflight.records[op_index] = Some(ExecutionRecord {
                    op_index,
                    op: op.clone(),
                    tier: op.tier(),
                    outcome_kind: OutcomeKind::Skipped,
                    detail: Some("the corresponding content restore was refused".into()),
                });
                continue;
            }
            if let Some(guards) = plan.entry_guards.get(&op_index)
                && guards
                    .iter()
                    .any(|guard| matches!(guard.expected, EntryBinding::Restored { .. }))
                && !content_dependency(&plan.nodes, op_index)
                    .is_some_and(|index| preflight.file_effects.contains(&index))
            {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    "entry-binding-mismatch",
                    "the selected metadata restore requires its content restore".into(),
                    None,
                ));
                continue;
            }
            if let Some(reason) = plan
                .entry_guards
                .get(&op_index)
                .into_iter()
                .flatten()
                .find_map(|guard| verify_entry_guard(state, guard, None, None).err())
            {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    "entry-binding-mismatch",
                    reason,
                    None,
                ));
                continue;
            }
            for (guard_index, guard) in plan
                .entry_guards
                .get(&op_index)
                .into_iter()
                .flatten()
                .enumerate()
            {
                if !matches!(guard.expected, EntryBinding::Absent)
                    && let Ok(Some(projected)) = state.restored_entry_inode(&guard.path)
                {
                    preflight
                        .restores_required_by_guard
                        .insert((op_index, guard_index), projected);
                }
                if let Ok(Some(projected)) = state.recreated_parent_inode(&guard.path) {
                    preflight
                        .parents_required_by_guard
                        .insert((op_index, guard_index), projected);
                }
            }
            if let Err(reason) = self.executor.verify_sources(op) {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    "restore-source-unavailable",
                    reason,
                    None,
                ));
                continue;
            }
            if op.tier() == InverseTier::Files {
                let paths = match op {
                    InverseOp::Rename { from, to } => [Some(from.as_path()), Some(to.as_path())],
                    InverseOp::CreateHardlink { source, target } => {
                        [Some(source.as_path()), Some(target.as_path())]
                    }
                    _ => [op.primary_path(), None],
                };
                if let Some(reason) = paths.into_iter().flatten().find_map(|path| {
                    state
                        .checked_stat(path)
                        .err()
                        .map(|err| format!("{}: {err}", path.display()))
                }) {
                    preflight.records[op_index] =
                        Some(refusal_record(op_index, "path-unverified", reason, None));
                    continue;
                }
            }
            let conflict = conflict_for(state, node);
            // A missing reverse-rename source means the projected undo
            // cannot move the captured entry back. Applying later cleanup
            // would remove its staging directories without recovering it.
            if let (
                ConflictPolicy::Abort,
                Some(Conflict::Missing { detail }),
                InverseOp::Rename { .. },
            ) = (policy, &conflict, op)
            {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    "rename-source-unavailable",
                    detail.clone(),
                    None,
                ));
                continue;
            }
            // An outside replacement can be visible only after projecting a
            // newer rename. Refuse before that rename changes the live tree.
            if let (
                ConflictPolicy::Abort,
                Some(Conflict::Hard { detail }),
                InverseOp::RestoreContent { path, inode, .. },
            ) = (policy, &conflict, op)
                && state.has_live_replacement(path, *inode)
            {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    "post-content-mismatch",
                    detail.clone(),
                    None,
                ));
                continue;
            }
            let applies =
                op_index < abort_at && (conflict.is_none() || policy == ConflictPolicy::Force);
            if policy == ConflictPolicy::Abort
                && matches!(
                    conflict,
                    Some(Conflict::Hard { .. } | Conflict::Phantom { .. })
                )
            {
                abort_at = abort_at.min(dispatch.abort_boundary(&plan.nodes, op_index));
            }
            preflight.conflicts[op_index] = conflict;
            if !applies || op.tier() != InverseTier::Files {
                continue;
            }
            if let InverseOp::Rename { to: path, .. }
            | InverseOp::CreateHardlink { target: path, .. }
            | InverseOp::CreateSymlink { path, .. }
            | InverseOp::EnsureDir { path, .. }
            | InverseOp::RecreatePath { path, .. }
            | InverseOp::RestoreContent { path, .. } = op
                && let Err(err) = state.verify_parent_links(path)
            {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    "path-unverified",
                    format!("{}: {err}", path.display()),
                    None,
                ));
                continue;
            }
            match op {
                InverseOp::Unlink { path }
                    if state.stat(path).is_some_and(|stat| is_dir(&stat)) =>
                {
                    if let Some(reason) = directory_leftover(state, path) {
                        preflight.records[op_index] = Some(refusal_record(
                            op_index,
                            "directory-not-empty",
                            reason,
                            None,
                        ));
                        continue;
                    }
                }
                InverseOp::RemoveBornDir { path } => {
                    if let Some(stat) = state.stat(path) {
                        let leftover = if is_dir(&stat) {
                            directory_leftover(state, path)
                        } else {
                            Some(format!(
                                "{} is now a different kind of entry",
                                path.display()
                            ))
                        };
                        if let Some(reason) = leftover {
                            preflight.records[op_index] = Some(ExecutionRecord {
                                op_index,
                                op: op.clone(),
                                tier: op.tier(),
                                outcome_kind: OutcomeKind::Skipped,
                                detail: Some(reason),
                            });
                            continue;
                        }
                    }
                }
                InverseOp::FileExtend { path, truncate_to }
                | InverseOp::FileExtendWithInode {
                    path, truncate_to, ..
                } => {
                    let problem = match state.append_source_size(path, op.primary_inode()) {
                        Ok(size) if size < *truncate_to => Some(format!(
                            "{} is {size} bytes, shorter than the recorded pre-append size of {truncate_to} bytes",
                            path.display()
                        )),
                        Err(err) => Some(format!("{}: {err}", path.display())),
                        _ => None,
                    };
                    if let Some(reason) = problem {
                        preflight.records[op_index] = Some(refusal_record(
                            op_index,
                            "append-source-unverified",
                            reason,
                            None,
                        ));
                        continue;
                    }
                }
                _ => {}
            }
            let directory_lifetime = match op {
                InverseOp::RecreatePath {
                    path,
                    kind: crate::FileKind::Directory,
                    ..
                } if matches!(state.checked_stat(path), Ok(None)) => removals
                    .get(path.as_path())
                    .copied()
                    .flatten()
                    .map(|inode| (path, inode)),
                _ => None,
            };
            if let Err(err) = state.apply(op) {
                preflight.records[op_index] = Some(refusal_record(
                    op_index,
                    "path-unverified",
                    format!("{op:?}: {err}"),
                    None,
                ));
                continue;
            }
            preflight.file_effects.push(op_index);
            if let InverseOp::RestoreContent { path, .. } = op
                && let Ok(Some(projected)) = state.content_restore_inode(path)
            {
                preflight.restored_by_op.insert(op_index, projected);
            }
            if let Some((path, captured)) = directory_lifetime
                && let Ok(Some(projected)) = state.note_recreated_directory(path, captured)
            {
                preflight.restored_by_op.insert(op_index, projected);
            }
        }
        preflight
    }

    fn prepare_partial(
        &self,
        plan: &UndoPlan,
        state: &mut ProjectedState<'_>,
        policy: ConflictPolicy,
        events: &[CaptureEvent],
    ) -> Preflight {
        if plan.nodes.iter().any(|node| {
            matches!(&node.op, InverseOp::Refuse { class, .. } if class == crate::COMMAND_CAPTURE_GAP)
        }) {
            // A command-wide gap leaves no basis to decide which of its
            // recorded effects are independent of the missing operations.
            let suppressed = plan.nodes.iter().enumerate()
                .filter(|(_, node)| !matches!(node.op, InverseOp::Refuse { .. }))
                .map(|(index, node)| (
                    index, skipped_record(index, &node.op, "capture for this command is incomplete"),
                )).collect();
            return self.prepare(plan, state, policy, Dispatch::Serial, events, &suppressed);
        }
        let checkpoint = state.clone();
        let mut suppressed = BTreeMap::new();
        loop {
            let preflight =
                self.prepare(plan, state, policy, Dispatch::Serial, events, &suppressed);
            let blocked_before = suppressed.len();
            let mut protected = Vec::new();
            for (index, record) in preflight.records.iter().enumerate() {
                if let Some(record) = record
                    && matches!(record.op, InverseOp::Refuse { .. })
                {
                    suppressed.insert(index, record.clone());
                    protected.extend(bindings_for(plan, index));
                }
            }
            loop {
                let snapshot = suppressed.len();
                for (index, node) in plan.nodes.iter().enumerate() {
                    if !suppressed.contains_key(&index)
                        && !self.filtered_out(&node.op)
                        && bindings_for(plan, index).any(|path| {
                            protected.iter().any(|protected| {
                                path.starts_with(protected) || protected.starts_with(path)
                            })
                        })
                    {
                        suppressed.insert(
                            index,
                            skipped_record(index, &node.op, "depends on a refused inverse"),
                        );
                        if plan.entry_guards.contains_key(&index)
                            || matches!(
                                node.op,
                                InverseOp::Rename { .. } | InverseOp::CreateHardlink { .. }
                            )
                        {
                            protected.extend(bindings_for(plan, index));
                        }
                    }
                }
                if snapshot == suppressed.len() {
                    break;
                }
            }
            if suppressed.len() == blocked_before {
                return preflight;
            }
            *state = checkpoint.clone();
        }
    }

    /// Run the plan with cohort-level parallelism (DR-14 / S12.12).
    ///
    /// Within each `cohort` (as labeled on `PlanNode.cohort`) the
    /// orchestrator spawns up to `max_parallel` threads, executes
    /// sibling ops concurrently, and joins all before advancing to
    /// the next cohort. The planner's invariant is that sibling ops
    /// commute (different inodes, no path conflict), so concurrent
    /// execution is safe without re-checking.
    ///
    /// **Concurrency model:** `std::thread::scope` so we don't pull
    /// in tokio at the planner-crate level. The CLI binary chooses
    /// the runtime; we just need workers. The blocking nature of
    /// the per-op syscalls makes spawn_blocking-style async an
    /// over-engineering for this case.
    ///
    /// Requires `Sync` bounds on the executor and probe since both
    /// are shared across worker threads via `&`.
    pub fn run_parallel(
        &self,
        plan: &UndoPlan,
        dry_run: bool,
        policy: ConflictPolicy,
        max_parallel: usize,
    ) -> ExecutionReport
    where
        E: Sync,
        P: Sync,
    {
        let mut state = ProjectedState::new(self.probe).with_blobs(self.executor.restore_blobs());
        let preflight = self.prepare(
            plan,
            &mut state,
            policy,
            Dispatch::Parallel,
            &[],
            &BTreeMap::new(),
        );
        if let Some(report) = preflight.refusal_report(plan, dry_run, policy) {
            return report;
        }
        // Cohorts are assigned from journal spellings. Resolved aliases
        // can introduce dependencies the original partition did not see.
        if state.followed_alias() {
            return self.run(plan, dry_run, policy);
        }
        let plan_summary = PlanSummary::from_plan(plan);
        let mut records: Vec<Option<ExecutionRecord>> = vec![None; plan.nodes.len()];
        let mut aborted = false;
        let dispatch_state = DispatchState::default();

        // Group node indices by cohort. We rely on the planner's
        // topological order: cohorts appear in non-decreasing order
        // and never interleave.
        let cohorts = group_by_cohort(&plan.nodes);
        for (_cohort_id, cohort_indices) in cohorts {
            // DR-64 fault-injection: crash at the cohort boundary.
            // Cohorts are disjoint by construction, so a crash here
            // leaves every prior cohort fully applied. Recovery
            // resumes at this cohort.
            shit_proto::fault_inject::maybe_inject("orchestrator.run_parallel.between_cohorts");
            // Collect parallel results in a thread-safe slot.
            let records_slot: Mutex<&mut Vec<Option<ExecutionRecord>>> = Mutex::new(&mut records);
            let abort_flag = Mutex::new(false);
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(cohort_indices.len());
                let semaphore = std::sync::Arc::new(Mutex::new(0usize));
                let cap = max_parallel.max(1);

                let preflight = &preflight;
                let dispatch_state = &dispatch_state;
                for op_index in cohort_indices.iter().copied() {
                    let sem = std::sync::Arc::clone(&semaphore);
                    let records_slot = &records_slot;
                    let abort_flag = &abort_flag;
                    let handle = s.spawn(move || {
                        // Crude semaphore: spin until the in-flight
                        // count is below cap. Cohorts are small enough
                        // (~tens of nodes) that this is fine; a real
                        // semaphore would only matter at thousands.
                        loop {
                            let mut g = sem.lock().unwrap();
                            if *g < cap {
                                *g += 1;
                                break;
                            }
                            drop(g);
                            std::thread::yield_now();
                        }
                        let record = self.execute_one(
                            plan,
                            op_index,
                            preflight,
                            dispatch_state,
                            dry_run,
                            policy,
                        );
                        // Track whether this record triggers abort.
                        if matches!(policy, ConflictPolicy::Abort)
                            && matches!(
                                record.outcome_kind,
                                OutcomeKind::Failed
                                    | OutcomeKind::ConflictHard
                                    | OutcomeKind::ConflictPhantom
                            )
                        {
                            *abort_flag.lock().unwrap() = true;
                        }
                        records_slot.lock().unwrap()[op_index] = Some(record);
                        *sem.lock().unwrap() -= 1;
                    });
                    handles.push(handle);
                }
                for h in handles {
                    let _ = h.join();
                }
            });

            if *abort_flag.lock().unwrap() {
                aborted = true;
                break;
            }
        }

        // Drop trailing `None`s (the post-abort tail) so the report
        // length reflects what was actually attempted.
        let records: Vec<ExecutionRecord> = records.into_iter().flatten().collect();
        if aborted {
            tracing::warn!("orchestrator (parallel): abort policy halted plan");
        }
        dispatch_state.staging.finish();

        ExecutionReport {
            plan_summary,
            records,
            dry_run,
            policy,
        }
    }

    /// Per-op evaluator extracted so it's shareable between the
    /// sequential `run` and the parallel `run_parallel`.
    ///
    /// Conflict resolution order:
    /// 1. `node.conflict` (plan-time annotation; covers post-content
    ///    drift detection that the existence-only precondition can't
    ///    see).
    /// 2. `precondition_conflict(op)` (existence/inode checks).
    fn execute_one(
        &self,
        plan: &UndoPlan,
        op_index: usize,
        preflight: &Preflight,
        dispatch_state: &DispatchState,
        dry_run: bool,
        policy: ConflictPolicy,
    ) -> ExecutionRecord {
        if let Some(record) = &preflight.records[op_index] {
            return record.clone();
        }
        let node = &plan.nodes[op_index];
        let entry_guards = plan
            .entry_guards
            .get(&op_index)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let op = &node.op;
        if self.filtered_out(op) {
            return ExecutionRecord {
                op_index,
                op: op.clone(),
                tier: op.tier(),
                outcome_kind: OutcomeKind::Skipped,
                detail: Some(format!(
                    "filtered out: {} not matched by --paths",
                    op.primary_path()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<no-path>".into())
                )),
            };
        }
        if !dry_run
            && let Some(reason) =
                entry_guards
                    .iter()
                    .enumerate()
                    .find_map(|(guard_index, guard)| {
                        let actual = if let Some(projected) = preflight
                            .restores_required_by_guard
                            .get(&(op_index, guard_index))
                        {
                            let Some(actual) = dispatch_state
                                .restored
                                .lock()
                                .unwrap()
                                .get(projected)
                                .copied()
                            else {
                                return Some(format!(
                                    "{}: corresponding content restore did not create an entry",
                                    guard.path.display()
                                ));
                            };
                            Some(actual)
                        } else {
                            None
                        };
                        let parent = if let Some(projected) = preflight
                            .parents_required_by_guard
                            .get(&(op_index, guard_index))
                        {
                            let Some(parent) = dispatch_state
                                .restored
                                .lock()
                                .unwrap()
                                .get(projected)
                                .copied()
                            else {
                                return Some(format!(
                                    "{}: the parent directory was not restored",
                                    guard.path.display()
                                ));
                            };
                            Some(parent)
                        } else {
                            None
                        };
                        verify_entry_guard(self.probe, guard, actual, parent).err()
                    })
        {
            return ExecutionRecord {
                op_index,
                op: op.clone(),
                tier: op.tier(),
                outcome_kind: OutcomeKind::Failed,
                detail: Some(reason),
            };
        }
        let conflict = if dry_run {
            preflight.conflicts[op_index].clone()
        } else {
            conflict_for(self.probe, node)
        };
        let (outcome, installed_inode) = match (conflict, policy) {
            (None, _) | (Some(_), ConflictPolicy::Force) => {
                self.executor
                    .execute_in_request(op, dry_run, policy, &dispatch_state.staging)
            }
            (Some(c), ConflictPolicy::Skip) => (
                ExecutionOutcome::Skipped {
                    reason: format!("conflict: {c:?}"),
                },
                None,
            ),
            (Some(c), ConflictPolicy::Abort) => (ExecutionOutcome::Conflict { kind: c }, None),
        };
        let outcome_kind = OutcomeKind::from_outcome(&outcome);
        if outcome_kind == OutcomeKind::Applied
            && let Some(actual) = installed_inode
            && let Some(&projected) = preflight.restored_by_op.get(&op_index)
        {
            dispatch_state
                .restored
                .lock()
                .unwrap()
                .insert(projected, actual);
        }
        let detail = match &outcome {
            ExecutionOutcome::AppliedWithNote { note }
            | ExecutionOutcome::WouldApplyWithNote { note } => Some(note.clone()),
            ExecutionOutcome::Skipped { reason } => Some(reason.clone()),
            ExecutionOutcome::Conflict { kind } => Some(format!("{kind:?}")),
            ExecutionOutcome::Failed { err } => Some(err.clone()),
            _ => None,
        };
        ExecutionRecord {
            op_index,
            op: op.clone(),
            tier: op.tier(),
            outcome_kind,
            detail,
        }
    }

    /// Walk the plan in node order.
    pub fn run(&self, plan: &UndoPlan, dry_run: bool, policy: ConflictPolicy) -> ExecutionReport {
        let preflight = self.prepare(
            plan,
            &mut ProjectedState::new(self.probe).with_blobs(self.executor.restore_blobs()),
            policy,
            Dispatch::Serial,
            &[],
            &BTreeMap::new(),
        );
        if let Some(report) = preflight.refusal_report(plan, dry_run, policy) {
            return report;
        }
        let dispatch_state = DispatchState::default();
        let report = self.run_prepared(plan, &preflight, &dispatch_state, dry_run, policy, false);
        dispatch_state.staging.finish();
        report
    }

    fn run_prepared(
        &self,
        plan: &UndoPlan,
        preflight: &Preflight,
        dispatch_state: &DispatchState,
        dry_run: bool,
        policy: ConflictPolicy,
        allow_partial: bool,
    ) -> ExecutionReport {
        let plan_summary = PlanSummary::from_plan(plan);
        let mut records: Vec<ExecutionRecord> = Vec::with_capacity(plan.nodes.len());

        for op_index in 0..plan.nodes.len() {
            // DR-64 fault-injection: crash between serial ops. On
            // restart, the exec log is the source of truth for what
            // was already applied; the recovery path re-runs the
            // plan starting after the last recorded record.
            shit_proto::fault_inject::maybe_inject("orchestrator.run.before_op");
            let record =
                self.execute_one(plan, op_index, preflight, dispatch_state, dry_run, policy);
            shit_proto::fault_inject::maybe_inject("orchestrator.run.after_op");
            let outcome_kind = record.outcome_kind;
            records.push(record);
            if matches!(policy, ConflictPolicy::Abort)
                && matches!(
                    outcome_kind,
                    OutcomeKind::Failed | OutcomeKind::ConflictHard | OutcomeKind::ConflictPhantom
                )
            {
                tracing::warn!(
                    ?op_index,
                    ?outcome_kind,
                    "orchestrator: abort policy reached; halting remainder of plan"
                );
                records.extend(plan.nodes.iter().enumerate().skip(op_index + 1).filter_map(
                    |(index, node)| {
                        if allow_partial {
                            Some(preflight.records[index].clone().unwrap_or_else(|| {
                                skipped_record(
                                    index,
                                    &node.op,
                                    "an earlier inverse failed or conflicted",
                                )
                            }))
                        } else {
                            preflight.records[index]
                                .as_ref()
                                .filter(|record| matches!(record.op, InverseOp::Refuse { .. }))
                                .cloned()
                        }
                    },
                ));
                break;
            }
        }

        ExecutionReport {
            plan_summary,
            records,
            dry_run,
            policy,
        }
    }
}

fn verify_entry_guard(
    probe: &dyn StateProbe,
    guard: &EntryGuard,
    restored: Option<crate::InodeRef>,
    restored_parent: Option<InodeRef>,
) -> Result<(), String> {
    let path = &guard.path;
    let check = || -> std::io::Result<bool> {
        if probe.checked_parent_identity(path)? != Some(restored_parent.unwrap_or(guard.parent)) {
            return Ok(false);
        }
        let entry = probe.checked_stat(path)?;
        Ok(match guard.expected {
            EntryBinding::Absent => entry.is_none(),
            EntryBinding::Present { inode, kind } => {
                let matches_kind = entry
                    .as_ref()
                    .is_some_and(|stat| crate::FileKind::from_mode(stat.meta.mode) == Some(kind));
                matches_kind
                    && match restored {
                        Some(actual) => entry.is_some_and(|stat| stat.inode == actual),
                        None => probe.checked_captured_inode(path)? == Some(inode),
                    }
            }
            EntryBinding::Restored { blob } => {
                entry.is_some_and(|stat| {
                    crate::FileKind::from_mode(stat.meta.mode) == Some(crate::FileKind::Regular)
                        && restored.is_none_or(|inode| inode == stat.inode)
                }) && probe.checked_content_hash(path)? == Some(blob)
            }
        })
    };
    match check() {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "{}: expected entry {:?} in parent {}",
            path.display(),
            guard.expected,
            guard.parent
        )),
        Err(err) => Err(format!(
            "{}: cannot verify expected entry: {err}",
            path.display()
        )),
    }
}

fn conflict_for(probe: &dyn StateProbe, node: &PlanNode) -> Option<Conflict> {
    // Only the plan-time hard drift signal is authoritative. The other
    // checks must see the tree at this particular inverse.
    match node.conflict.as_ref() {
        Some(c @ Conflict::Hard { .. }) => Some(c.clone()),
        _ => precondition_conflict(probe, &node.op),
    }
}

/// Stage-1 precondition checker. Existence-based only.
///
/// **Deferred (stage 2):** content-hash-based Hard conflicts. The
/// planner currently captures `post_content_hash` for files but
/// doesn't plumb it through `InverseOp::RestoreContent` — adding
/// that hash to the inverse-op variant is the natural shape for
/// stage 2. Until then we trust the planner's plan-time conflict
/// annotations on `PlanNode.conflict`.
fn precondition_conflict(probe: &dyn StateProbe, op: &InverseOp) -> Option<Conflict> {
    match op {
        // G01.3: RestoreContent does not require the target to
        // exist — its executor writes a tmpfile in the parent
        // dir and renames it into place, creating the target
        // if it isn't there. Stripping the existence check
        // unblocks the `git stash drop` shape where git
        // deletes `.git/refs/stash` + `.git/logs/refs/stash`
        // entirely after rewriting them. As long as the
        // PARENT exists, the executor can succeed; if the
        // parent is gone the executor returns its own
        // ENOENT-with-context as Failed (which is the right
        // signal — a true precondition violation, not a
        // recoverable gap).
        InverseOp::RestoreContent { .. } => None,
        // #215: both executors check the path themselves; an
        // existing directory and a missing one are each fine.
        InverseOp::EnsureDir { .. } | InverseOp::RemoveBornDir { .. } => None,
        InverseOp::RestoreMetadata { path, .. }
        | InverseOp::Unlink { path }
        | InverseOp::FileExtend { path, .. }
        | InverseOp::FileExtendWithInode { path, .. } => {
            if probe.exists(path) {
                None
            } else {
                Some(Conflict::Missing {
                    detail: format!("{path:?} no longer exists"),
                })
            }
        }
        InverseOp::RestoreFlags { inode, path, .. } => match probe.stat(path) {
            None => Some(Conflict::Missing {
                detail: format!("{path:?} no longer exists"),
            }),
            Some(stat) if stat.inode != *inode => Some(Conflict::Phantom {
                detail: format!(
                    "{path:?} now refers to inode {:?}, expected {:?}",
                    stat.inode, inode
                ),
            }),
            Some(_) => None,
        },
        InverseOp::RecreatePath { path, kind, .. } => {
            // G03 — a RecreatePath{Directory} that lands AFTER a
            // child's RestoreContent has had to mkdir -p this path
            // already. Treat dir-over-dir as no-conflict; the
            // executor will chmod the captured mode onto the
            // existing dir. Any other shape (file/symlink/etc. at
            // a dir-recreate path, or anything at a non-dir
            // recreate path) is still a real Phantom conflict.
            match probe.stat(path) {
                None => None,
                Some(stat) => {
                    let existing_kind = crate::metadata::FileKind::from_mode(stat.meta.mode);
                    if matches!(kind, crate::metadata::FileKind::Directory)
                        && existing_kind == Some(crate::metadata::FileKind::Directory)
                    {
                        None
                    } else {
                        Some(Conflict::Phantom {
                            detail: format!("{path:?} already exists; cannot recreate"),
                        })
                    }
                }
            }
        }
        InverseOp::CreateSymlink { path, .. } => {
            if probe.exists(path) {
                Some(Conflict::Phantom {
                    detail: format!("{path:?} already exists; cannot recreate"),
                })
            } else {
                None
            }
        }
        // W09.20 — CreateHardlink needs source LIVE (we read its
        // inode) and target ABSENT (we create it). Missing source
        // is a hard failure; existing target is Phantom.
        InverseOp::CreateHardlink { source, target } => {
            if !probe.exists(source) {
                Some(Conflict::Missing {
                    detail: format!(
                        "hardlink source {source:?} no longer exists; cannot link {target:?}"
                    ),
                })
            } else if probe.exists(target) {
                Some(Conflict::Phantom {
                    detail: format!("{target:?} already exists; cannot link"),
                })
            } else {
                None
            }
        }
        InverseOp::Rename { from, to } => {
            if !probe.exists(from) {
                Some(Conflict::Missing {
                    detail: format!("rename source {from:?} does not exist"),
                })
            } else if probe.exists(to) {
                Some(Conflict::Phantom {
                    detail: format!("rename target {to:?} already exists"),
                })
            } else {
                None
            }
        }
        // Non-file-tier ops: no FS preconditions; defer to the
        // tier-specific executor's own checks.
        InverseOp::SetEnv { .. }
        | InverseOp::UnsetEnv { .. }
        | InverseOp::PackageRollback { .. }
        | InverseOp::NetworkRollback { .. }
        | InverseOp::SystemdRollback { .. }
        | InverseOp::ProcessNote { .. }
        | InverseOp::DescriptorReverse { .. }
        | InverseOp::KubectlReverse { .. }
        | InverseOp::GhReverse { .. }
        | InverseOp::AwsReverse { .. }
        | InverseOp::TerraformReverse { .. }
        | InverseOp::ContainerRestore { .. }
        | InverseOp::ShellStateRestore { .. }
        | InverseOp::DbNote { .. }
        | InverseOp::Refuse { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{CommandId, CommandRecord};
    use crate::executor::InMemoryBlobReader;
    use crate::executors::FileExecutor;
    use crate::inode::{BlobHash, InodeRef};
    use crate::inverse::PlanNode;
    use crate::metadata::FileMetadata;
    use crate::probe::ProbeStat;
    use crate::probe::mock::InMemoryProbe;
    use crate::time::TimePoint;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn empty_plan() -> UndoPlan {
        UndoPlan {
            command: CommandRecord {
                command: CommandId {
                    session: Uuid::nil(),
                    seq: 0,
                },
                cmd_string: None,
                cwd: PathBuf::from("/tmp"),
                pid: 1,
                shell_kind: shit_proto::ShellKind::Bash,
                started_at: TimePoint::min(),
                ended_at: None,
                exit_code: None,
                event_ids: vec![],
            },
            nodes: vec![],
            warnings: vec![],
            entry_guards: Default::default(),
            blocked_by_transfer: Vec::new(),
        }
    }

    fn sample_meta() -> FileMetadata {
        FileMetadata {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            size: 0,
            mtime_unix_nanos: 0,
            xattrs: Default::default(),
            acl: None,
            flags: 0,
        }
    }

    #[test]
    fn empty_plan_yields_empty_report() {
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);
        let probe = InMemoryProbe::new();
        let orc = Orchestrator::new(&exec, &probe);
        let r = orc.run(&empty_plan(), false, ConflictPolicy::default());
        assert_eq!(r.records.len(), 0);
        assert!(r.fully_applied());
    }

    #[test]
    fn serial_and_parallel_preflight_report_all_refusals_in_both_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let created = tmp.path().join("created");
        let overwritten = tmp.path().join("overwritten");
        std::fs::write(&created, b"created").unwrap();
        std::fs::write(&overwritten, b"post-image").unwrap();
        let mut plan = empty_plan();
        plan.nodes = vec![
            PlanNode {
                op: InverseOp::Unlink {
                    path: created.clone(),
                },
                cohort: 0,
                conflict: None,
            },
            PlanNode {
                op: InverseOp::RestoreContent {
                    inode: InodeRef::new(1, 1),
                    path: overwritten.clone(),
                    blob: BlobHash::from_bytes([5; 32]),
                },
                cohort: 0,
                conflict: None,
            },
            PlanNode {
                op: InverseOp::Refuse {
                    class: "capture-gap".into(),
                    reason: "/removed: original bytes were not captured".into(),
                    remediation: None,
                },
                cohort: 1,
                conflict: None,
            },
        ];

        let blobs = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&blobs);
        let probe = crate::LiveStateProbe::new();
        let orch = Orchestrator::new(&exec, &probe);
        for policy in [
            ConflictPolicy::Abort,
            ConflictPolicy::Skip,
            ConflictPolicy::Force,
        ] {
            let dry = orch.run(&plan, true, policy);
            let real = orch.run(&plan, false, policy);
            assert_eq!(dry.records, real.records);
            assert_eq!(
                orch.run_parallel(&plan, true, policy, 2).records,
                dry.records
            );
            assert_eq!(
                orch.run_parallel(&plan, false, policy, 2).records,
                real.records
            );
            assert_eq!(real.records.len(), 2, "{real:?}");
            let source = real.records[0].detail.as_deref().unwrap();
            assert!(
                source.contains("restore-source-unavailable") && source.contains("overwritten")
            );
            let gap = real.records[1].detail.as_deref().unwrap();
            assert!(gap.contains("capture-gap") && gap.contains("/removed"));
            assert_eq!(std::fs::read(&created).unwrap(), b"created");
            assert_eq!(std::fs::read(&overwritten).unwrap(), b"post-image");
        }
    }

    #[test]
    fn missing_target_for_unlink_records_missing_conflict() {
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);
        let probe = InMemoryProbe::new(); // empty — path is absent
        let orc = Orchestrator::new(&exec, &probe);
        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::Unlink {
                path: PathBuf::from("/tmp/gone"),
            },
            cohort: 0,
            conflict: None,
        });
        let r = orc.run(&plan, false, ConflictPolicy::Abort);
        assert_eq!(r.records.len(), 1);
        assert_eq!(r.records[0].outcome_kind, OutcomeKind::ConflictMissing);
    }

    #[test]
    fn restore_flags_refuses_replacement_inode_at_execute_time() {
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);
        let path = PathBuf::from("/tmp/replaced-flags-target");
        let mut probe = InMemoryProbe::new();
        probe.insert(
            path.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 2),
                meta: sample_meta(),
            },
            None,
        );
        let orc = Orchestrator::new(&exec, &probe);
        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::RestoreFlags {
                inode: InodeRef::new(1, 1),
                path,
                flags: 0,
            },
            cohort: 0,
            conflict: None,
        });
        let report = orc.run(&plan, false, ConflictPolicy::Abort);
        assert_eq!(report.records.len(), 1);
        assert_eq!(report.records[0].outcome_kind, OutcomeKind::ConflictPhantom);
    }

    #[test]
    fn skip_policy_records_skipped_for_conflict() {
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);
        let probe = InMemoryProbe::new();
        let orc = Orchestrator::new(&exec, &probe);
        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::RestoreMetadata {
                inode: InodeRef::new(1, 1),
                path: PathBuf::from("/tmp/gone"),
                target: sample_meta(),
            },
            cohort: 0,
            conflict: None,
        });
        let r = orc.run(&plan, false, ConflictPolicy::Skip);
        assert_eq!(r.records[0].outcome_kind, OutcomeKind::Skipped);
    }

    #[test]
    fn abort_policy_halts_after_blocking_conflict() {
        let tmpdir = tempfile::tempdir().unwrap();
        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);
        let mut probe = InMemoryProbe::new();
        // First op's path exists -> phantom (RecreatePath onto existing).
        let target = tmpdir.path().join("a");
        probe.insert(
            target.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 1),
                meta: sample_meta(),
            },
            None,
        );

        let orc = Orchestrator::new(&exec, &probe);
        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::RecreatePath {
                path: target,
                kind: crate::metadata::FileKind::Regular,
                mode: 0o100644,
                device: None,
            },
            cohort: 0,
            conflict: None,
        });
        plan.nodes.push(PlanNode {
            // This second op would normally apply; abort should stop us before it.
            op: InverseOp::Unlink {
                path: PathBuf::from("/tmp/nope"),
            },
            cohort: 1,
            conflict: None,
        });
        let r = orc.run(&plan, false, ConflictPolicy::Abort);
        assert_eq!(r.records.len(), 1, "second op should not be attempted");
        assert_eq!(r.records[0].outcome_kind, OutcomeKind::ConflictPhantom);
    }

    #[test]
    fn dry_run_no_mutation_records_would_apply() {
        let tmpdir = tempfile::tempdir().unwrap();
        let target = tmpdir.path().join("f");
        std::fs::write(&target, b"current").unwrap();

        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);

        let mut probe = InMemoryProbe::new();
        probe.insert(
            target.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 1),
                meta: sample_meta(),
            },
            None,
        );
        let orc = Orchestrator::new(&exec, &probe);

        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::Unlink {
                path: target.clone(),
            },
            cohort: 0,
            conflict: None,
        });
        let r = orc.run(&plan, true, ConflictPolicy::default());
        assert_eq!(r.records[0].outcome_kind, OutcomeKind::WouldApply);
        // The file is still there — dry-run didn't mutate.
        assert!(target.exists());
    }

    #[test]
    fn paths_filter_skips_non_matching_paths() {
        let tmpdir = tempfile::tempdir().unwrap();
        let inside = tmpdir.path().join("inside.txt");
        let outside = tmpdir.path().join("outside.txt");
        std::fs::write(&inside, b"a").unwrap();
        std::fs::write(&outside, b"b").unwrap();

        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);

        let mut probe = InMemoryProbe::new();
        probe.insert(
            inside.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 1),
                meta: sample_meta(),
            },
            None,
        );
        probe.insert(
            outside.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 2),
                meta: sample_meta(),
            },
            None,
        );

        // Filter: only `inside.txt` (literal match).
        let mut builder = globset::GlobSetBuilder::new();
        builder.add(globset::Glob::new(inside.to_str().unwrap()).unwrap());
        let set = builder.build().unwrap();

        let orc = Orchestrator::new(&exec, &probe).with_paths_filter(Some(set));

        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::Unlink {
                path: inside.clone(),
            },
            cohort: 0,
            conflict: None,
        });
        plan.nodes.push(PlanNode {
            op: InverseOp::Unlink {
                path: outside.clone(),
            },
            cohort: 0,
            conflict: None,
        });

        let r = orc.run(&plan, false, ConflictPolicy::default());
        assert_eq!(r.records.len(), 2);
        assert_eq!(r.records[0].outcome_kind, OutcomeKind::Applied);
        assert_eq!(r.records[1].outcome_kind, OutcomeKind::Skipped);
        assert!(
            r.records[1]
                .detail
                .as_ref()
                .unwrap()
                .contains("filtered out"),
            "{:?}",
            r.records[1].detail
        );
        // Inside was applied; outside still exists.
        assert!(!inside.exists());
        assert!(outside.exists());
    }

    #[test]
    fn run_parallel_applies_independent_cohort_siblings() {
        // Three files in cohort 0 (independent inodes). All three
        // should land Applied; the orchestrator must not serialize
        // them artificially under run_parallel.
        let tmpdir = tempfile::tempdir().unwrap();
        let paths: Vec<std::path::PathBuf> = (0..3)
            .map(|i| tmpdir.path().join(format!("f{i}")))
            .collect();
        for p in &paths {
            std::fs::write(p, b"x").unwrap();
        }

        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);

        let mut probe = InMemoryProbe::new();
        for (i, p) in paths.iter().enumerate() {
            probe.insert(
                p.clone(),
                ProbeStat {
                    inode: InodeRef::new(1, (i + 1) as u64),
                    meta: sample_meta(),
                },
                None,
            );
        }
        let orc = Orchestrator::new(&exec, &probe);

        let mut plan = empty_plan();
        for p in &paths {
            plan.nodes.push(PlanNode {
                op: InverseOp::Unlink { path: p.clone() },
                cohort: 0,
                conflict: None,
            });
        }
        let r = orc.run_parallel(&plan, false, ConflictPolicy::Skip, 4);
        assert_eq!(r.records.len(), 3);
        for rec in &r.records {
            assert_eq!(rec.outcome_kind, OutcomeKind::Applied, "{rec:?}");
        }
        for p in &paths {
            assert!(!p.exists());
        }
    }

    #[test]
    fn run_parallel_preserves_per_op_order_in_records() {
        // Even when ops run concurrently, the returned `records` are
        // indexed by op_index — they appear in the original plan order.
        let tmpdir = tempfile::tempdir().unwrap();
        let p0 = tmpdir.path().join("a");
        let p1 = tmpdir.path().join("b");
        std::fs::write(&p0, b"x").unwrap();
        std::fs::write(&p1, b"y").unwrap();

        let reader = InMemoryBlobReader::new();
        let exec = FileExecutor::new(&reader);
        let mut probe = InMemoryProbe::new();
        probe.insert(
            p0.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 1),
                meta: sample_meta(),
            },
            None,
        );
        probe.insert(
            p1.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 2),
                meta: sample_meta(),
            },
            None,
        );
        let orc = Orchestrator::new(&exec, &probe);

        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::Unlink { path: p0.clone() },
            cohort: 0,
            conflict: None,
        });
        plan.nodes.push(PlanNode {
            op: InverseOp::Unlink { path: p1.clone() },
            cohort: 0,
            conflict: None,
        });
        let r = orc.run_parallel(&plan, false, ConflictPolicy::Skip, 2);
        assert_eq!(r.records[0].op_index, 0);
        assert_eq!(r.records[1].op_index, 1);
    }

    #[test]
    fn full_round_trip_restore_then_unlink() {
        let tmpdir = tempfile::tempdir().unwrap();
        let target = tmpdir.path().join("a");
        std::fs::write(&target, b"before").unwrap();

        let mut reader = InMemoryBlobReader::new();
        let blob = BlobHash::from_bytes([5; 32]);
        reader.insert(blob, b"captured".to_vec());

        let exec = FileExecutor::new(&reader);

        // Probe sees the target. (Mock probe; the orchestrator doesn't
        // care about LiveStateProbe here — that's an integration-test
        // concern.)
        let mut probe = InMemoryProbe::new();
        probe.insert(
            target.clone(),
            ProbeStat {
                inode: InodeRef::new(1, 1),
                meta: sample_meta(),
            },
            None,
        );
        let orc = Orchestrator::new(&exec, &probe);

        let mut plan = empty_plan();
        plan.nodes.push(PlanNode {
            op: InverseOp::RestoreContent {
                inode: InodeRef::new(1, 1),
                path: target.clone(),
                blob,
            },
            cohort: 0,
            conflict: None,
        });
        let r = orc.run(&plan, false, ConflictPolicy::Abort);
        assert_eq!(r.records[0].outcome_kind, OutcomeKind::Applied);
        assert_eq!(std::fs::read(&target).unwrap(), b"captured");
        assert!(r.fully_applied());
    }

    // -----------------------------------------------------------------
    // DR-17: compile_paths_filter helper
    // -----------------------------------------------------------------

    #[test]
    fn compile_paths_filter_empty_returns_none() {
        let r = compile_paths_filter(&[]).unwrap();
        assert!(r.is_none(), "empty patterns clear the filter");
    }

    #[test]
    fn compile_paths_filter_single_pattern_matches_expected_paths() {
        let r = compile_paths_filter(&["/etc/**".to_string()])
            .unwrap()
            .unwrap();
        assert!(r.is_match("/etc/nginx/nginx.conf"));
        assert!(r.is_match("/etc/passwd"));
        assert!(!r.is_match("/var/log/syslog"));
    }

    #[test]
    fn compile_paths_filter_multiple_patterns_are_unioned() {
        let r = compile_paths_filter(&["/etc/**".to_string(), "/var/log/**".to_string()])
            .unwrap()
            .unwrap();
        assert!(r.is_match("/etc/passwd"));
        assert!(r.is_match("/var/log/syslog"));
        assert!(!r.is_match("/tmp/foo"));
    }

    #[test]
    fn compile_paths_filter_rejects_malformed_pattern() {
        // Unclosed character class.
        let err = compile_paths_filter(&["/[unclosed".to_string()]).unwrap_err();
        assert_eq!(err.pattern, "/[unclosed");
    }

    #[test]
    fn compile_paths_filter_then_orchestrator_skips_filtered_op() {
        // End-to-end: compile a filter that EXCLUDES /tmp/excluded
        // and confirm a RestoreContent op for it lands as Skipped
        // in the report.
        let tmpdir = tempfile::tempdir().expect("tempdir");
        let included = tmpdir.path().join("kept");
        let excluded = tmpdir.path().join("dropped");
        std::fs::write(&included, b"current").unwrap();
        std::fs::write(&excluded, b"current").unwrap();
        let mut reader = InMemoryBlobReader::new();
        let blob = BlobHash::from_bytes([0x11; 32]);
        reader.insert(blob, b"restored".to_vec());
        let exec = FileExecutor::new(&reader);
        // Probe must report both paths exist so the orchestrator's
        // precondition check doesn't fire `Conflict::Missing`.
        let mut probe = InMemoryProbe::new();
        for (path, ino) in [(&included, 1), (&excluded, 2)] {
            probe.by_path.insert(
                path.clone(),
                (
                    ProbeStat {
                        inode: InodeRef::new(1, ino),
                        meta: FileMetadata {
                            mode: 0o100644,
                            uid: 1000,
                            gid: 1000,
                            size: 7,
                            mtime_unix_nanos: 0,
                            xattrs: Default::default(),
                            acl: None,
                            flags: 0,
                        },
                    },
                    None,
                ),
            );
        }
        // Filter that matches only `included`'s basename via `**`.
        let pat = format!("**/{}", included.file_name().unwrap().display());
        let filter = compile_paths_filter(&[pat]).unwrap();
        let orc = Orchestrator::new(&exec, &probe).with_paths_filter(filter);
        let plan = UndoPlan {
            command: CommandRecord {
                command: CommandId {
                    session: Uuid::nil(),
                    seq: 1,
                },
                cmd_string: None,
                cwd: PathBuf::from("/"),
                pid: 0,
                shell_kind: shit_proto::ShellKind::Bash,
                started_at: TimePoint::new(0, 0),
                ended_at: Some(TimePoint::new(1, 1000)),
                exit_code: Some(0),
                event_ids: vec![],
            },
            nodes: vec![
                PlanNode {
                    op: InverseOp::RestoreContent {
                        inode: InodeRef::new(1, 1),
                        path: included.clone(),
                        blob,
                    },
                    cohort: 0,
                    conflict: None,
                },
                PlanNode {
                    op: InverseOp::RestoreContent {
                        inode: InodeRef::new(1, 2),
                        path: excluded.clone(),
                        blob,
                    },
                    cohort: 0,
                    conflict: None,
                },
            ],
            warnings: vec![],
            entry_guards: Default::default(),
            blocked_by_transfer: Vec::new(),
        };
        let r = orc.run(&plan, false, ConflictPolicy::Skip);
        assert_eq!(r.records.len(), 2);
        // Order matches plan order.
        let outcomes: Vec<_> = r.records.iter().map(|rec| rec.outcome_kind).collect();
        // First (included) applied; second (excluded) skipped.
        assert_eq!(outcomes[0], OutcomeKind::Applied);
        assert_eq!(outcomes[1], OutcomeKind::Skipped);
        // Filter message ends up in the skip detail.
        assert!(
            r.records[1]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("filtered")),
            "got: {:?}",
            r.records[1].detail
        );
        assert_eq!(std::fs::read(&included).unwrap(), b"restored");
        // Excluded file was not touched.
        assert_eq!(std::fs::read(&excluded).unwrap(), b"current");
    }
}
