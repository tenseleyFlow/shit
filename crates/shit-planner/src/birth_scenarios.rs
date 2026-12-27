// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use crate::events::EvidencePath;
use crate::orchestrator::{UndoOptions, run_undo_request};
use shit_proto::FileKindWire;
use shit_proto::entry_evidence::{
    BoundaryPhase, Clock, Endpoint, Fact, Id, Identity, Observation, Operation, Phase, State, Tier,
};

type EntryFact = Fact<EvidencePath>;

struct LockDrop {
    sim: Sim,
    before: BTreeMap<PathBuf, Entry>,
    original_times: [(i64, i64); 2],
    rows: Vec<CaptureEventKind>,
    facts: Vec<EntryFact>,
}

fn id(inode: InodeRef) -> Id {
    Id {
        dev: inode.dev,
        inode: inode.inode,
    }
}

fn regular(inode: InodeRef) -> State {
    State::Present(Identity {
        id: Some(id(inode)),
        kind: Some(FileKindWire::Regular),
        links: Some(1),
    })
}

fn mtime(path: &Path) -> (i64, i64) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    (meta.mtime(), meta.mtime_nsec())
}

fn lock_drop() -> LockDrop {
    let mut sim = Sim::new();
    sim.seed_dir("logs", 0o755);
    sim.seed_dir("refs", 0o755);
    sim.seed_file("logs/stash", b"original reflog", 0o640);
    sim.seed_file("refs/stash", b"original ref", 0o644);
    let before = sim.snapshot();
    let src = sim.p("logs/stash.lock");
    let dst = sim.p("logs/stash");
    let original_times = [mtime(&dst), mtime(&sim.p("refs/stash"))];
    let parent = Some(id(Sim::inode_of(dst.parent().unwrap())));
    let old = Sim::inode_of(&dst);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&src)
        .unwrap();
    let new = Sim::inode_of(&src);
    sim.rm_rf("refs/stash");
    let split = sim.events.len();
    sim.mv("logs/stash.lock", "logs/stash");
    sim.rm_uncaptured("logs/stash");
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        inode: InodeRef::new(0, 0),
        path: src.clone(),
        kind: FileKind::Regular,
        mode: 0o100644,
    }));
    let rows: Vec<_> = sim.events.drain(split..).map(|ev| ev.kind).collect();
    let CaptureEventKind::FilePreImage { blob, .. } = &rows[0] else {
        unreachable!();
    };

    let endpoint = |path: &Path, before, after| Endpoint {
        path: EvidencePath(path.to_owned()),
        parent,
        before,
        after,
    };
    let obs = |serial, begin, end, op, from, to| Observation {
        tier: Tier::Lsm,
        instance: 7,
        stream: 0,
        serial,
        pid: Some(5),
        tid: Some(5),
        call_id: None,
        clock: Clock::KernelMonotonic,
        begin_ns: Some(begin),
        end_ns: Some(end),
        native_id: None,
        op,
        phase: Phase::Success,
        errno: None,
        flags: 0,
        from,
        to,
        fields: 0,
    };
    let boundary = |path: &Path, phase, state, hash| Fact::Boundary {
        path: EvidencePath(path.to_owned()),
        parent,
        phase,
        state,
        complete: true,
        hash,
    };
    let absent = State::Absent;
    let facts = vec![
        Fact::Birth {
            obs: Box::new(obs(
                1,
                10,
                20,
                Operation::Create,
                None,
                Some(endpoint(&src, absent, regular(new))),
            )),
        },
        Fact::Transfer {
            obs: Box::new(obs(
                2,
                30,
                30,
                Operation::Rename,
                Some(endpoint(&src, regular(new), absent)),
                Some(endpoint(&dst, regular(old), regular(new))),
            )),
        },
        Fact::Removal {
            obs: Box::new(obs(
                3,
                40,
                40,
                Operation::Unlink,
                Some(endpoint(&dst, regular(new), absent)),
                None,
            )),
        },
        boundary(&src, BoundaryPhase::Start, absent, None),
        boundary(&src, BoundaryPhase::End, absent, None),
        boundary(
            &dst,
            BoundaryPhase::Start,
            regular(old),
            Some(*blob.as_bytes()),
        ),
        boundary(&dst, BoundaryPhase::End, absent, None),
    ];
    LockDrop {
        sim,
        before,
        original_times,
        rows,
        facts,
    }
}

fn run_request(sim: &Sim, dry_run: bool, policy: ConflictPolicy) -> Vec<crate::ExecutionReport> {
    run_undo_request(
        [(command_record(), sim.events.clone())],
        &sim.store,
        &sim.blobs,
        &LiveStateProbe::new(),
        |_| FileExecutor::new(&sim.blobs),
        &UndoOptions {
            dry_run,
            policy,
            ..UndoOptions::default()
        },
    )
}

fn permutations<T: Copy>(items: &mut [T], visit: &mut impl FnMut(&[T])) {
    fn permute<T: Copy>(items: &mut [T], index: usize, visit: &mut impl FnMut(&[T])) {
        if index == items.len() {
            visit(items);
        } else {
            for i in index..items.len() {
                items.swap(index, i);
                permute(items, index + 1, visit);
                items.swap(index, i);
            }
        }
    }
    permute(items, 0, visit);
}

#[test]
fn late_marker_born_move_restores_only_displaced() {
    permutations(&mut [0, 1, 2, 3, 4], &mut |order| {
        let LockDrop {
            mut sim,
            before,
            original_times,
            rows,
            facts,
        } = lock_drop();
        for &i in order {
            sim.emit(rows[i].clone());
        }
        for fact in facts.into_iter().rev() {
            sim.emit(CaptureEventKind::EntryEvidence(fact));
        }
        let post = sim.snapshot();
        assert_eq!(rows.len(), 5);
        for dry_run in [true, false] {
            let reports = run_request(&sim, dry_run, ConflictPolicy::Abort);
            let records = &reports[0].records;
            assert!(
                records.len() == 4
                    && records.iter().all(|r| r.outcome_kind
                        == if dry_run {
                            OutcomeKind::WouldApply
                        } else {
                            OutcomeKind::Applied
                        }),
                "{order:?}: {reports:#?}",
            );
            assert_eq!(
                sim.snapshot(),
                if dry_run { &post } else { &before }.clone()
            );
        }
        assert_eq!(mtime(&sim.p("logs/stash")), original_times[0]);
        assert_eq!(mtime(&sim.p("refs/stash")), original_times[1]);
    });
}

#[test]
fn ambiguous_lock_birth_refuses_before_dispatch() {
    for case in [
        "create too late",
        "failed probe",
        "wrong incoming inode",
        "name reused",
        "missing image",
        "lost drain",
        "unrelated refusal",
        "destination reused after close",
    ] {
        for reverse in [false, true] {
            let LockDrop {
                mut sim,
                mut rows,
                mut facts,
                ..
            } = lock_drop();
            match case {
                "create too late" => {
                    let Fact::Birth { obs } = &mut facts[0] else {
                        unreachable!()
                    };
                    obs.begin_ns = Some(50);
                    obs.end_ns = Some(51);
                }
                "failed probe" => facts.clear(),
                "wrong incoming inode" => {
                    let Fact::Birth { obs } = &mut facts[0] else {
                        unreachable!()
                    };
                    obs.to.as_mut().unwrap().after = regular(InodeRef::new(2, 1));
                }
                "name reused" => rows.push(rows[4].clone()),
                "missing image" => {
                    rows.remove(0);
                }
                "lost drain" => {
                    facts.pop();
                }
                "unrelated refusal" => rows.push(CaptureEventKind::CaptureRefused {
                    class: crate::COMMAND_CAPTURE_GAP.into(),
                    path: sim.p("other"),
                    detail: "capture was interrupted".into(),
                }),
                "destination reused after close" => {
                    sim.seed_file("logs/stash", b"later data", 0o600)
                }
                _ => unreachable!(),
            }
            if reverse {
                rows.reverse();
            }
            for row in rows {
                sim.emit(row);
            }
            for fact in facts {
                sim.emit(CaptureEventKind::EntryEvidence(fact));
            }
            let post = sim.snapshot();
            for dry_run in [true, false] {
                let reports = run_request(&sim, dry_run, ConflictPolicy::Force);
                assert!(
                    reports
                        .iter()
                        .flat_map(|report| &report.records)
                        .all(|record| matches!(record.op, crate::InverseOp::Refuse { .. })),
                    "{case}: {reports:#?}",
                );
                assert!(
                    reports.iter().any(|report| !report.records.is_empty()),
                    "{case}"
                );
                assert_eq!(sim.snapshot(), post, "{case}, dry_run={dry_run}");
            }
        }
    }
}
