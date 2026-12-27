// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;
use crate::events::EvidencePath;
use crate::orchestrator::{UndoOptions, run_undo_request};
use shit_proto::FileKindWire;
use shit_proto::entry_evidence::{
    BoundaryPhase, Clock, Endpoint, Fact, Id, Identity, ImageObservation, Observation, Operation,
    Phase, State, Tier,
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

fn lock_drop(capture_incoming_image: bool) -> LockDrop {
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
    if capture_incoming_image {
        sim.pre_image(&dst, FilePreImageSource::Other);
        std::fs::write(&dst, b"intermediate reflog bytes").unwrap();
        sim.rm_rf("logs/stash");
    } else {
        sim.rm_uncaptured("logs/stash");
    }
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
        } = lock_drop(false);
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
fn captured_incoming_reflog_is_intermediate_only_with_birth_proof() {
    for exact in [true, false] {
        for reverse in [true, false] {
            let LockDrop {
                mut sim,
                before,
                mut rows,
                facts,
                ..
            } = lock_drop(true);
            if reverse {
                rows.reverse();
            }
            for row in rows {
                sim.emit(row);
            }
            if exact {
                for fact in facts {
                    sim.emit(CaptureEventKind::EntryEvidence(fact));
                }
            }
            check_birth_request(&sim, None, &before, exact);
        }
    }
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
            } = lock_drop(false);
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

#[derive(Clone, Copy)]
pub(super) enum RenameImage {
    Shim,
    Helper,
}

fn shim_observation(sim: &Sim, op: Operation) -> Observation<EvidencePath> {
    Observation {
        tier: Tier::Preload,
        instance: 1,
        stream: 0,
        serial: sim.next,
        pid: Some(1),
        tid: Some(1),
        call_id: None,
        clock: Clock::KernelMonotonic,
        begin_ns: Some(sim.next * 10),
        end_ns: Some(sim.next * 10 + 1),
        native_id: None,
        op,
        phase: Phase::Success,
        errno: Some(0),
        flags: 0,
        from: None,
        to: None,
        fields: 0,
    }
}

fn endpoint_at(path: &Path, before: State, after: State) -> Endpoint<EvidencePath> {
    let parent = std::fs::metadata(path.parent().unwrap()).unwrap();
    Endpoint {
        path: EvidencePath(path.to_owned()),
        parent: Some(Id {
            dev: parent.dev(),
            inode: parent.ino(),
        }),
        before,
        after,
    }
}

fn recorded_state(path: &Path) -> State {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => State::Present(Identity {
            id: Some(Id {
                dev: meta.dev(),
                inode: meta.ino(),
            }),
            kind: Some(if meta.is_dir() {
                FileKindWire::Directory
            } else {
                FileKindWire::Regular
            }),
            links: Some(meta.nlink()),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::Absent,
        Err(e) => panic!("Cannot observe {}: {e}", path.display()),
    }
}

impl Sim {
    fn recorded_image(&mut self, path: &Path, clock: Clock) -> usize {
        let index = self.events.len();
        self.pre_image(path, FilePreImageSource::ShimPreMutation);
        self.observe_image(index, clock);
        index
    }

    fn observe_image(&mut self, index: usize, clock: Clock) {
        let begin_ns = self.events[index].id.0 * 10;
        self.emit(CaptureEventKind::FilePreImageObservation {
            image: self.events[index].id,
            observed: ImageObservation {
                clock,
                begin_ns,
                end_ns: begin_ns + 1,
                links: 1,
            },
        });
    }

    pub(super) fn recorded_mkdir(&mut self, rel: &str) {
        let path = self.p(rel);
        assert_eq!(recorded_state(&path), State::Absent);
        let mut obs = shim_observation(self, Operation::Mkdir);
        self.mkdir(rel);
        obs.to = Some(endpoint_at(&path, State::Absent, recorded_state(&path)));
        self.emit(CaptureEventKind::EntryEvidence(Fact::Birth {
            obs: Box::new(obs),
        }));
    }

    pub(super) fn recorded_write(&mut self, rel: &str, bytes: &[u8]) {
        use std::io::Write;
        let path = self.p(rel);
        let mut obs = shim_observation(self, Operation::Create);
        let mut fd = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        fd.write_all(bytes).unwrap();
        let meta = fd.metadata().unwrap();
        self.emit(CaptureEventKind::TreeOp(TreeOp::Create {
            inode: InodeRef::new(meta.dev(), meta.ino()),
            path: path.clone(),
            kind: FileKind::Regular,
            mode: meta.mode(),
        }));
        obs.to = Some(endpoint_at(&path, State::Absent, recorded_state(&path)));
        self.emit(CaptureEventKind::EntryEvidence(Fact::Birth {
            obs: Box::new(obs),
        }));
    }

    pub(super) fn recorded_move(&mut self, from: &str, to: &str, image: RenameImage) {
        let src = self.p(from);
        let dst = self.p(to);
        let incoming = recorded_state(&src);
        let displaced = recorded_state(&dst);
        let object = Sim::inode_of(&src);
        let split = self.events.len();
        let snapshot = matches!(image, RenameImage::Shim) && dst.is_file();
        if snapshot {
            self.recorded_image(&dst, Clock::KernelMonotonic);
        }
        let mut obs = shim_observation(self, Operation::Rename);
        if snapshot {
            std::fs::rename(&src, &dst).unwrap();
            self.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
                from: src.clone(),
                to: dst.clone(),
                inode: object,
            }));
        } else {
            self.mv(from, to);
            if matches!(image, RenameImage::Helper) && matches!(displaced, State::Present(_)) {
                self.observe_image(split, Clock::KernelMonotonic);
                obs.begin_ns = Some(self.next * 10);
                obs.end_ns = Some(self.next * 10 + 1);
            }
        }
        obs.from = Some(endpoint_at(&src, incoming, recorded_state(&src)));
        obs.to = Some(endpoint_at(&dst, displaced, recorded_state(&dst)));
        assert_eq!(recorded_state(&dst), incoming);
        if matches!(image, RenameImage::Shim) {
            let call_id = obs.serial;
            obs.call_id = Some(call_id);
            let events = self.events[split..].iter().map(|ev| ev.id).collect();
            self.emit(CaptureEventKind::RenameCall {
                pid: 1,
                call_id,
                events,
            });
            self.emit(CaptureEventKind::RenameOutcome {
                pid: 1,
                call_id,
                errno: 0,
                source: object,
            });
        }
        self.emit(CaptureEventKind::EntryEvidence(Fact::Transfer {
            obs: Box::new(obs),
        }));
    }
}

fn journal_diff(sim: &mut Sim, name: &str, kind: FileKind) {
    let path = sim.p(name);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        inode: Sim::inode_of(&path),
        mode: std::fs::symlink_metadata(&path).unwrap().mode(),
        path,
        kind,
    }));
}

fn record_kernel_mkdir(sim: &mut Sim, name: &str) {
    sim.mkdir(name);
    let CaptureEventKind::TreeOp(TreeOp::Create { mode, .. }) =
        &mut sim.events.last_mut().unwrap().kind
    else {
        unreachable!("mkdir did not journal a directory creation");
    };
    *mode &= 0o7777;
}

#[test]
fn image_below_mkdir_without_a_birth_or_arrival_refuses() {
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("f", b"original", 0o644);
    record_kernel_mkdir(&mut sim, "d/sub");
    let directory = sim.p("d/sub");
    let inode = Sim::inode_of(&directory);
    std::fs::rename(sim.p("f"), sim.p("d/sub/f")).unwrap();
    sim.rm_rf("d/sub/f");
    std::fs::remove_dir(&directory).unwrap();
    // The same journal shape as the hook-only replay: no rename
    // and a mode-zero removal at the temporary directory inode.
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        path: directory,
        inode,
        kind: FileKind::Regular,
        mode: 0,
    }));

    let post = sim.snapshot();
    let reports = run_request(&sim, false, ConflictPolicy::Abort);
    assert_request_refused(&reports, "ambiguous-generation");
    assert_eq!(sim.snapshot(), post);
}

#[test]
fn images_below_a_directory_that_arrived_by_rename_restore() {
    let mut sim = Sim::new();
    sim.seed_dir("source", 0o755);
    sim.seed_file("source/f", b"original", 0o644);
    let before = sim.snapshot();
    sim.mv("source", "arrived");
    sim.write("arrived/f", b"new bytes");
    assert_restored(&sim, &before);
}

#[test]
fn an_image_of_a_proved_new_file_below_mkdir_does_not_prevent_removal() {
    let mut sim = Sim::new();
    let before = sim.snapshot();
    sim.recorded_mkdir("d");
    sim.recorded_write("d/f", b"created");
    let path = sim.p("d/f");
    sim.recorded_image(&path, Clock::KernelMonotonic);
    std::fs::write(path, b"new bytes").unwrap();
    assert_restored(&sim, &before);
}

fn check_birth_request(
    sim: &Sim,
    split: Option<usize>,
    expected: &BTreeMap<PathBuf, Entry>,
    exact: bool,
) {
    let splits: Vec<_> = split.into_iter().collect();
    check_birth_requests(sim, &splits, expected, exact);
}

fn kqueue_birth_fixture() -> (Sim, BTreeMap<PathBuf, Entry>) {
    let mut sim = Sim::new();
    let before = sim.snapshot();
    sim.recorded_write("new", b"created by FreeBSD preload");
    let CaptureEventKind::EntryEvidence(Fact::Birth { obs }) =
        &mut sim.events.last_mut().unwrap().kind
    else {
        panic!("expected a shim birth");
    };
    obs.clock = Clock::HostMonotonic;
    (sim, before)
}

fn kqueue_post_write(sim: &mut Sim) {
    let path = sim.p("new");
    let parent = Some(Sim::inode_of(path.parent().unwrap()));
    sim.pre_image(&path, FilePreImageSource::KqueuePostWrite { parent });
}

#[test]
fn verified_kqueue_image_is_auxiliary_to_the_shim_birth() {
    let (mut sim, before) = kqueue_birth_fixture();
    kqueue_post_write(&mut sim);
    // Delivery order cannot turn this post-write notification into an older image.
    sim.events.last_mut().unwrap().ts = TimePoint::new(0, 0);
    check_birth_request(&sim, None, &before, true);
}

#[test]
fn kqueue_pair_refuses_an_image_of_a_different_inode_or_parent() {
    for different_parent in [false, true] {
        let (mut sim, before) = kqueue_birth_fixture();
        kqueue_post_write(&mut sim);
        let CaptureEventKind::FilePreImage { inode, source, .. } =
            &mut sim.events.last_mut().unwrap().kind
        else {
            panic!("expected a kqueue image");
        };
        if different_parent {
            *source = FilePreImageSource::KqueuePostWrite {
                parent: Some(InodeRef::new(inode.dev, 0)),
            };
        } else {
            inode.inode += 1;
        }
        check_birth_request(&sim, None, &before, false);
    }
}

#[test]
fn kqueue_pair_refuses_unlink_and_recreate_at_the_birth_name() {
    let (mut sim, before) = kqueue_birth_fixture();
    let held = std::fs::File::open(sim.p("new")).unwrap();
    sim.rm_rf("new");
    sim.write("new", b"replacement");
    kqueue_post_write(&mut sim);
    check_birth_request(&sim, None, &before, false);
    drop(held);
}

#[test]
fn kqueue_pair_refuses_rename_and_replacement_at_the_birth_name() {
    let (mut sim, before) = kqueue_birth_fixture();
    sim.mv("new", "moved");
    sim.write("new", b"replacement");
    kqueue_post_write(&mut sim);
    check_birth_request(&sim, None, &before, false);
}

#[test]
fn shim_birth_leaves_an_image_of_unknown_provenance_ambiguous() {
    let (mut sim, before) = kqueue_birth_fixture();
    let path = sim.p("new");
    sim.pre_image(&path, FilePreImageSource::Other);
    check_birth_request(&sim, None, &before, false);
}

fn kqueue_transfer_fixture(
    changed_destination: bool,
    different_baseline_inode: bool,
    different_source_inode: bool,
) -> (Sim, BTreeMap<PathBuf, Entry>) {
    let mut sim = Sim::new();
    sim.seed_file("destination", b"pre-command", 0o640);
    let before = sim.snapshot();
    let destination = sim.p("destination");
    let victim = Sim::inode_of(&destination);
    let parent = Sim::inode_of(destination.parent().unwrap());
    sim.pre_image(
        &destination,
        FilePreImageSource::KqueueDeleteBaseline {
            parent: Some(parent),
        },
    );
    if different_baseline_inode
        && let CaptureEventKind::FilePreImage { inode, .. } = &mut sim.events[0].kind
    {
        inode.inode += 1;
    }
    if changed_destination {
        std::fs::write(&destination, b"mid-command").unwrap();
    }
    sim.recorded_write("new", b"replacement");
    kqueue_post_write(&mut sim);
    if different_source_inode
        && let CaptureEventKind::FilePreImage { inode, .. } =
            &mut sim.events.last_mut().unwrap().kind
    {
        inode.inode += 1;
    }
    sim.recorded_move("new", "destination", RenameImage::Shim);
    journal_diff(&mut sim, "destination", FileKind::Regular);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: victim,
        path: destination,
        kind: FileKind::Regular,
        mode: 0o100640,
    }));
    for event in &mut sim.events {
        match &mut event.kind {
            CaptureEventKind::EntryEvidence(Fact::Birth { obs } | Fact::Transfer { obs }) => {
                obs.clock = Clock::HostMonotonic;
                if obs.op == Operation::Create {
                    obs.flags = 0x0200 | 0x0800;
                }
            }
            CaptureEventKind::FilePreImageObservation { observed, .. } => {
                observed.clock = Clock::HostMonotonic;
            }
            _ => {}
        }
    }
    (sim, before)
}

#[test]
fn kqueue_transfer_restores_the_verified_pre_command_destination() {
    for source_create_present in [true, false] {
        let (mut sim, before) = kqueue_transfer_fixture(false, false, false);
        if !source_create_present {
            let original: Vec<_> = sim.plan_nodes().into_iter().map(|node| node.op).collect();
            let source = sim.p("new");
            sim.events.retain(|row| !matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Create { path, .. }) if *path == source));
            assert_eq!(
                sim.plan_nodes()
                    .into_iter()
                    .map(|node| node.op)
                    .collect::<Vec<_>>(),
                original
            );
        }
        check_birth_request(&sim, None, &before, true);
    }
}

#[test]
fn kqueue_transfer_without_source_create_still_requires_an_exclusive_birth() {
    let (mut sim, before) = kqueue_transfer_fixture(false, false, false);
    let source = sim.p("new");
    sim.events.retain_mut(|row| match &mut row.kind {
        CaptureEventKind::EntryEvidence(Fact::Birth { obs }) => {
            obs.flags &= !0x0800;
            true
        }
        CaptureEventKind::TreeOp(TreeOp::Create { path, .. }) => *path != source,
        _ => true,
    });
    check_birth_request(&sim, None, &before, false);
}

#[test]
fn kqueue_transfer_refuses_a_conflicting_create_or_a_reoccupied_source() {
    for conflict in ["new", "destination"] {
        let (mut sim, before) = kqueue_transfer_fixture(false, false, false);
        let path = sim.p(conflict);
        for event in &mut sim.events {
            if let CaptureEventKind::TreeOp(TreeOp::Create {
                path: created,
                inode,
                ..
            }) = &mut event.kind
                && *created == path
            {
                inode.inode += 1;
            }
        }
        check_birth_request(&sim, None, &before, false);
    }
    let (mut sim, before) = kqueue_transfer_fixture(false, false, false);
    let source = sim.p("new");
    sim.events.retain(|row| !matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Create { path, .. }) if *path == source));
    std::fs::write(source, b"another occupant").unwrap();
    check_birth_request(&sim, None, &before, false);
}

#[test]
fn kqueue_transfer_refuses_a_baseline_disagreement_up_front() {
    for (changed, different_inode) in [(true, false), (false, true)] {
        let (sim, before) = kqueue_transfer_fixture(changed, different_inode, false);
        check_birth_request(&sim, None, &before, false);
    }
}

#[test]
fn kqueue_transfer_never_consumes_an_image_from_a_different_source_lifetime() {
    let (sim, before) = kqueue_transfer_fixture(false, false, true);
    check_birth_request(&sim, None, &before, false);
}

fn check_birth_requests(
    sim: &Sim,
    splits: &[usize],
    expected: &BTreeMap<PathBuf, Entry>,
    exact: bool,
) {
    check_birth_requests_with_options(sim, splits, expected, exact, UndoOptions::default());
}

fn check_birth_requests_with_options(
    sim: &Sim,
    splits: &[usize],
    expected: &BTreeMap<PathBuf, Entry>,
    exact: bool,
    mut options: UndoOptions,
) {
    let post = sim.snapshot();
    let mut boundaries = vec![0];
    boundaries.extend_from_slice(splits);
    boundaries.push(sim.events.len());
    let commands: Vec<_> = boundaries
        .windows(2)
        .enumerate()
        .rev()
        .map(|(index, range)| {
            let mut command = command_record();
            command.command.seq += index as u64;
            let mut events = sim.events[range[0]..range[1]].to_vec();
            for event in &mut events {
                event.command = command.command;
            }
            (command, events)
        })
        .collect();
    for dry_run in [true, false] {
        options.dry_run = dry_run;
        let reports = run_undo_request(
            commands.clone(),
            &sim.store,
            &sim.blobs,
            &LiveStateProbe::new(),
            |_| FileExecutor::new(&sim.blobs),
            &options,
        );
        assert!(
            if exact {
                if options.paths_filter.is_some() {
                    let records: Vec<_> = reports.iter().flat_map(|r| &r.records).collect();
                    records.iter().all(|record| {
                        matches!(
                            record.outcome_kind,
                            OutcomeKind::Applied | OutcomeKind::WouldApply
                        ) || (record.outcome_kind == OutcomeKind::Skipped
                            && record
                                .detail
                                .as_deref()
                                .is_some_and(|detail| detail.starts_with("filtered out:")))
                    })
                } else {
                    reports.iter().all(crate::ExecutionReport::fully_applied)
                }
            } else {
                reports
                    .iter()
                    .flat_map(|r| &r.records)
                    .any(|r| matches!(r.op, crate::InverseOp::Refuse { .. }))
                    && reports.iter().flat_map(|r| &r.records).all(|r| {
                        matches!(r.op, crate::InverseOp::Refuse { .. })
                            || (options.allow_partial && r.outcome_kind == OutcomeKind::Skipped)
                    })
            },
            "{reports:#?}"
        );
        assert_eq!(
            &sim.snapshot(),
            if dry_run || !exact { &post } else { expected }
        );
    }
}

#[test]
fn preexisting_rename_with_displaced_kernel_unlink_refuses_before_dispatch() {
    let mut sim = Sim::new();
    sim.seed_file("source", b"incoming data", 0o644);
    sim.seed_file("dest", b"displaced data", 0o640);
    let source = sim.p("source");
    let dest = sim.p("dest");
    let incoming = Sim::inode_of(&source);
    let displaced = Sim::inode_of(&dest);
    sim.recorded_move("source", "dest", RenameImage::Shim);
    let [image, _, rename, _, ..] = sim.events.as_mut_slice() else {
        panic!("missing rename capture rows");
    };
    let mut kernel_image = image.kind.clone();
    let CaptureEventKind::FilePreImage { source: origin, .. } = &mut kernel_image else {
        panic!("missing displaced image");
    };
    *origin = FilePreImageSource::Other;
    let CaptureEventKind::TreeOp(TreeOp::Rename { inode, .. }) = &mut rename.kind else {
        panic!("missing shim rename");
    };
    *inode = InodeRef::new(0, 0);

    let tail = sim.events.split_off(4);
    sim.emit(kernel_image);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        path: dest.clone(),
        inode: displaced,
        kind: FileKind::Regular,
        mode: 0o100640,
    }));
    for event in tail {
        sim.emit(event.kind);
    }
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
        from: source,
        to: dest,
        inode: incoming,
    }));

    let after_command = sim.snapshot();
    check_birth_request(&sim, None, &after_command, false);
    check_birth_requests_with_options(
        &sim,
        &[],
        &after_command,
        false,
        UndoOptions {
            allow_partial: true,
            ..UndoOptions::default()
        },
    );
}

#[test]
fn undo_chain_checks_the_generation_restored_by_the_newer_command() {
    for (atomic, count, drift) in [
        (false, 2, false),
        (true, 2, false),
        (true, 3, false),
        (false, 3, true),
    ] {
        let mut sim = Sim::new();
        if atomic {
            sim.seed_file("f", b"original", 0o640);
        }
        let before = sim.snapshot();
        if atomic {
            sim.recorded_write("temp", b"first");
            sim.recorded_move("temp", "f", RenameImage::Shim);
        } else {
            sim.recorded_write("f", b"first");
        }
        let mut splits = Vec::new();
        for index in 1..count {
            splits.push(sim.events.len());
            sim.recorded_image(&sim.p("f"), Clock::KernelMonotonic);
            std::fs::write(sim.p("f"), [index]).unwrap();
        }
        if drift {
            // Same bytes, different live object.
            sim.seed_file("outside", &[count - 1], 0o640);
            std::fs::rename(sim.p("outside"), sim.p("f")).unwrap();
        }
        check_birth_requests(&sim, &splits, &before, !drift);
    }
}

#[test]
fn reused_inode_restores_the_image_before_direct_birth_or_move() {
    for moved in [false, true] {
        for observed in [false, true] {
            let mut sim = Sim::new();
            sim.seed_file("f", b"original", 0o640);
            let before = sim.snapshot();
            let image = sim.recorded_image(&sim.p("f"), Clock::KernelMonotonic);
            if !observed {
                sim.events.pop();
            }
            std::fs::write(sim.p("f"), b"overwritten").unwrap();
            std::fs::remove_file(sim.p("f")).unwrap();
            if moved {
                sim.recorded_write("tmp", b"new generation");
                sim.recorded_move("tmp", "f", RenameImage::Shim);
            } else {
                sim.recorded_write("f", b"new generation");
            }
            // Simulate immediate inode reuse even on filesystems that do not do it here.
            let new = Sim::inode_of(&sim.p("f"));
            let CaptureEventKind::FilePreImage { inode, .. } = &mut sim.events[image].kind else {
                unreachable!();
            };
            *inode = new;
            check_birth_request(&sim, None, &before, observed);
        }
    }
}

#[test]
fn identical_birth_facts_fold_into_one_inverse() {
    let mut sim = Sim::new();
    let before = sim.snapshot();
    sim.recorded_write("f", b"new entry");
    sim.emit(sim.events.last().unwrap().kind.clone());
    check_birth_request(&sim, None, &before, true);
}

#[test]
fn cargo_transfer_uses_the_removed_source_parent_binding() {
    for (proof, reuse, split) in [
        ("complete", false, false),
        ("wrong-rmdir", false, false),
        ("missing-mkdir", false, false),
        ("complete", true, false),
        ("complete", false, true),
    ] {
        let mut sim = Sim::new();
        sim.seed_file("dest", b"original binary", 0o751);
        let before = sim.snapshot();
        sim.recorded_mkdir("tmp");
        sim.recorded_write("tmp/x", b"replacement binary");
        sim.recorded_move("tmp/x", "dest", RenameImage::Shim);
        let cut = sim.events.len();
        let source_parent = Sim::inode_of(&sim.p("tmp"));
        sim.rm_rf("tmp");
        match proof {
            "wrong-rmdir" => {
                let CaptureEventKind::TreeOp(TreeOp::Unlink { inode, .. }) =
                    &mut sim.events.last_mut().unwrap().kind
                else {
                    unreachable!()
                };
                *inode = InodeRef::new(inode.dev, inode.inode + 1);
            }
            "missing-mkdir" => sim.events.retain(|row| {
                !matches!(&row.kind, CaptureEventKind::EntryEvidence(Fact::Birth { obs })
                    if obs.op == Operation::Mkdir)
            }),
            _ => {}
        }
        if reuse {
            let first = sim.events.len();
            sim.recorded_mkdir("other");
            let recycled = Sim::inode_of(&sim.p("other"));
            for row in &mut sim.events[..first] {
                match &mut row.kind {
                    CaptureEventKind::TreeOp(
                        TreeOp::Create { inode, .. } | TreeOp::Unlink { inode, .. },
                    ) if *inode == source_parent => *inode = recycled,
                    CaptureEventKind::EntryEvidence(
                        Fact::Birth { obs } | Fact::Transfer { obs },
                    ) => {
                        for ep in [&mut obs.from, &mut obs.to].into_iter().flatten() {
                            if ep.parent == Some(id(source_parent)) {
                                ep.parent = Some(id(recycled));
                            }
                            if let State::Present(identity) = &mut ep.after
                                && identity.id == Some(id(source_parent))
                            {
                                identity.id = Some(id(recycled));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        check_birth_request(&sim, split.then_some(cut), &before, proof == "complete");
    }
}

#[test]
fn already_absent_birth_does_not_recreate_its_directory() {
    for (preexisting, transfer, need_source) in [
        (false, false, false),
        (false, true, false),
        (true, true, false),
        (false, true, true),
    ] {
        for allow_partial in [false, true] {
            let mut sim = Sim::new();
            sim.seed_file("dest", b"original binary", 0o751);
            if preexisting {
                sim.seed_dir("tmp", 0o700);
                let path = sim.p("tmp");
                // SAFETY: getegid takes no arguments and has no memory preconditions.
                let group = unsafe { libc::getegid() };
                std::os::unix::fs::chown(&path, None, Some(group)).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o2700)).unwrap();
                assert_ne!(std::fs::symlink_metadata(&path).unwrap().mode() & 0o2000, 0);
            }
            if need_source {
                sim.seed_file("outside", b"still owed", 0o600);
            }
            let mut expected = sim.snapshot();
            expected.remove(Path::new("tmp"));
            if !preexisting {
                sim.recorded_mkdir("tmp");
            }
            sim.recorded_write("tmp/source", b"replacement binary");
            if transfer {
                sim.recorded_move("tmp/source", "dest", RenameImage::Shim);
            }
            if need_source {
                sim.mv("outside", "tmp/outside");
            }
            std::fs::remove_dir_all(sim.p("tmp")).unwrap();
            let post = sim.snapshot();
            for dry_run in [true, false] {
                let reports = run_undo_request(
                    [(command_record(), sim.events.clone())],
                    &sim.store,
                    &sim.blobs,
                    &LiveStateProbe::new(),
                    |_| FileExecutor::new(&sim.blobs),
                    &UndoOptions {
                        dry_run,
                        allow_partial,
                        ..UndoOptions::default()
                    },
                );
                assert_eq!(
                    reports.iter().all(crate::ExecutionReport::fully_applied),
                    !need_source,
                    "{reports:#?}"
                );
                let records = reports.iter().flat_map(|report| &report.records);
                assert!(
                    records.clone().all(|record| {
                        !matches!(
                            record.op,
                            crate::InverseOp::EnsureDir { .. }
                                | crate::InverseOp::RecreatePath {
                                    kind: FileKind::Directory,
                                    ..
                                }
                        ) || record.outcome_kind == OutcomeKind::Skipped
                    }),
                    "{reports:#?}"
                );
                let notes: Vec<_> = reports
                    .iter()
                    .flat_map(|report| &report.plan_summary.notes)
                    .collect();
                assert_eq!(
                    notes.len(),
                    usize::from(!preexisting && !need_source),
                    "{reports:#?}"
                );
                if let Some(note) = notes.first() {
                    assert!(note.ends_with("tmp was already absent"), "{note}");
                }
                assert_eq!(
                    &sim.snapshot(),
                    if dry_run || need_source {
                        &post
                    } else {
                        &expected
                    }
                );
            }
        }
    }
}

#[test]
fn staged_replace_restores_the_earliest_timed_destination_image() {
    let mut sim = Sim::new();
    sim.seed_file("dest", b"original", 0o640);
    let before = sim.snapshot();
    let dest = sim.p("dest");
    sim.recorded_image(&dest, Clock::KernelMonotonic);
    std::fs::write(dest, b"intermediate").unwrap();
    sim.recorded_write("scratch", b"final");
    sim.recorded_move("scratch", "dest", RenameImage::Shim);
    check_birth_request(&sim, None, &before, true);
}

#[test]
fn staged_replace_keeps_the_image_before_proved_destination_recreations() {
    for have_unlink_image in [true, false] {
        let mut sim = Sim::new();
        sim.seed_file("dest", b"original", 0o640);
        let before = sim.snapshot();
        let dest = sim.p("dest");
        let mut held = Vec::new();
        for bytes in [b"first".as_slice(), b"second"] {
            held.push(std::fs::File::open(&dest).unwrap());
            let image = sim.recorded_image(&dest, Clock::KernelMonotonic);
            let stamp = sim.events[image].ts;
            sim.rm_uncaptured("dest");
            sim.events.last_mut().unwrap().ts = stamp;
            sim.recorded_write("dest", bytes);
        }
        if !have_unlink_image {
            sim.events.remove(1);
        }
        sim.recorded_image(&dest, Clock::KernelMonotonic);
        std::fs::write(dest, b"intermediate").unwrap();
        sim.recorded_write("scratch", b"final");
        sim.recorded_move("scratch", "dest", RenameImage::Shim);
        check_birth_request(&sim, None, &before, have_unlink_image);
    }
}

#[test]
fn staged_replacement_chain_binds_each_use_of_the_same_source_name() {
    for complete in [true, false] {
        let mut sim = Sim::new();
        sim.seed_file("dest", b"original", 0o640);
        let before = sim.snapshot();
        let held = std::fs::File::open(sim.p("dest")).unwrap();
        sim.recorded_write("scratch", b"first");
        sim.recorded_move("scratch", "dest", RenameImage::Shim);
        let second = sim.events.len();
        sim.recorded_write("scratch", b"second");
        sim.recorded_move("scratch", "dest", RenameImage::Shim);
        if complete {
            // Linux can reuse the displaced inode number after the first
            // replacement removed its only name.
            let fixture_meta = held.metadata().unwrap();
            let recycled = InodeRef::new(fixture_meta.dev(), fixture_meta.ino());
            let current = Sim::inode_of(&sim.p("dest"));
            for row in &mut sim.events[..second] {
                // Keep the probed final inode real while modeling reuse.
                if let CaptureEventKind::FilePreImage { inode, .. } = &mut row.kind
                    && *inode == recycled
                {
                    *inode = current;
                }
                if let CaptureEventKind::EntryEvidence(Fact::Transfer { obs }) = &mut row.kind
                    && let State::Present(identity) = &mut obs.to.as_mut().unwrap().before
                    && identity.id == Some(id(recycled))
                {
                    identity.id = Some(id(current));
                }
            }
        } else {
            sim.events.pop();
        }
        check_birth_request(&sim, None, &before, complete);
    }
}

#[test]
fn staged_replacement_chain_reuses_only_displaced_incoming_inodes() {
    for (order, ordered) in [
        ([0, 1], true),
        ([1, 0], true),
        ([0, 1], false),
        ([1, 0], false),
    ] {
        let mut sim = Sim::new();
        sim.seed_file("data", b"original", 0o640);
        let before = sim.snapshot();
        let mut held = vec![std::fs::File::open(sim.p("data")).unwrap()];
        let mut incoming = Vec::new();
        for index in 0..5 {
            let temp = format!(".t{index}");
            sim.recorded_write(&temp, temp.as_bytes());
            held.push(std::fs::File::open(sim.p(&temp)).unwrap());
            incoming.push(Sim::inode_of(&sim.p(&temp)));
            sim.recorded_move(&temp, "data", RenameImage::Shim);
        }
        sim.recorded_image(&sim.p("data"), Clock::KernelMonotonic);
        std::fs::write(sim.p("data"), b"later write").unwrap();

        // Reconstruct the recorded numbers without depending on the host's
        // allocator. Both earlier incoming files had one name at displacement.
        let reuse = BTreeMap::from([
            (incoming[order[0]], incoming[3]),
            (incoming[order[1]], incoming[4]),
        ]);
        for row in &mut sim.events {
            match &mut row.kind {
                CaptureEventKind::FilePreImage { inode, .. }
                | CaptureEventKind::RenameOutcome { source: inode, .. }
                | CaptureEventKind::TreeOp(
                    TreeOp::Create { inode, .. } | TreeOp::Rename { inode, .. },
                ) => {
                    if let Some(new) = reuse.get(inode) {
                        *inode = *new;
                    }
                }
                CaptureEventKind::EntryEvidence(Fact::Birth { obs } | Fact::Transfer { obs }) => {
                    if !ordered
                        && obs.op == Operation::Create
                        && obs.to.as_ref().is_some_and(|ep| ep.path.0.ends_with(".t3"))
                    {
                        obs.begin_ns = Some(1);
                        obs.end_ns = Some(2);
                    }
                    for endpoint in [&mut obs.from, &mut obs.to].into_iter().flatten() {
                        for state in [&mut endpoint.before, &mut endpoint.after] {
                            if let State::Present(identity) = state
                                && let Some(old) = identity.id
                                && let Some(new) = reuse.get(&InodeRef::new(old.dev, old.inode))
                            {
                                identity.id = Some(id(*new));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        check_birth_request(&sim, None, &before, ordered);
    }
}

#[test]
fn cargo_relinks_a_build_output_before_the_staged_install() {
    for survivor_outside in [false, true] {
        let mut sim = Sim::new();
        sim.seed_dir("bin", 0o755);
        sim.seed_dir("target", 0o755);
        sim.seed_dir("target/deps", 0o755);
        sim.seed_file("bin/program", b"installed v1", 0o751);
        sim.seed_file("target/program", b"built v1", 0o751);
        let output = sim.p("target/program");
        let outside = tempfile::tempdir().unwrap();
        let survivor = if survivor_outside {
            outside.path().join("old-program")
        } else {
            sim.p("target/deps/old-program")
        };
        std::fs::hard_link(&output, &survivor).unwrap();
        let before = sim.snapshot();
        let old = Sim::inode_of(&survivor);
        sim.recorded_image(&output, Clock::KernelMonotonic);
        let Some(CaptureEventKind::FilePreImageObservation { observed, .. }) =
            sim.events.last_mut().map(|row| &mut row.kind)
        else {
            unreachable!()
        };
        observed.links = 2;
        sim.rm_uncaptured("target/program");
        sim.recorded_write("target/deps/new-program", b"built v2");
        let new = sim.p("target/deps/new-program");
        std::fs::hard_link(&new, &output).unwrap();
        sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
            inode: Sim::inode_of(&new),
            path: output.clone(),
            kind: FileKind::Regular,
            mode: 0o644,
        }));
        sim.recorded_mkdir("bin/stage");
        sim.recorded_write("bin/stage/program", b"installed v2");
        sim.recorded_move("bin/stage/program", "bin/program", RenameImage::Shim);
        sim.rm_rf("bin/stage");
        check_birth_request(&sim, None, &before, true);
        // The unlink captured the old bytes and link count, but no name for
        // the surviving inode. Trunk restores the output as a separate file.
        assert_eq!(Sim::inode_of(&survivor), old);
        assert_eq!(std::fs::read(survivor).unwrap(), b"built v1");
    }
}

#[test]
fn partial_capture_gap_leaves_an_unbound_removed_alias_alone() {
    for later_directory in [false, true] {
        let mut sim = Sim::new();
        sim.seed_dir("tmp", 0o755);
        sim.seed_file("dest", b"linked data", 0o640);
        let path = sim.p("tmp/alias");
        std::fs::hard_link(sim.p("dest"), &path).unwrap();
        sim.recorded_image(&path, Clock::KernelMonotonic);
        let CaptureEventKind::FilePreImageObservation { observed, .. } =
            &mut sim.events.last_mut().unwrap().kind
        else {
            unreachable!()
        };
        observed.links = 2;
        sim.rm_uncaptured("tmp/alias");
        std::fs::remove_dir(sim.p("tmp")).unwrap();
        if later_directory {
            sim.seed_dir("tmp", 0o711);
        }
        sim.emit(CaptureEventKind::CaptureRefused {
            class: crate::COMMAND_CAPTURE_GAP.into(),
            path: sim.root.path().to_owned(),
            detail: "rmdir arrived after command close".into(),
        });
        let before = sim.snapshot();
        check_birth_requests_with_options(
            &sim,
            &[],
            &before,
            false,
            UndoOptions {
                allow_partial: true,
                ..UndoOptions::default()
            },
        );
    }
}

#[test]
fn refused_staged_sibling_does_not_unlink_alias_of_unrestored_destination() {
    for remake_directory in [false, true] {
        let mut sim = Sim::new();
        sim.seed_dir("g", 0o755);
        sim.seed_file("first", b"original 1", 0o640);
        sim.seed_file("second", b"original 2", 0o641);
        sim.recorded_mkdir("g/tmp");
        sim.recorded_mkdir("g/tmp/a");
        sim.recorded_write("g/tmp/a/x", b"first transfer");
        std::fs::hard_link(sim.p("g/tmp/a/x"), sim.p("g/alias")).unwrap();
        journal_diff(&mut sim, "g/alias", FileKind::Regular);
        sim.recorded_move("g/tmp/a/x", "first", RenameImage::Shim);
        sim.recorded_write("g/tmp/y", b"second transfer");
        sim.events.pop(); // The second transfer lacks a file birth receipt.
        sim.recorded_move("g/tmp/y", "second", RenameImage::Shim);
        sim.rm_rf("g/tmp");
        if remake_directory {
            sim.recorded_mkdir("g/tmp");
        } else {
            sim.recorded_write("g/tmp", b"later entry");
        }
        let reports = run_undo_request(
            [(command_record(), sim.events.clone())],
            &sim.store,
            &sim.blobs,
            &LiveStateProbe::new(),
            |_| FileExecutor::new(&sim.blobs),
            &UndoOptions {
                allow_partial: true,
                ..UndoOptions::default()
            },
        );
        assert!(reports.iter().any(|report| !report.fully_applied()));
        assert_eq!(std::fs::read(sim.p("second")).unwrap(), b"second transfer");
        if sim.p("g/alias").exists() {
            assert_eq!(
                Sim::inode_of(&sim.p("g/alias")),
                Sim::inode_of(&sim.p("first"))
            );
        } else {
            assert_eq!(std::fs::read(sim.p("first")).unwrap(), b"original 1");
        }
    }
}

#[test]
fn staged_directory_replaced_by_a_proved_file_restores_the_whole_selection() {
    let mut sim = Sim::new();
    sim.seed_dir("g", 0o755);
    sim.seed_file("dest", b"original", 0o640);
    let before = sim.snapshot();
    sim.recorded_mkdir("g/tmp");
    sim.recorded_mkdir("g/tmp/a");
    sim.recorded_write("g/tmp/a/x", b"first transfer");
    std::fs::hard_link(sim.p("g/tmp/a/x"), sim.p("g/alias")).unwrap();
    journal_diff(&mut sim, "g/alias", FileKind::Regular);
    sim.recorded_move("g/tmp/a/x", "dest", RenameImage::Shim);
    sim.rm_rf("g/tmp");
    sim.recorded_write("g/tmp", b"later entry");
    check_birth_request(&sim, None, &before, true);
}

#[test]
fn staged_transfer_family_restores_each_selected_command_range() {
    let cases = [
        (1, 1, "same", "none", false),
        (2, 1, "same", "outside", false),
        (3, 3, "same", "none", false),
        (2, 1, "next", "none", false),
        (2, 2, "next", "outside", false),
        (3, 3, "next", "none", true),
        (1, 1, "next", "outside", true),
        (3, 3, "later", "outside", false),
        (3, 2, "later", "none", true),
        (2, 2, "never", "inside", false),
    ];
    for (files, depth, removal, alias, remake) in cases {
        for allow_partial in [false, true] {
            let mut sim = Sim::new();
            sim.seed_dir("g", 0o755);
            sim.seed_dir("out", 0o750);
            for index in 0..files {
                if index % 2 == 0 {
                    sim.seed_file(&format!("out/dest-{index}"), b"original", 0o640);
                }
            }
            let before = sim.snapshot();
            let dirs = &['p', 'q', 'r'][..depth];
            let mut paths = Vec::new();
            let mut path = "g".to_owned();
            for dir in dirs {
                path.push('/');
                path.push(*dir);
                sim.recorded_mkdir(&path);
                paths.push(path.clone());
            }
            for index in 0..files {
                let dir = &paths[index % depth];
                let src = format!("{dir}/file-{index}");
                sim.recorded_write(&src, &[index as u8]);
                if index == 0 && alias != "none" {
                    let target = if alias == "inside" {
                        "g/p/alias"
                    } else {
                        "g/alias"
                    };
                    std::fs::hard_link(sim.p(&src), sim.p(target)).unwrap();
                    journal_diff(&mut sim, target, FileKind::Regular);
                }
                sim.recorded_move(&src, &format!("out/dest-{index}"), RenameImage::Shim);
            }
            let mut splits = Vec::new();
            if matches!(removal, "next" | "later") {
                splits.push(sim.events.len());
            }
            if removal == "later" {
                sim.recorded_write("unrelated", b"newer command");
                splits.push(sim.events.len());
            }
            if removal != "never" {
                let held = remake.then(|| std::fs::File::open(sim.p("g/p")).unwrap());
                sim.rm_rf("g/p");
                if remake {
                    sim.recorded_mkdir("g/p");
                }
                drop(held);
            }
            check_birth_requests_with_options(
                &sim,
                &splits,
                &before,
                true,
                UndoOptions {
                    allow_partial,
                    ..UndoOptions::default()
                },
            );
        }
    }
}

#[test]
fn split_rmdir_requires_the_transfer_that_used_the_directory() {
    let mut sim = Sim::new();
    sim.seed_file("original", b"existing entry", 0o640);
    sim.recorded_write("tmp", b"new entry");
    sim.recorded_move("tmp", "first", RenameImage::Shim);
    sim.recorded_mkdir("tmp");
    sim.recorded_move("original", "tmp/x", RenameImage::Shim);
    sim.recorded_move("tmp/x", "second", RenameImage::Shim);
    sim.rm_rf("tmp");
    let (removal, preceding) = sim.events.split_last().unwrap();
    assert!(!crate::birth::proves_removed_transfer_parent(
        preceding,
        removal,
        &LiveStateProbe::new(),
    ));
}

#[test]
fn temporary_transfer_undo_preserves_drift_and_path_selections() {
    for case in [
        "single-dir",
        "single-file",
        "single-renamed",
        "single-replaced",
        "single-linked",
        "split-dir",
        "split-file",
        "split-renamed",
        "split-replaced",
        "extra",
        "three",
        "intervening",
        "filter-all",
        "filter-dest",
        "filter-tmp",
    ] {
        let mut sim = Sim::new();
        sim.seed_dir("g", 0o755);
        sim.seed_file("dest", b"old", 0o751);
        let before = sim.snapshot();
        let mut cuts = Vec::new();
        if case == "three" {
            sim.recorded_write("first", b"1");
            cuts.push(sim.events.len());
        }
        sim.recorded_mkdir("g/tmp");
        sim.recorded_write("g/tmp/x", b"new");
        sim.recorded_move("g/tmp/x", "dest", RenameImage::Shim);
        if !case.starts_with("single") {
            cuts.push(sim.events.len());
        }
        if case == "intervening" {
            sim.recorded_write("middle", b"2");
            cuts.push(sim.events.len());
        }
        sim.rm_rf("g/tmp");
        if case == "extra" {
            sim.recorded_write("extra", b"3");
        }
        match case.rsplit('-').next().unwrap() {
            "dir" => sim.seed_dir("g/tmp", 0o711),
            "file" => sim.seed_file("g/tmp", b"drift", 0o600),
            "renamed" | "replaced" => {
                std::fs::rename(sim.p("g"), sim.p("moved")).unwrap();
                if case.ends_with("replaced") {
                    sim.seed_dir("g", 0o755);
                }
            }
            "linked" => std::fs::hard_link(sim.p("dest"), sim.p("keep")).unwrap(),
            _ => {}
        }
        let filter = match case {
            "filter-all" => Some("**"),
            "filter-dest" => Some("**/dest"),
            "filter-tmp" => Some("**/tmp"),
            _ => None,
        };
        let mut expected = sim.snapshot();
        if case != "filter-tmp" {
            expected.insert(PathBuf::from("dest"), before[Path::new("dest")].clone());
        }
        for name in ["extra", "middle", "first"] {
            expected.remove(Path::new(name));
        }
        check_birth_requests_with_options(
            &sim,
            &cuts,
            &expected,
            !matches!(case, "split-dir" | "split-file" | "split-renamed"),
            UndoOptions {
                paths_filter: filter
                    .and_then(|glob| crate::compile_paths_filter(&[glob.to_owned()]).unwrap()),
                ..UndoOptions::default()
            },
        );
    }
}

#[test]
fn split_transfer_partial_does_not_recreate_a_dependent_directory() {
    for case in [
        "normal",
        "destination-drift",
        "source-alias",
        "missing-file-birth",
        "late-mkdir-evidence",
    ] {
        let mut sim = Sim::new();
        sim.seed_dir("g", 0o755);
        sim.seed_file("dest", b"original", 0o751);
        let before = sim.snapshot();
        sim.recorded_mkdir("g/tmp");
        sim.recorded_write("g/tmp/x", b"replacement");
        if case == "source-alias" {
            std::fs::hard_link(sim.p("g/tmp/x"), sim.p("keep")).unwrap();
        }
        if case == "missing-file-birth" {
            sim.events.pop();
        }
        if case == "late-mkdir-evidence" {
            let Some(CaptureEventKind::EntryEvidence(Fact::Birth { obs: file })) =
                sim.events.last().map(|event| &event.kind)
            else {
                unreachable!();
            };
            let late = file.end_ns.map(|time| time + 1);
            let Some(CaptureEventKind::EntryEvidence(Fact::Birth { obs: mkdir })) =
                sim.events.get_mut(1).map(|event| &mut event.kind)
            else {
                unreachable!();
            };
            mkdir.begin_ns = late;
            mkdir.end_ns = late;
        }
        sim.recorded_move("g/tmp/x", "dest", RenameImage::Shim);
        let cut = sim.events.len();
        sim.rm_rf("g/tmp");
        if case == "destination-drift" {
            sim.seed_file("outside", b"drift", 0o600);
            std::fs::rename(sim.p("outside"), sim.p("dest")).unwrap();
        }
        check_birth_requests_with_options(
            &sim,
            &[cut],
            &before,
            case == "normal",
            UndoOptions {
                allow_partial: true,
                ..UndoOptions::default()
            },
        );
    }
}

#[test]
fn removed_temporary_transfer_with_a_removed_destination_stays_transient() {
    let mut sim = Sim::new();
    sim.seed_dir("wheel-cache", 0o755);
    let before = sim.snapshot();
    sim.recorded_mkdir("wheel-cache/temp");
    sim.recorded_write("wheel-cache/temp/wheel", b"new wheel");
    sim.recorded_move(
        "wheel-cache/temp/wheel",
        "wheel-cache/wheel",
        RenameImage::Shim,
    );
    sim.rm_rf("wheel-cache/temp");
    sim.rm_rf("wheel-cache/wheel");
    check_birth_request(&sim, None, &before, true);
}

#[test]
fn conflicting_births_refuse_before_unlinking() {
    for conflict in ["object", "parent", "invalid", "unmatched"] {
        let mut sim = Sim::new();
        let before = sim.snapshot();
        sim.recorded_write("f", b"new entry");
        let mut other = sim.events.last().unwrap().kind.clone();
        let CaptureEventKind::EntryEvidence(Fact::Birth { obs }) = &mut other else {
            unreachable!();
        };
        let entry = obs.to.as_mut().unwrap();
        match conflict {
            "object" | "unmatched" => {
                obs.begin_ns = obs.begin_ns.map(|time| time + 100);
                obs.end_ns = obs.end_ns.map(|time| time + 100);
                obs.serial += 1;
                entry.after = regular(InodeRef::new(2, 10));
            }
            "parent" => entry.parent = Some(id(InodeRef::new(2, 10))),
            "invalid" => entry.before = State::Unknown,
            _ => unreachable!(),
        }
        if conflict == "unmatched" {
            sim.events.pop();
        }
        sim.emit(other);
        check_birth_request(&sim, None, &before, false);
    }
}

#[test]
fn create_remove_create_resolves_each_lifetime_in_order() {
    for missing_removal in [false, true] {
        for same_inode in [false, true] {
            let mut sim = Sim::new();
            let before = sim.snapshot();
            let path = sim.p("f");
            sim.recorded_write("f", b"first lifetime");
            let held = std::fs::File::open(&path).unwrap();
            let image = sim.recorded_image(&path, Clock::KernelMonotonic);
            sim.rm_uncaptured("f");
            let removal = sim.events.len() - 1;
            if missing_removal {
                sim.events.pop();
            } else {
                sim.events[removal].ts = sim.events[image].ts;
            }
            let second_start = sim.events.len();
            sim.recorded_write("f", b"second lifetime");
            drop(held);
            if same_inode {
                let reused = Sim::inode_of(&path);
                for row in &mut sim.events[..second_start] {
                    match &mut row.kind {
                        CaptureEventKind::TreeOp(
                            TreeOp::Create { inode, .. } | TreeOp::Unlink { inode, .. },
                        )
                        | CaptureEventKind::FilePreImage { inode, .. } => *inode = reused,
                        CaptureEventKind::EntryEvidence(Fact::Birth { obs }) => {
                            obs.to.as_mut().unwrap().after = regular(reused);
                        }
                        _ => {}
                    }
                }
            }
            check_birth_request(&sim, None, &before, !missing_removal);
        }
    }
}

#[test]
fn recycled_parent_inode_keeps_separate_cache_paths() {
    let mut sim = Sim::new();
    let before = sim.snapshot();
    let mut recycled = None;
    let mut recycled_file = None;
    for name in ["tmp1", "tmp2"] {
        let dir = sim.p(name);
        sim.recorded_mkdir(name);
        let mut parent = Sim::inode_of(&dir);
        if let Some(reused) = recycled {
            parent = reused;
            let start = sim.events.len() - 2;
            for row in &mut sim.events[start..] {
                match &mut row.kind {
                    CaptureEventKind::EntryEvidence(Fact::Birth { obs }) => {
                        let State::Present(entry) = &mut obs.to.as_mut().unwrap().after else {
                            unreachable!()
                        };
                        entry.id = Some(id(reused));
                    }
                    CaptureEventKind::TreeOp(TreeOp::Create { inode, .. }) => *inode = reused,
                    _ => unreachable!(),
                }
            }
        }
        let file = format!("{name}/package.json");
        sim.recorded_write(&file, b"cache");
        let object = *recycled_file.get_or_insert_with(|| Sim::inode_of(&sim.p(&file)));
        let first = sim.events.len() - 2;
        let image = sim.recorded_image(&sim.p(&file), Clock::KernelMonotonic);
        sim.rm_uncaptured(&file);
        for row in &mut sim.events[first..] {
            match &mut row.kind {
                CaptureEventKind::EntryEvidence(Fact::Birth { obs }) => {
                    let at = obs.to.as_mut().unwrap();
                    at.parent = Some(id(parent));
                    at.after = regular(object);
                }
                CaptureEventKind::TreeOp(
                    TreeOp::Create { inode, .. } | TreeOp::Unlink { inode, .. },
                )
                | CaptureEventKind::FilePreImage { inode, .. } => *inode = object,
                _ => {}
            }
        }
        sim.events.last_mut().unwrap().ts = sim.events[image].ts;
        std::fs::remove_dir(&dir).unwrap();
        sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
            path: dir,
            inode: parent,
            kind: FileKind::Directory,
            mode: 0o40700,
        }));
        recycled = Some(parent);
    }
    sim.recorded_write("installed", b"new install");
    check_birth_request(&sim, None, &before, true);
}

#[test]
fn dyld_replacement_chain_preserves_the_first_image() {
    for (wrong_binding, earlier_image) in [(false, false), (true, false), (false, true)] {
        let mut sim = Sim::new();
        sim.seed_dir("d", 0o755);
        sim.seed_file("d/main", b"original", 0o640);
        let before = sim.snapshot();
        let earlier =
            earlier_image.then(|| sim.recorded_image(&sim.p("d/main"), Clock::HostMonotonic));
        // Keep each generation alive so the fixture exercises distinct
        // inodes even on a filesystem that immediately reuses the number.
        let mut held = vec![std::fs::File::open(sim.p("d/main")).unwrap()];
        for (index, name) in ["d/temp1", "d/temp2"].into_iter().enumerate() {
            let first = sim.events.len();
            sim.recorded_write(name, name.as_bytes());
            held.push(std::fs::File::open(sim.p(name)).unwrap());
            sim.recorded_image(&sim.p(name), Clock::HostMonotonic);
            sim.recorded_move(name, "d/main", RenameImage::Shim);
            if index == 0
                && let Some(earlier) = earlier
            {
                let new = Sim::inode_of(&sim.p("d/main"));
                let CaptureEventKind::FilePreImage { inode, .. } = &mut sim.events[earlier].kind
                else {
                    unreachable!();
                };
                *inode = new;
            }
            for row in &mut sim.events[first..] {
                if let CaptureEventKind::EntryEvidence(
                    Fact::Birth { obs } | Fact::Transfer { obs },
                ) = &mut row.kind
                {
                    obs.tier = Tier::Dyld;
                    obs.clock = Clock::HostMonotonic;
                    obs.instance = index as u64 + 1;
                    if wrong_binding && index == 1 && obs.op == Operation::Rename {
                        obs.to.as_mut().unwrap().before = regular(InodeRef::new(2, 1));
                    }
                }
                if let CaptureEventKind::FilePreImageObservation { observed, .. } = &mut row.kind {
                    observed.clock = Clock::HostMonotonic;
                }
            }
            if index == 0 {
                journal_diff(&mut sim, "d", FileKind::Directory);
                let duplicate = sim.events[first..]
                    .iter()
                    .find(|row| matches!(row.kind, CaptureEventKind::TreeOp(TreeOp::Rename { .. })))
                    .unwrap()
                    .kind
                    .clone();
                sim.emit(duplicate);
                sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
                    path: sim.p("d/main"),
                    inode: InodeRef::new(0, 0),
                    kind: FileKind::Regular,
                    mode: 0o100644,
                }));
                let create = sim.events[first..].iter().find(|row| matches!(&row.kind, CaptureEventKind::TreeOp(TreeOp::Create { path, .. }) if *path == sim.p(name))).unwrap().kind.clone();
                sim.emit(create);
            }
        }
        journal_diff(&mut sim, "d", FileKind::Directory);
        sim.recorded_write("d/output", b"created");
        sim.recorded_image(&sim.p("d/output"), Clock::KernelMonotonic);
        check_birth_request(&sim, None, &before, !wrong_binding && !earlier_image);
    }
}

#[test]
fn surviving_kernel_birth_preserves_a_preexisting_destination() {
    for (existing, hash_matches) in [(false, true), (true, true), (true, false)] {
        let mut sim = Sim::new();
        sim.seed_dir("d", 0o755);
        if existing {
            sim.seed_file("d/destination", b"original", 0o640);
        }
        let before = sim.snapshot();
        sim.recorded_write("d/source", b"incoming");
        sim.recorded_move("d/source", "d/destination", RenameImage::Helper);
        let mut bounds = Vec::new();
        for event in &mut sim.events {
            match &mut event.kind {
                CaptureEventKind::EntryEvidence(Fact::Birth { obs }) => obs.tier = Tier::Lsm,
                CaptureEventKind::EntryEvidence(Fact::Transfer { obs }) => {
                    obs.tier = Tier::Lsm;
                    let src = obs.from.as_ref().unwrap();
                    let dst = obs.to.as_ref().unwrap();
                    let hash = if existing {
                        Some(
                            *blake3::hash(if hash_matches {
                                b"original"
                            } else {
                                b"bad hash"
                            })
                            .as_bytes(),
                        )
                    } else {
                        None
                    };
                    for (ep, start, hash) in [(src, State::Absent, None), (dst, dst.before, hash)] {
                        for (phase, state, hash) in [
                            (BoundaryPhase::Start, start, hash),
                            (BoundaryPhase::End, ep.after, None),
                        ] {
                            bounds.push(Fact::Boundary {
                                path: ep.path.clone(),
                                parent: ep.parent,
                                phase,
                                state,
                                complete: true,
                                hash,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        for fact in bounds {
            sim.emit(CaptureEventKind::EntryEvidence(fact));
        }
        check_birth_request(&sim, None, &before, hash_matches);
    }
}

#[test]
fn r2_diff_child_and_aliases_refuse_without_a_birth() {
    for spelling in ["parent", "alias", "PARENT"] {
        for split in [false, true] {
            let mut sim = Sim::new();
            sim.seed_dir("parent/d", 0o755);
            sim.seed_file("parent/d/f", b"precious", 0o644);
            std::os::unix::fs::symlink("parent", sim.p("alias")).unwrap();
            if spelling == "PARENT" && !sim.p(spelling).exists() {
                continue;
            }
            let before = sim.snapshot();
            sim.mv_walk_skipping(
                &format!("{spelling}/d"),
                &format!("{spelling}/e"),
                Some(&format!("{spelling}/d/f")),
            );
            let cut = sim.events.len();
            journal_diff(&mut sim, "parent/e/f", FileKind::Regular);
            sim.mv(&format!("{spelling}/e/f"), "out");
            check_birth_request(&sim, split.then_some(cut), &before, false);
        }
    }
}

#[test]
fn r2_birth_keeps_the_original_image() {
    for exact in [false, true] {
        for split in [false, true] {
            let mut sim = Sim::new();
            sim.seed_dir("d/one", 0o755);
            sim.seed_file("d/one/f", b"original", 0o640);
            let before = sim.snapshot();
            sim.mv_walk_skipping("d", "e", Some("d/one/f"));
            let cut = sim.events.len();
            journal_diff(&mut sim, "e/one", FileKind::Directory);
            journal_diff(&mut sim, "e/one/f", FileKind::Regular);
            sim.recorded_write("e/one/t", b"scratch");
            sim.recorded_move("e/one/t", "e/one/f", RenameImage::Shim);
            if !exact {
                sim.events
                    .retain(|event| !matches!(event.kind, CaptureEventKind::EntryEvidence(_)));
            }
            check_birth_request(&sim, split.then_some(cut), &before, exact);
        }
    }
}

#[test]
fn r2_atomic_releases_only_the_proved_intermediate_image() {
    for capture in [RenameImage::Shim, RenameImage::Helper] {
        for exact in [false, true] {
            let mut sim = Sim::new();
            let before = sim.snapshot();
            sim.recorded_mkdir("d");
            sim.recorded_write("d/f", b"first");
            sim.recorded_write("d/t", b"second");
            sim.recorded_move("d/t", "d/f", capture);
            let cut = sim.events.len();
            sim.write("unrelated", b"x");
            if !exact {
                sim.events
                    .retain(|event| !matches!(event.kind, CaptureEventKind::EntryEvidence(_)));
            }
            let cut = if exact { cut } else { sim.events.len() - 1 };
            check_birth_request(&sim, Some(cut), &before, exact);
        }
    }
}

#[test]
fn real_child_birth_survives_ancestor_rename_in_either_command() {
    for exact in [false, true] {
        for split in [false, true] {
            let mut sim = Sim::new();
            sim.seed_dir("d", 0o755);
            let before = sim.snapshot();
            sim.mv("d", "e");
            let cut = sim.events.len();
            sim.recorded_write("e/f", b"scratch");
            sim.recorded_move("e/f", "out", RenameImage::Shim);
            if !exact {
                sim.events
                    .retain(|event| !matches!(event.kind, CaptureEventKind::EntryEvidence(_)));
            }
            check_birth_request(&sim, split.then_some(cut), &before, exact);
        }
    }
}

#[test]
fn birth_follows_the_parent_through_an_alternate_spelling() {
    for spelling in ["alias", "PARENT"] {
        for exact in [true, false] {
            let mut sim = Sim::new();
            sim.seed_dir("parent/d", 0o755);
            std::os::unix::fs::symlink("parent", sim.p("alias")).unwrap();
            if spelling == "PARENT" && !sim.p(spelling).exists() {
                continue;
            }
            let before = sim.snapshot();
            sim.mv(&format!("{spelling}/d"), &format!("{spelling}/e"));
            let split = sim.events.len();
            sim.recorded_write("parent/e/f", b"scratch");
            sim.recorded_move(&format!("{spelling}/e/f"), "out", RenameImage::Shim);
            if !exact {
                sim.events
                    .retain(|event| !matches!(event.kind, CaptureEventKind::EntryEvidence(_)));
            }
            check_birth_request(&sim, Some(split), &before, exact);
        }
    }
}

#[test]
fn real_nested_birth_releases_the_intermediate_bytes() {
    for exact in [true, false] {
        let mut sim = Sim::new();
        sim.seed_dir("d", 0o755);
        let before = sim.snapshot();
        sim.mv("d", "e");
        sim.recorded_mkdir("e/sub");
        sim.recorded_write("e/sub/f", b"first");
        sim.recorded_write("e/sub/temp", b"second");
        sim.recorded_move("e/sub/temp", "e/sub/f", RenameImage::Shim);
        if !exact {
            sim.events
                .retain(|event| !matches!(event.kind, CaptureEventKind::EntryEvidence(_)));
        }
        check_birth_request(&sim, None, &before, exact);
    }
}

// The review's original journals predate creation records. Preserve the
// archived inputs so a resolver change cannot turn refusal into deletion.
#[test]
fn archived_nested_directory_refuses_without_creation_facts() {
    for split in [false, true] {
        let mut sim = Sim::new();
        sim.seed_file("f", b"bytes", 0o644);
        let before = sim.snapshot();
        sim.mkdir("a");
        sim.mkdir("a/b");
        sim.mv("f", "a/b/f");
        sim.rm_rf("a/b");
        let cut = sim.events.len();
        if split {
            sim.write("newer", b"unrelated");
        }
        check_birth_request(&sim, split.then_some(cut), &before, false);
    }
}

#[test]
fn archived_pip_reinstall_refuses_without_creation_facts() {
    let mut sim = Sim::new();
    sim.seed_dir("site/__pycache__", 0o755);
    sim.seed_file("site/__pycache__/module.pyc", b"old cache", 0o644);
    sim.seed_dir("site/v1.dist-info", 0o755);
    sim.seed_file("site/v1.dist-info/INSTALLER", b"old installer", 0o644);
    let before = sim.snapshot();
    sim.mv("site", "old-site");
    sim.mkdir("site");
    sim.mkdir("site/__pycache__");
    sim.write("site/__pycache__/module.pyc.tmp", b"new cache");
    sim.mv(
        "site/__pycache__/module.pyc.tmp",
        "site/__pycache__/module.pyc",
    );
    sim.mkdir("site/v2.dist-info");
    sim.write("site/v2.dist-info/INSTALLER.tmp", b"new installer");
    sim.mv(
        "site/v2.dist-info/INSTALLER.tmp",
        "site/v2.dist-info/INSTALLER",
    );
    sim.write("site/v2.dist-info/RECORD", b"wheel record");
    sim.write("site/v2.dist-info/RECORD.tmp", b"final record");
    let from = sim.p("site/v2.dist-info/RECORD.tmp");
    let to = sim.p("site/v2.dist-info/RECORD");
    let inode = Sim::inode_of(&from);
    sim.pre_image(&to, FilePreImageSource::ShimPreMutation);
    let stamp = sim.events.last().unwrap().ts;
    std::fs::rename(&from, &to).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode }));
    sim.events.last_mut().unwrap().ts = stamp;
    sim.rm_rf("old-site");
    check_birth_request(&sim, None, &before, false);
}

#[test]
fn archived_directory_name_reuse_refuses_without_creation_facts() {
    for split in [false, true] {
        let mut sim = Sim::new();
        sim.seed_dir("d", 0o755);
        sim.seed_file("d/f", b"precious", 0o644);
        let before = sim.snapshot();
        sim.mv_walk_skipping("d", "e", Some("d/f"));
        let cut = sim.events.len();
        sim.mkdir("d");
        sim.write("d/f", b"new");
        sim.mv("d/f", "out");
        check_birth_request(&sim, split.then_some(cut), &before, false);
    }
}

#[test]
fn proved_birth_in_reused_directory_keeps_the_old_parent_walk() {
    for moved in [false, true] {
        let mut sim = Sim::new();
        sim.seed_dir("d", 0o755);
        sim.seed_file("d/f", b"precious", 0o640);
        let before = sim.snapshot();
        sim.recorded_move("d", "e", RenameImage::Shim);
        sim.recorded_mkdir("d");
        sim.recorded_write("d/f", b"new");
        sim.recorded_image(&sim.p("d/f"), Clock::KernelMonotonic);
        if moved {
            sim.recorded_move("d/f", "out", RenameImage::Shim);
        }
        check_birth_request(&sim, None, &before, true);
    }
}

#[test]
fn unobserved_departure_from_a_reused_directory_refuses() {
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"precious", 0o640);
    let before = sim.snapshot();
    sim.mv_walk_skipping("d", "e", Some("d/f"));
    sim.mkdir("d");
    sim.seed_file("d/f", b"new", 0o644);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        path: sim.p("d/f"),
        inode: InodeRef::new(0, 0),
        kind: FileKind::Regular,
        mode: 0o100644,
    }));
    std::fs::rename(sim.p("d/f"), sim.p("out")).unwrap();
    check_birth_request(&sim, None, &before, false);
}

#[test]
fn two_proved_directory_lifetimes_at_one_name_refuse() {
    let mut sim = Sim::new();
    let before = sim.snapshot();
    let path = sim.p("d");
    sim.recorded_mkdir("d");
    let _first = std::fs::File::open(&path).unwrap();
    let original = recorded_state(&path);
    let mut removal = shim_observation(&sim, Operation::Rmdir);
    sim.rm_rf("d");
    removal.from = Some(endpoint_at(&path, original, State::Absent));
    sim.emit(CaptureEventKind::EntryEvidence(Fact::Removal {
        obs: Box::new(removal),
    }));
    sim.recorded_mkdir("d");
    sim.recorded_write("d/f", b"new");
    check_birth_request(&sim, None, &before, false);
}
