// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end planner scenarios (L3, D-16).
//!
//! Each test builds a pre-state in a tempdir, runs a shell-shaped
//! sequence through [`Sim`] (which performs the real filesystem
//! operation and journals the events the Linux shim + helper would
//! emit for it), plans against the live post-state, executes the plan
//! with the real [`FileExecutor`], and requires the tree to match the
//! pre-state exactly: same entries, kinds, permission bits and bytes.
//!
//! The five shapes are the data-loss cases review found in PR #198's
//! transient-path rules. Any future classifier rule must keep them
//! green.

use crate::events::{
    CaptureEvent, CaptureEventKind, CommandId, CommandRecord, EventId, FilePreImageSource, TreeOp,
};
use crate::executor::{ConflictPolicy, InMemoryBlobReader, OutcomeKind};
use crate::executors::file::FileExecutor;
use crate::inode::{BlobHash, InodeRef};
use crate::metadata::{FileKind, FileMetadata};
use crate::orchestrator::Orchestrator;
use crate::plan::plan;
use crate::probe_live::LiveStateProbe;
use crate::store::mock::InMemoryStore;
use crate::time::TimePoint;
use std::collections::BTreeMap;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[path = "birth_scenarios.rs"]
mod birth_scenarios;

/// Source tag the shim's recursive dir-rename walk journals with.
const WALK_SOURCE: FilePreImageSource = FilePreImageSource::ShimRenameSubtree;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Dir { perm: u32 },
    File { perm: u32, bytes: Vec<u8> },
    Symlink { target: PathBuf },
    Fifo { perm: u32 },
}

/// Recorder for one command's worth of events.
struct Sim {
    root: tempfile::TempDir,
    events: Vec<CaptureEvent>,
    blobs: InMemoryBlobReader,
    store: InMemoryStore,
    next: u64,
    /// Paths under here report this device in journaled events, so a
    /// tempdir can stand in for a second filesystem.
    other_fs: Option<(PathBuf, u64)>,
}

impl Sim {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().expect("tempdir"),
            events: Vec::new(),
            blobs: InMemoryBlobReader::new(),
            store: InMemoryStore::new(),
            next: 1,
            other_fs: None,
        }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    // --- pre-state setup (not journaled) ---

    fn seed_dir(&self, rel: &str, perm: u32) {
        let p = self.p(rel);
        std::fs::create_dir_all(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(perm)).unwrap();
    }

    fn seed_file(&self, rel: &str, bytes: &[u8], perm: u32) {
        let p = self.p(rel);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(perm)).unwrap();
    }

    // --- journaled operations ---

    fn emit(&mut self, kind: CaptureEventKind) {
        let id = self.next;
        self.next += 1;
        self.events.push(CaptureEvent {
            id: EventId(id),
            command: command_id(),
            ts: TimePoint::new(id, 0),
            partial: false,
            kind,
        });
    }

    /// The device journaled events report for `path`.
    fn dev_of(&self, path: &Path, real: u64) -> u64 {
        match &self.other_fs {
            Some((root, dev)) if path.starts_with(root) => *dev,
            _ => real,
        }
    }

    fn inode_of(path: &Path) -> InodeRef {
        let m = std::fs::symlink_metadata(path).unwrap();
        InodeRef::new(m.dev(), m.ino())
    }

    fn pre_image(&mut self, path: &Path, source: FilePreImageSource) {
        let m = std::fs::symlink_metadata(path).unwrap();
        let bytes = std::fs::read(path).unwrap();
        let blob = BlobHash::from_bytes(*blake3::hash(&bytes).as_bytes());
        self.store.put_blob(blob, bytes.len() as u64);
        self.blobs.insert(blob, bytes);
        let meta = FileMetadata {
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            size: m.size(),
            mtime_unix_nanos: (m.mtime() as i128) * 1_000_000_000 + m.mtime_nsec() as i128,
            xattrs: BTreeMap::new(),
            acl: None,
            flags: 0,
        };
        let dev = self.dev_of(path, m.dev());
        self.emit(CaptureEventKind::FilePreImage {
            inode: InodeRef::new(dev, m.ino()),
            path: path.to_path_buf(),
            blob,
            meta,
            post_content_hash: None,
            source,
        });
    }

    /// `echo bytes > rel`: pre-image when the target exists, Create
    /// when it does not.
    fn write(&mut self, rel: &str, bytes: &[u8]) {
        let p = self.p(rel);
        if p.exists() {
            self.pre_image(&p, FilePreImageSource::Other);
            std::fs::write(&p, bytes).unwrap();
        } else {
            std::fs::write(&p, bytes).unwrap();
            let m = std::fs::metadata(&p).unwrap();
            self.emit(CaptureEventKind::TreeOp(TreeOp::Create {
                inode: InodeRef::new(m.dev(), m.ino()),
                path: p,
                kind: FileKind::Regular,
                mode: m.mode(),
            }));
        }
    }

    fn mkdir(&mut self, rel: &str) {
        let p = self.p(rel);
        std::fs::create_dir(&p).unwrap();
        let m = std::fs::metadata(&p).unwrap();
        self.emit(CaptureEventKind::TreeOp(TreeOp::Create {
            inode: InodeRef::new(m.dev(), m.ino()),
            path: p,
            kind: FileKind::Directory,
            mode: m.mode(),
        }));
    }

    /// `mv from to`. A directory `from` gets the shim's recursive
    /// walk (pre-images keyed at the original paths, journaled before
    /// the Rename). A clobbered regular `to` gets the helper's
    /// pre-image + Unlink. A directory `to` means "move into".
    fn mv(&mut self, from: &str, to: &str) {
        self.mv_walk_skipping(from, to, None);
    }

    /// `mv` where the shim's walk misses `skip` (its file or byte
    /// caps tripped).
    fn mv_walk_skipping(&mut self, from: &str, to: &str, skip: Option<&str>) {
        let from_p = self.p(from);
        let mut to_p = self.p(to);
        if to_p.is_dir() {
            to_p = to_p.join(from_p.file_name().unwrap());
        }
        if from_p.is_dir() {
            let mut files = Vec::new();
            walk_files(&from_p, &mut files);
            let skip = skip.map(|s| self.p(s));
            for f in files {
                if Some(&f) != skip.as_ref() {
                    self.pre_image(&f, WALK_SOURCE);
                }
            }
        }
        if to_p.is_file() {
            let m = std::fs::symlink_metadata(&to_p).unwrap();
            self.pre_image(&to_p, FilePreImageSource::Other);
            self.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode: InodeRef::new(m.dev(), m.ino()),
                path: to_p.clone(),
                kind: FileKind::Regular,
                mode: m.mode(),
            }));
        }
        let inode = Self::inode_of(&from_p);
        std::fs::rename(&from_p, &to_p).unwrap();
        self.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
            from: from_p,
            to: to_p,
            inode,
        }));
    }

    /// `rm -rf rel`: post-order, each file pre-imaged then unlinked,
    /// each directory unlinked with its kind and mode.
    fn rm_rf(&mut self, rel: &str) {
        let p = self.p(rel);
        self.rm_rf_path(&p);
    }

    /// `rm -rf rel` as Python's `shutil.rmtree` reaches the shim: the
    /// children go through `unlinkat` (journaled), the top directory
    /// through a plain `rmdir` the shim does not interpose.
    fn rmtree_top_unseen(&mut self, rel: &str) {
        let p = self.p(rel);
        let mut children: Vec<PathBuf> = std::fs::read_dir(&p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        children.sort();
        for c in children {
            self.rm_rf_path(&c);
        }
        std::fs::remove_dir(&p).unwrap();
    }

    fn mkdir_unseen(&mut self, rel: &str) {
        std::fs::create_dir(self.p(rel)).unwrap();
    }

    /// A write no capture channel journals (the shim's out-of-watch
    /// create path did not fire).
    fn write_unseen(&mut self, rel: &str, bytes: &[u8]) {
        std::fs::write(self.p(rel), bytes).unwrap();
    }

    /// `rm rel` with the shim and the kernel tier both active. Shim:
    /// pre-image (absent above its inline cap) and an Unlink with the
    /// (0, 0) sentinel. Helper: pre-image and an Unlink with the real
    /// inode. `journal_unlink_idempotent` does not merge the two
    /// because the inodes differ.
    fn rm_dual_tier(&mut self, rel: &str, shim_captures: bool, helper_first: bool) {
        let p = self.p(rel);
        let m = std::fs::symlink_metadata(&p).unwrap();
        let shim_unlink = TreeOp::Unlink {
            inode: InodeRef::new(0, 0),
            path: p.clone(),
            kind: FileKind::Regular,
            mode: 0o100644,
        };
        let helper_unlink = TreeOp::Unlink {
            inode: InodeRef::new(m.dev(), m.ino()),
            path: p.clone(),
            kind: FileKind::Regular,
            mode: m.mode(),
        };
        if helper_first {
            self.pre_image(&p, FilePreImageSource::Other);
            self.emit(CaptureEventKind::TreeOp(helper_unlink));
            if shim_captures {
                self.pre_image(&p, FilePreImageSource::Other);
            }
            self.emit(CaptureEventKind::TreeOp(shim_unlink));
        } else {
            if shim_captures {
                self.pre_image(&p, FilePreImageSource::Other);
            }
            self.emit(CaptureEventKind::TreeOp(shim_unlink));
            self.pre_image(&p, FilePreImageSource::Other);
            self.emit(CaptureEventKind::TreeOp(helper_unlink));
        }
        std::fs::remove_file(&p).unwrap();
    }

    /// `mv from to` across filesystems: the shim journals the Rename
    /// before the syscall, rename fails with EXDEV, and mv copies and
    /// unlinks the source. `journal_create` is whether the copy's
    /// create was seen.
    fn mv_exdev(&mut self, from: &str, to: &str, journal_create: bool) {
        let from_p = self.p(from);
        let to_p = self.p(to);
        // The daemon stats `to` for the Rename's inode: its real device.
        let dev = self.other_fs.as_ref().map_or(0, |(_, dev)| *dev);
        self.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
            from: from_p.clone(),
            to: to_p.clone(),
            inode: InodeRef::new(dev, 1),
        }));
        std::fs::copy(&from_p, &to_p).unwrap();
        // mv preserves the source's mtime on the copy.
        std::fs::File::options()
            .write(true)
            .open(&to_p)
            .unwrap()
            .set_modified(std::fs::metadata(&from_p).unwrap().modified().unwrap())
            .unwrap();
        if journal_create {
            let m = std::fs::metadata(&to_p).unwrap();
            self.emit(CaptureEventKind::TreeOp(TreeOp::Create {
                inode: InodeRef::new(m.dev(), m.ino()),
                path: to_p,
                kind: FileKind::Regular,
                mode: m.mode(),
            }));
        }
        self.pre_image(&from_p, FilePreImageSource::Other);
        let m = std::fs::symlink_metadata(&from_p).unwrap();
        std::fs::remove_file(&from_p).unwrap();
        self.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
            inode: InodeRef::new(m.dev(), m.ino()),
            path: from_p,
            kind: FileKind::Regular,
            mode: m.mode(),
        }));
    }

    /// `mv from to` of a directory across filesystems: the walk and
    /// Rename are journaled, rename fails, and mv copies and removes.
    fn mv_exdev_dir(&mut self, from: &str, to: &str) {
        let from_p = self.p(from);
        let to_p = self.p(to);
        let mut files = Vec::new();
        walk_files(&from_p, &mut files);
        for f in &files {
            self.pre_image(f, WALK_SOURCE);
        }
        self.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
            from: from_p.clone(),
            to: to_p.clone(),
            inode: InodeRef::new(0, 0),
        }));
        for f in &files {
            let dst = to_p.join(f.strip_prefix(&from_p).unwrap());
            std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
            std::fs::copy(f, dst).unwrap();
        }
        self.rm_rf_path(&from_p);
    }

    /// `rm rel` where no pre-image could be captured (unreadable file).
    fn rm_uncaptured(&mut self, rel: &str) {
        let p = self.p(rel);
        let m = std::fs::symlink_metadata(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
        self.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
            inode: InodeRef::new(m.dev(), m.ino()),
            path: p,
            kind: FileKind::Regular,
            mode: m.mode(),
        }));
    }

    fn rm_rf_path(&mut self, p: &Path) {
        let m = std::fs::symlink_metadata(p).unwrap();
        if m.is_dir() {
            let mut children: Vec<PathBuf> = std::fs::read_dir(p)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            children.sort();
            for c in children {
                self.rm_rf_path(&c);
            }
            std::fs::remove_dir(p).unwrap();
            let dev = self.dev_of(p, m.dev());
            self.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode: InodeRef::new(dev, m.ino()),
                path: p.to_path_buf(),
                kind: FileKind::Directory,
                mode: m.mode(),
            }));
        } else {
            self.pre_image(p, FilePreImageSource::Other);
            std::fs::remove_file(p).unwrap();
            let dev = self.dev_of(p, m.dev());
            self.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
                inode: InodeRef::new(dev, m.ino()),
                path: p.to_path_buf(),
                kind: FileKind::Regular,
                mode: m.mode(),
            }));
        }
    }

    fn snapshot(&self) -> BTreeMap<PathBuf, Entry> {
        let mut out = BTreeMap::new();
        snapshot_into(self.root.path(), self.root.path(), &mut out);
        out
    }

    fn plan_nodes(&self) -> Vec<crate::inverse::PlanNode> {
        let probe = LiveStateProbe::new();
        plan(command_record(), &self.events, &probe, &self.store).nodes
    }

    fn undo_with_mknod(&self) -> Vec<String> {
        let probe = LiveStateProbe::new();
        let p = plan(command_record(), &self.events, &probe, &self.store);
        let exec = FileExecutor::with_privileged_router(&self.blobs, LocalMknod);
        Orchestrator::new(&exec, &probe)
            .run(&p, false, ConflictPolicy::Abort)
            .records
            .iter()
            .map(|r| match r.outcome_kind {
                OutcomeKind::Applied => format!("ok {:?}", r.op),
                _ => format!("!! {:?} {:?} {:?}", r.outcome_kind, r.op, r.detail),
            })
            .collect()
    }

    /// Plan against the live post-state and apply with the CLI's
    /// default policy (Abort, serial).
    fn undo(&self) -> Vec<String> {
        let probe = LiveStateProbe::new();
        let p = plan(command_record(), &self.events, &probe, &self.store);
        let exec = FileExecutor::new(&self.blobs);
        let report = Orchestrator::new(&exec, &probe).run(&p, false, ConflictPolicy::Abort);
        report
            .records
            .iter()
            .map(|r| {
                let mark = match r.outcome_kind {
                    OutcomeKind::Applied => "ok",
                    _ => "!!",
                };
                format!("{mark} {:?} {:?} {:?}", r.outcome_kind, r.op, r.detail)
            })
            .collect()
    }
}

/// The shim's walk: regular files, recursively.
fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for e in entries {
        let m = std::fs::symlink_metadata(&e).unwrap();
        if m.is_dir() {
            walk_files(&e, out);
        } else if m.is_file() {
            out.push(e);
        }
    }
}

fn snapshot_into(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Entry>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let m = std::fs::symlink_metadata(&p).unwrap();
        let rel = p.strip_prefix(root).unwrap().to_path_buf();
        let perm = m.mode() & 0o7777;
        if m.file_type().is_symlink() {
            let target = std::fs::read_link(&p).unwrap();
            out.insert(rel, Entry::Symlink { target });
        } else if m.file_type().is_fifo() {
            out.insert(rel, Entry::Fifo { perm });
        } else if m.is_dir() {
            out.insert(rel, Entry::Dir { perm });
            snapshot_into(root, &p, out);
        } else {
            out.insert(
                rel,
                Entry::File {
                    perm,
                    bytes: std::fs::read(&p).unwrap(),
                },
            );
        }
    }
}

fn command_id() -> CommandId {
    CommandId {
        session: uuid::Uuid::nil(),
        seq: 1,
    }
}

fn command_record() -> CommandRecord {
    CommandRecord {
        command: command_id(),
        cmd_string: Some("scenario".to_string()),
        cwd: PathBuf::from("/"),
        pid: 0,
        shell_kind: shit_proto::ShellKind::Bash,
        started_at: TimePoint::new(0, 0),
        ended_at: Some(TimePoint::new(1_000_000, 0)),
        exit_code: Some(0),
        event_ids: Vec::new(),
    }
}

fn assert_restored(sim: &Sim, before: &BTreeMap<PathBuf, Entry>) {
    let log = sim.undo();
    assert_no_failures(&log);
    let after = sim.snapshot();
    assert_eq!(
        &after,
        before,
        "tree after undo differs from pre-state\nexecution:\n  {}\nevents:\n  {}",
        log.join("\n  "),
        sim.events
            .iter()
            .map(|e| format!("{:?}", e.kind))
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn swap_via_tmp_restores_both_names() {
    // `mv a tmp; mv b a; mv tmp b`
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o644);
    sim.seed_file("b", b"bravo\n", 0o600);
    let before = sim.snapshot();
    sim.mv("a", "tmp");
    sim.mv("b", "a");
    sim.mv("tmp", "b");
    assert_restored(&sim, &before);
}

#[test]
fn write_under_renamed_away_dir_is_restored() {
    // `mv d d.bak; mkdir d; echo x > d.bak/f`
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o750);
    sim.seed_file("d/f", b"original\n", 0o640);
    let before = sim.snapshot();
    sim.mv("d", "d.bak");
    sim.mkdir("d");
    sim.write("d.bak/f", b"x\n");
    assert_restored(&sim, &before);
}

#[test]
fn nested_rm_rf_restores_modes_and_empty_dirs() {
    // `rm -rf top` with top/mid/file and top/mid/empty
    let mut sim = Sim::new();
    sim.seed_dir("top", 0o750);
    sim.seed_dir("top/mid", 0o700);
    sim.seed_dir("top/mid/empty", 0o711);
    sim.seed_file("top/mid/file", b"payload\n", 0o600);
    let before = sim.snapshot();
    sim.rm_rf("top");
    assert_restored(&sim, &before);
}

#[test]
fn move_into_dir_then_rm_rf_dir_restores_file() {
    // `mv important.txt build/; rm -rf build`
    let mut sim = Sim::new();
    sim.seed_file("important.txt", b"keep me\n", 0o644);
    sim.seed_dir("build", 0o755);
    sim.seed_file("build/out.o", b"\x7fELF", 0o644);
    let before = sim.snapshot();
    sim.mv("important.txt", "build/");
    sim.rm_rf("build");
    assert_restored(&sim, &before);
}

#[test]
fn intermediate_write_under_replaced_dir_does_not_survive_undo() {
    // `mv d tmp; mkdir d; echo a > d/f; echo b > d/f`
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/g", b"g\n", 0o644);
    let before = sim.snapshot();
    sim.mv("d", "tmp");
    sim.mkdir("d");
    sim.write("d/f", b"a\n");
    sim.write("d/f", b"b\n");
    assert_restored(&sim, &before);
    assert!(!sim.p("d/f").exists(), "d/f must not exist after undo");
}

#[test]
fn rename_then_rm_with_parent_alive_restores_source_name() {
    // `mv a b; rm b`: the parent survives, so G01.3 used to take the
    // atomic-replace branch and restore `b` instead of `a`.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let before = sim.snapshot();
    sim.mv("a", "b");
    sim.rm_rf("b");
    assert_restored(&sim, &before);
}

fn seed_tree(sim: &Sim) {
    sim.seed_dir("d", 0o750);
    sim.seed_file("d/f", b"original\n", 0o640);
    sim.seed_dir("d/empty", 0o700);
    sim.seed_dir("d/sub", 0o711);
    sim.seed_file("d/sub/g", b"g\n", 0o600);
}

#[test]
fn dir_renamed_away_then_removed_is_rebuilt_in_place() {
    // `mv d d.old; rm -rf d.old`
    let mut sim = Sim::new();
    seed_tree(&sim);
    let before = sim.snapshot();
    sim.mv("d", "d.old");
    sim.rm_rf("d.old");
    assert_restored(&sim, &before);
}

#[test]
fn pip_shape_dir_replaced_and_stash_removed() {
    // pip --force-reinstall: `mv d d.old; mkdir d; echo new > d/f;
    // mkdir d/sub; echo new > d/sub/h; rm -rf d.old`
    let mut sim = Sim::new();
    seed_tree(&sim);
    let before = sim.snapshot();
    sim.mv("d", "d.old");
    sim.mkdir("d");
    sim.write("d/f", b"new\n");
    sim.mkdir("d/sub");
    sim.write("d/sub/h", b"new\n");
    sim.rm_rf("d.old");
    assert_restored(&sim, &before);
}

#[test]
fn pip_shape_with_partial_walk_keeps_reverse_rename() {
    // Same, but the walk missed d/sub/g: the subtree rule must not
    // fire, and the per-event inverses still restore everything.
    let mut sim = Sim::new();
    seed_tree(&sim);
    let before = sim.snapshot();
    sim.mv_walk_skipping("d", "d.old", Some("d/sub/g"));
    sim.mkdir("d");
    sim.write("d/f", b"new\n");
    sim.rm_rf("d.old");
    assert_restored(&sim, &before);
}

#[test]
fn pip_shape_as_the_hosted_shim_sees_it_restores_the_old_tree_into_a_private_stash() {
    // The journal pip produces on a shim without rmdir interposition: no
    // Create for the new tree, no unlink for the stash's top directory.
    // The new `d` is in the way of the reverse rename, so undo stops
    // with a loud conflict (the smoke's Outcome B), with the old tree
    // back at the stash name. `d.old`'s mode was never journaled (the
    // Rename carries none), so it is made 0700, not at the umask (#214).
    use std::os::unix::fs::PermissionsExt;
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"original\n", 0o640);
    sim.seed_dir("d/sub", 0o711);
    sim.seed_file("d/sub/g", b"g\n", 0o600);
    sim.snapshot();
    sim.mv("d", "d.old");
    sim.mkdir_unseen("d");
    sim.write_unseen("d/f", b"new\n");
    sim.rmtree_top_unseen("d.old");
    let log = sim.undo();
    assert!(
        log.iter()
            .any(|l| l.starts_with("!! ") && l.contains("Rename")),
        "{}",
        log.join("\n")
    );
    assert!(
        log.iter()
            .any(|l| l.contains("d.old did not exist and its mode was not captured")),
        "{}",
        log.join("\n")
    );
    assert_eq!(std::fs::read(sim.p("d.old/f")).unwrap(), b"original\n");
    assert_eq!(std::fs::read(sim.p("d.old/sub/g")).unwrap(), b"g\n");
    let mode = std::fs::metadata(sim.p("d.old"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o700, "{}", log.join("\n"));
}

// Review of #205. All but the last failed against the first version of
// the replaced-subtree and moved-data rules.

#[test]
fn rm_mv_rm_same_name_restores_both_generations() {
    // `rm -rf t; mv d t; rm -rf t`
    let mut sim = Sim::new();
    sim.seed_dir("t", 0o755);
    sim.seed_file("t/f", b"old t\n", 0o644);
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"old d\n", 0o644);
    let before = sim.snapshot();
    sim.rm_rf("t");
    sim.mv("d", "t");
    sim.rm_rf("t");
    assert_restored(&sim, &before);
}

#[test]
fn file_moved_over_walked_name_then_rm_rf_restores_its_source() {
    // `mv d t; mv e/f t/f; rm -rf t`
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"from d\n", 0o644);
    sim.seed_dir("e", 0o755);
    sim.seed_file("e/f", b"from e\n", 0o644);
    let before = sim.snapshot();
    sim.mv("d", "t");
    sim.mv("e/f", "t/f");
    sim.rm_rf("t");
    assert_restored(&sim, &before);
}

#[test]
fn partial_delete_with_empty_dir_keeps_reverse_rename() {
    // `mv d t; rm t/f`, d also holds an empty dir
    let mut sim = Sim::new();
    sim.seed_dir("d/empty", 0o700);
    sim.seed_file("d/f", b"f\n", 0o644);
    let before = sim.snapshot();
    sim.mv("d", "t");
    sim.rm_rf("t/f");
    assert_restored(&sim, &before);
}

#[test]
fn partial_delete_with_symlink_keeps_reverse_rename() {
    // `mv d t; rm t/f`, d also holds a symlink the walk skips
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"f\n", 0o644);
    std::os::unix::fs::symlink("f", sim.p("d/link")).unwrap();
    let before = sim.snapshot();
    sim.mv("d", "t");
    sim.rm_rf("t/f");
    assert_restored(&sim, &before);
}

#[test]
fn partial_delete_with_uncaptured_file_keeps_reverse_rename() {
    // `mv d t; rm t/f`, the walk's caps missed d/big
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"f\n", 0o644);
    sim.seed_file("d/big", b"big\n", 0o644);
    let before = sim.snapshot();
    sim.mv_walk_skipping("d", "t", Some("d/big"));
    sim.rm_rf("t/f");
    assert_restored(&sim, &before);
}

#[test]
fn bsd_event_order_mv_then_rm_restores_source_name() {
    // `mv a b; rm b` as kqueue reports it: Rename, Create(b), PreImage,
    // Unlink.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let before = sim.snapshot();
    sim.mv("a", "b");
    let b = sim.p("b");
    let m = std::fs::symlink_metadata(&b).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        inode: InodeRef::new(m.dev(), m.ino()),
        path: b,
        kind: FileKind::Regular,
        mode: m.mode(),
    }));
    sim.rm_rf("b");
    assert_restored(&sim, &before);
}

#[test]
fn empty_dir_moved_into_renamed_dir_then_rm_rf_restores_its_source() {
    // `mv d t; mv o t/o; rm -rf t`
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"f\n", 0o644);
    sim.seed_dir("o", 0o700);
    let before = sim.snapshot();
    sim.mv("d", "t");
    sim.mv("o", "t/o");
    sim.rm_rf("t");
    assert_restored(&sim, &before);
}

#[test]
fn recreated_directory_is_preserved_when_child_removal_is_unplanned() {
    // `mv d t; rm -rf t; mkdir t; echo new > t/f`
    // The planner currently subsumes the second generation's t/f Create
    // under the rename. Its missing inverse must stop the whole plan.
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"old\n", 0o644);
    sim.mv("d", "t");
    sim.rm_rf("t");
    sim.mkdir("t");
    sim.write("t/f", b"new\n");
    let post = sim.snapshot();
    let log = sim.undo();
    assert_eq!(sim.snapshot(), post, "{log:?}");
    assert!(
        log.iter()
            .any(|l| l.contains("refused (directory-not-empty)")),
        "{log:?}"
    );
}

#[test]
fn directory_removal_refuses_before_a_prior_inverse_moves_an_entry_inside() {
    let mut sim = Sim::new();
    sim.seed_file("old", b"precious", 0o600);
    sim.mkdir("born");
    std::fs::rename(sim.p("old"), sim.p("born/moved")).unwrap();
    sim.mv("born/moved", "out");
    let post = sim.snapshot();
    let log = sim.undo();
    assert_eq!(sim.snapshot(), post, "{log:?}");
    assert!(
        log.iter()
            .any(|l| l.contains("refused (directory-not-empty)")),
        "{log:?}"
    );
}

#[test]
fn moved_file_with_captured_bytes_is_restored_even_if_it_was_scratch() {
    // `echo x > tmp; mv tmp x; rm x`, the create not journaled. Nothing
    // can tell this from `mv a b; rm b`, so the bytes go back. A stray
    // scratch file is acceptable and data loss is not.
    let mut sim = Sim::new();
    sim.seed_file("keep", b"k\n", 0o644);
    sim.snapshot();
    sim.write_unseen("tmp", b"x\n");
    sim.mv("tmp", "x");
    sim.rm_rf("x");
    let log = sim.undo();
    assert_no_failures(&log);
    assert!(
        !log.iter().any(|l| l.contains("refused")),
        "{}",
        log.join("\n")
    );
    assert_eq!(std::fs::read(sim.p("tmp")).unwrap(), b"x\n");
    assert!(!sim.p("x").exists(), "{}", log.join("\n"));
}

#[test]
fn moved_file_unlinked_without_pre_image_refuses() {
    // `mv a b; rm b`, b unreadable so no pre-image exists. The bytes
    // are gone: undo must say so, and must not put an empty `a` back.
    let mut sim = Sim::new();
    sim.seed_file("a", b"secret\n", 0o600);
    sim.seed_file("keep", b"k\n", 0o644);
    sim.snapshot();
    sim.mv("a", "b");
    sim.rm_uncaptured("b");
    let log = sim.undo();
    assert!(
        !sim.p("a").exists(),
        "empty file restored\n{}",
        log.join("\n")
    );
    assert!(!sim.p("b").exists(), "{}", log.join("\n"));
    assert!(
        log.iter().any(|l| l.contains("refused")),
        "no refusal\n{}",
        log.join("\n")
    );
}

#[test]
fn uncaptured_unlink_before_create_blocks_undo() {
    assert_mixed_undo_refused(false);
}

#[test]
fn uncaptured_unlink_after_create_blocks_undo() {
    assert_mixed_undo_refused(true);
}

fn assert_mixed_undo_refused(create_first: bool) {
    let mut sim = Sim::new();
    sim.seed_file("old", b"lost", 0o600);
    // A journaled move followed by a regular-file unlink without an image
    // yields an unproven-move refusal.
    sim.mv("old", "moved");
    if create_first {
        sim.write("new", b"ok");
    }
    sim.rm_uncaptured("moved");
    if !create_first {
        sim.write("new", b"ok");
    }
    let post = sim.snapshot();
    let log = sim.undo();
    assert_eq!(sim.snapshot(), post, "{log:?}");
    assert_eq!(log.len(), 1, "{log:?}");
    assert!(log[0].contains("refused (unproven-move)"), "{log:?}");
}

#[test]
fn walk_pre_image_survives_scratch_file_at_same_path() {
    // `mv d t; mkdir d; echo n > d/f; rm d/f; rm -rf t`
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o750);
    sim.seed_file("d/f", b"original\n", 0o640);
    let before = sim.snapshot();
    sim.mv("d", "t");
    sim.mkdir("d");
    sim.write("d/f", b"n\n");
    sim.rm_rf("d/f");
    sim.rm_rf("t");
    assert_restored(&sim, &before);
}

#[test]
fn file_moved_into_source_before_walk_restores_its_source() {
    // `mv a d/a; mv d t; rm -rf t`
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o644);
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"f\n", 0o644);
    let before = sim.snapshot();
    sim.mv("a", "d/a");
    sim.mv("d", "t");
    sim.rm_rf("t");
    assert_restored(&sim, &before);
}

#[test]
fn clobbering_rename_then_rm_restores_both_names() {
    // `mv a b; rm b` with b existing
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    sim.seed_file("b", b"bravo\n", 0o600);
    let before = sim.snapshot();
    sim.mv("a", "b");
    sim.rm_rf("b");
    assert_restored(&sim, &before);
}

#[test]
fn unseen_scratch_file_over_existing_then_rm_restores_the_existing_file() {
    // `echo x > tmp; mv tmp b; rm b` with b existing, the create not
    // journaled: b comes back, and tmp as a stray.
    let mut sim = Sim::new();
    sim.seed_file("b", b"bravo\n", 0o600);
    sim.snapshot();
    sim.write_unseen("tmp", b"x\n");
    sim.mv("tmp", "b");
    sim.rm_rf("b");
    let log = sim.undo();
    assert_no_failures(&log);
    assert_eq!(
        std::fs::read(sim.p("b")).unwrap(),
        b"bravo\n",
        "{}",
        log.join("\n")
    );
    assert_eq!(
        std::fs::read(sim.p("tmp")).unwrap(),
        b"x\n",
        "{}",
        log.join("\n")
    );
}

#[test]
fn replaced_dir_without_a_complete_walk_stays_a_conflict() {
    // `mv d t; mkdir d; rm -rf t` with a symlink in d, new d unseen: the
    // walk cannot prove the subtree, so the rule stays off and the
    // reverse rename reports the occupied source instead of guessing.
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"f\n", 0o644);
    std::os::unix::fs::symlink("f", sim.p("d/link")).unwrap();
    sim.snapshot();
    sim.mv("d", "t");
    sim.mkdir_unseen("d");
    sim.rm_uncaptured("t/link");
    sim.rmtree_top_unseen("t");
    let log = sim.undo();
    assert!(
        log.iter().any(|l| l.starts_with("!! ")),
        "expected a loud conflict\n{}",
        log.join("\n")
    );
}

#[test]
fn file_written_then_moved_then_removed_restores_the_original() {
    // `echo new > a; mv a b; rm b`: the write's pre-image is the
    // pre-command state; the moved bytes are not.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let before = sim.snapshot();
    sim.write("a", b"new\n");
    sim.mv("a", "b");
    sim.rm_rf("b");
    assert_restored(&sim, &before);
}

// Second review of #205.

fn assert_no_failures(log: &[String]) {
    assert!(
        !log.iter()
            .any(|l| l.starts_with("!! ") && !l.contains("refused")),
        "undo hit a conflict\n{}",
        log.join("\n")
    );
}

#[test]
fn dual_tier_mv_then_rm_restores_source_name() {
    // `mv a b; rm b` with shim and helper both reporting the unlink.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let before = sim.snapshot();
    sim.mv("a", "b");
    sim.rm_dual_tier("b", true, false);
    assert_restored(&sim, &before);
}

#[test]
fn dual_tier_helper_first_mv_then_rm_restores_source_name() {
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let before = sim.snapshot();
    sim.mv("a", "b");
    sim.rm_dual_tier("b", true, true);
    assert_restored(&sim, &before);
}

#[test]
fn file_above_shim_cap_moved_then_removed_restores_source_name() {
    // `mv big big2; rm big2`: the shim has no bytes, the helper does,
    // and its pre-image lands after the shim's Unlink.
    let mut sim = Sim::new();
    sim.seed_file("big", b"pretend this is over the cap\n", 0o640);
    let before = sim.snapshot();
    sim.mv("big", "big2");
    sim.rm_dual_tier("big2", false, false);
    let log = sim.undo();
    assert_eq!(sim.snapshot(), before, "{}", log.join("\n"));
    assert!(
        !log.iter().any(|l| l.contains("refused")),
        "false refusal\n{}",
        log.join("\n")
    );
}

#[test]
fn cross_device_mv_then_rm_with_journaled_copy_restores_source() {
    // `mv f other/g; rm other/g`, with the copy's Create seen.
    let mut sim = Sim::new();
    sim.seed_dir("other", 0o755);
    sim.other_fs = Some((sim.p("other"), 4242));
    sim.seed_file("f", b"data\n", 0o640);
    let before = sim.snapshot();
    sim.mv_exdev("f", "other/g", true);
    sim.rm_rf("other/g");
    let log = sim.undo();
    assert_no_failures(&log);
    assert_eq!(sim.snapshot(), before, "{}", log.join("\n"));
}

#[test]
fn cross_device_mv_then_rm_with_unseen_copy_restores_source() {
    // Same with the create unseen: `g` may come back as a stray (its
    // pre-image is all that is known about it), `f` must come back and
    // the undo must not abort.
    let mut sim = Sim::new();
    sim.seed_dir("other", 0o755);
    sim.other_fs = Some((sim.p("other"), 4242));
    sim.seed_file("f", b"data\n", 0o640);
    sim.snapshot();
    sim.mv_exdev("f", "other/g", false);
    sim.rm_rf("other/g");
    let log = sim.undo();
    assert_no_failures(&log);
    assert_eq!(std::fs::read(sim.p("f")).unwrap(), b"data\n");
}

#[test]
fn cross_device_mv_with_copy_still_present_restores_source() {
    // `mv f other/g` alone: the copy is alive, and nothing moves it back.
    let mut sim = Sim::new();
    sim.seed_dir("other", 0o755);
    sim.other_fs = Some((sim.p("other"), 4242));
    sim.seed_file("f", b"data\n", 0o640);
    let before = sim.snapshot();
    sim.mv_exdev("f", "other/g", true);
    let log = sim.undo();
    assert_no_failures(&log);
    assert_eq!(sim.snapshot(), before, "{}", log.join("\n"));
}

#[test]
fn future_dated_file_moved_then_removed_is_restored() {
    // `mv a b; rm b` where a's mtime is ahead of the clock: the bytes
    // were captured, so refusing loses them.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(86_400);
    std::fs::File::options()
        .write(true)
        .open(sim.p("a"))
        .unwrap()
        .set_modified(future)
        .unwrap();
    let before = sim.snapshot();
    sim.mv("a", "b");
    sim.rm_rf("b");
    assert_restored(&sim, &before);
}

#[test]
fn scratch_symlink_moved_then_removed_leaves_nothing_and_no_refusal() {
    // `ln -s x tmp; mv tmp link; rm link`
    let mut sim = Sim::new();
    sim.seed_file("keep", b"k\n", 0o644);
    let before = sim.snapshot();
    std::os::unix::fs::symlink("x", sim.p("tmp")).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Symlink {
        target: "x".to_string(),
        path: sim.p("tmp"),
    }));
    sim.mv("tmp", "link");
    sim.rm_uncaptured("link");
    let log = sim.undo();
    assert_no_failures(&log);
    assert!(
        !log.iter().any(|l| l.contains("refused")),
        "false refusal\n{}",
        log.join("\n")
    );
    assert_eq!(sim.snapshot(), before, "{}", log.join("\n"));
}

#[test]
fn scratch_hard_link_moved_then_removed_leaves_nothing_and_no_refusal() {
    // `ln a tmp; mv tmp link; rm link`, no pre-image at the unlink
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o644);
    let before = sim.snapshot();
    std::fs::hard_link(sim.p("a"), sim.p("tmp")).unwrap();
    let m = std::fs::symlink_metadata(sim.p("tmp")).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Link {
        source: InodeRef::new(m.dev(), m.ino()),
        target: sim.p("tmp"),
    }));
    sim.mv("tmp", "link");
    sim.rm_uncaptured("link");
    let log = sim.undo();
    assert_no_failures(&log);
    assert!(
        !log.iter().any(|l| l.contains("refused")),
        "false refusal\n{}",
        log.join("\n")
    );
    assert_eq!(sim.snapshot(), before, "{}", log.join("\n"));
}

#[test]
fn cross_device_dir_mv_then_rm_restores_source() {
    // `mv d other/t; rm -rf other/t`, the copy's creates unseen: d comes
    // back, and the undo does not abort on the failed rename.
    let mut sim = Sim::new();
    sim.seed_dir("other", 0o755);
    sim.other_fs = Some((sim.p("other"), 4242));
    sim.seed_dir("d/sub", 0o750);
    sim.seed_file("d/f", b"f\n", 0o640);
    sim.seed_file("d/sub/g", b"g\n", 0o600);
    let before = sim.snapshot();
    sim.mv_exdev_dir("d", "other/t");
    sim.rm_rf("other/t");
    let log = sim.undo();
    assert_no_failures(&log);
    let after = sim.snapshot();
    for rel in ["d", "d/f", "d/sub", "d/sub/g"] {
        assert_eq!(
            after.get(Path::new(rel)),
            before.get(Path::new(rel)),
            "{rel}\n{}",
            log.join("\n")
        );
    }
}

#[test]
fn recreated_source_is_not_mistaken_for_a_failed_rename() {
    // `mv a b; echo new > a; rm a`, same device, the recreate unseen. The
    // later events at `a` are a new entry and the Rename stands. Undo
    // restores the new `a` first, so the reverse rename conflicts, loudly,
    // with the original bytes still at `b`. Dropping the Rename would
    // leave nothing saying where they went.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    sim.snapshot();
    sim.mv("a", "b");
    sim.write_unseen("a", b"new\n");
    sim.rm_rf("a");
    let log = sim.undo();
    assert!(
        log.iter().any(|l| l.contains("Rename")),
        "Rename dropped\n{}",
        log.join("\n")
    );
    assert_eq!(
        std::fs::read(sim.p("b")).unwrap(),
        b"alpha\n",
        "{}",
        log.join("\n")
    );
}

#[test]
fn dual_tier_rename_and_unlink_restores_source_name() {
    // `mv a b; rm b` with both tiers reporting the Rename as well.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let before = sim.snapshot();
    sim.mv("a", "b");
    let dup = sim.events.last().unwrap().kind.clone();
    sim.emit(dup);
    sim.rm_dual_tier("b", true, false);
    let log = sim.undo();
    assert_no_failures(&log);
    assert_eq!(sim.snapshot(), before, "{}", log.join("\n"));
}

#[test]
fn dual_tier_rename_alone_restores_source_name() {
    // `mv a b` with both tiers reporting it.
    let mut sim = Sim::new();
    sim.seed_file("a", b"alpha\n", 0o640);
    let before = sim.snapshot();
    sim.mv("a", "b");
    let dup = sim.events.last().unwrap().kind.clone();
    sim.emit(dup);
    let log = sim.undo();
    assert_no_failures(&log);
    assert_eq!(sim.snapshot(), before, "{}", log.join("\n"));
}

// Round 4 review of #205: the dual-tier pip shapes, and the failed rename
// that took the replaced-subtree rule out of this PR.

/// An `rm -rf rel` both tiers report: shim Unlink with the (0, 0)
/// sentinel and helper Unlink with the real inode, per file.
fn rm_rf_dual_tier(sim: &mut Sim, p: &Path) {
    let m = std::fs::symlink_metadata(p).unwrap();
    let kind = if m.is_dir() {
        FileKind::Directory
    } else {
        FileKind::Regular
    };
    if m.is_dir() {
        let mut children: Vec<PathBuf> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        children.sort();
        for c in children {
            rm_rf_dual_tier(sim, &c);
        }
    } else {
        sim.pre_image(p, FilePreImageSource::Other);
    }
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(0, 0),
        path: p.to_path_buf(),
        kind,
        mode: m.mode(),
    }));
    if !m.is_dir() {
        sim.pre_image(p, FilePreImageSource::Other);
    }
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(m.dev(), m.ino()),
        path: p.to_path_buf(),
        kind,
        mode: m.mode(),
    }));
    if m.is_dir() {
        std::fs::remove_dir(p).unwrap();
    } else {
        std::fs::remove_file(p).unwrap();
    }
}

fn seed_pip_tree(sim: &Sim) {
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/f", b"v1\n", 0o644);
    sim.seed_dir("d/sub", 0o750);
    sim.seed_file("d/sub/g", b"g1\n", 0o640);
}

#[test]
fn dual_tier_pip_shape_with_journaled_rmdir_restores_the_tree() {
    // pip with the helper's LSM tier and the shim both active: both
    // report the Rename and the unlinks, the helper reports the creates.
    let mut sim = Sim::new();
    seed_pip_tree(&sim);
    let before = sim.snapshot();
    sim.mv("d", "d.old");
    let dup = sim.events.last().unwrap().kind.clone();
    sim.emit(dup);
    sim.mkdir("d");
    sim.write("d/f", b"v2\n");
    let p = sim.p("d.old");
    rm_rf_dual_tier(&mut sim, &p);
    assert_restored(&sim, &before);
}

#[test]
fn dir_diff_pip_shape_restores_names_and_bytes() {
    // pip with BSD's dir-diff: Create events for the rename destination
    // and everything under it, alongside the shim's Rename.
    let mut sim = Sim::new();
    seed_pip_tree(&sim);
    let before = sim.snapshot();
    sim.mv("d", "d.old");
    for rel in ["d.old", "d.old/f", "d.old/sub", "d.old/sub/g"] {
        let p = sim.p(rel);
        let m = std::fs::symlink_metadata(&p).unwrap();
        let kind = if m.is_dir() {
            FileKind::Directory
        } else {
            FileKind::Regular
        };
        sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
            inode: InodeRef::new(m.dev(), m.ino()),
            path: p,
            kind,
            mode: m.mode(),
        }));
    }
    sim.mkdir("d");
    sim.write("d/f", b"v2\n");
    sim.rm_rf("d.old");
    let log = sim.undo();
    assert_no_failures(&log);
    let after = sim.snapshot();
    // #214: `d/sub` comes back with its journaled 0750 too. Its unlink
    // is folded away with the dir-diff Create, and before EnsureDir it
    // was made by `mkdir -p` at the umask.
    assert_eq!(after, before, "{}", log.join("\n"));
}

#[test]
fn failed_enotempty_rename_then_rm_rf_restores_destination_bytes() {
    // `d/` and `t/` both hold a and b. os.rename('d', 't') fails with
    // ENOTEMPTY but the walk and Rename are journaled before the syscall.
    // Then `rm -rf t`. Both trees must keep their own bytes. The reverse
    // rename still conflicts at the end (`d` exists): nothing retracts a
    // failed same-device Rename, and sprint L5 needs inode proof for that.
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/a", b"d-a\n", 0o644);
    sim.seed_file("d/b", b"d-b\n", 0o644);
    sim.seed_dir("t", 0o755);
    sim.seed_file("t/a", b"t-a\n", 0o644);
    sim.seed_file("t/b", b"t-b\n", 0o644);
    let before = sim.snapshot();
    let from = sim.p("d");
    let mut files = Vec::new();
    walk_files(&from, &mut files);
    for f in &files {
        sim.pre_image(f, WALK_SOURCE);
    }
    let inode = Sim::inode_of(&from);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
        from,
        to: sim.p("t"),
        inode,
    }));
    sim.rm_rf("t");
    let log = sim.undo();
    let after = sim.snapshot();
    assert_eq!(after, before, "bytes lost\n{}", log.join("\n"));
}

fn moved_special_file_plan(kind: FileKind, mode: u32) -> Vec<crate::inverse::PlanNode> {
    // `mv a b; rm b` of a fifo or socket: no content to pre-image.
    let mut sim = Sim::new();
    let (a, b) = (sim.p("a"), sim.p("b"));
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
        from: a,
        to: b.clone(),
        inode: InodeRef::new(1, 1),
    }));
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(1, 1),
        path: b,
        kind,
        mode,
    }));
    sim.plan_nodes()
}

fn assert_recreated_then_renamed(nodes: &[crate::inverse::PlanNode], want: FileKind) {
    use crate::inverse::InverseOp;
    assert!(
        matches!(&nodes[0].op, InverseOp::RecreatePath { kind, .. } if *kind == want),
        "{nodes:#?}"
    );
    assert!(
        matches!(&nodes[1].op, InverseOp::Rename { .. }),
        "{nodes:#?}"
    );
    assert_eq!(nodes.len(), 2, "{nodes:#?}");
}

#[test]
fn moved_fifo_with_no_pre_image_is_recreated_and_renamed_back() {
    let nodes = moved_special_file_plan(FileKind::Fifo, 0o010644);
    assert_recreated_then_renamed(&nodes, FileKind::Fifo);
}

#[test]
fn moved_socket_with_no_pre_image_is_recreated_and_renamed_back() {
    let nodes = moved_special_file_plan(FileKind::Socket, 0o140644);
    assert_recreated_then_renamed(&nodes, FileKind::Socket);
}

fn device_unlink(path: std::path::PathBuf, inode: InodeRef) -> CaptureEventKind {
    CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode,
        path,
        kind: FileKind::CharDevice,
        mode: 0o020666,
    })
}

fn device_meta(path: std::path::PathBuf, inode: InodeRef, rdev: u64) -> CaptureEventKind {
    CaptureEventKind::TreeOp(TreeOp::DeviceNodeMeta {
        inode,
        path,
        rdev,
        mode: 0o020666,
        uid: 0,
        gid: 0,
        token: Some(crate::metadata::CaptureToken {
            helper: [7; 16],
            mac: [rdev as u8; 32],
        }),
        untrusted: None,
    })
}

fn char_device_plan(
    unlink_inode: InodeRef,
    meta_inode: Option<InodeRef>,
) -> Vec<crate::inverse::PlanNode> {
    let mut sim = Sim::new();
    let p = sim.p("null");
    sim.emit(device_unlink(p.clone(), unlink_inode));
    if let Some(i) = meta_inode {
        sim.emit(device_meta(p, i, 0x103));
    }
    sim.plan_nodes()
}

fn recreated_devices(nodes: &[crate::inverse::PlanNode]) -> Vec<Option<u64>> {
    use crate::inverse::InverseOp;
    nodes
        .iter()
        .filter_map(|n| match &n.op {
            InverseOp::RecreatePath {
                kind: FileKind::CharDevice,
                device,
                ..
            } => Some(device.map(|d| d.rdev)),
            _ => None,
        })
        .collect()
}

#[test]
fn removed_char_device_is_recreated_with_its_journaled_capture() {
    use crate::inverse::InverseOp;
    let i = InodeRef::new(1, 5);
    let nodes = char_device_plan(i, Some(i));
    assert_eq!(nodes.len(), 1, "{nodes:#?}");
    assert!(
        matches!(
            &nodes[0].op,
            InverseOp::RecreatePath {
                kind: FileKind::CharDevice,
                mode: 0o020666,
                device: Some(d),
                ..
            } if d.rdev == 0x103
                && d.uid == 0
                && d.inode == i
                && d.removed_by == command_id()
                && d.token.is_some_and(|t| t.helper == [7; 16])
        ),
        "{nodes:#?}"
    );
}

#[test]
fn shim_unlink_with_the_zero_inode_does_not_pair() {
    // L4b ruling 5: (0, 0) is the shim's "no inode" sentinel, not a
    // wildcard. With no exact pair the node is refused at undo.
    let nodes = char_device_plan(InodeRef::new(0, 0), Some(InodeRef::new(1, 5)));
    assert_eq!(recreated_devices(&nodes), vec![None], "{nodes:#?}");
    // A meta row carrying the sentinel pairs with nothing either.
    let nodes = char_device_plan(InodeRef::new(1, 5), Some(InodeRef::new(0, 0)));
    assert_eq!(recreated_devices(&nodes), vec![None], "{nodes:#?}");
}

#[test]
fn device_unlink_without_a_meta_row_carries_no_device() {
    let i = InodeRef::new(1, 5);
    let nodes = char_device_plan(i, None);
    assert_eq!(recreated_devices(&nodes), vec![None], "{nodes:#?}");
    // A meta row for a different inode is not paired either.
    let nodes = char_device_plan(i, Some(InodeRef::new(1, 6)));
    assert_eq!(recreated_devices(&nodes), vec![None], "{nodes:#?}");
}

#[test]
fn device_meta_before_its_unlink_or_at_another_path_does_not_pair() {
    let i = InodeRef::new(1, 5);
    let mut sim = Sim::new();
    let p = sim.p("null");
    let q = sim.p("other");
    sim.emit(device_meta(p.clone(), i, 0x103));
    sim.emit(device_unlink(p, i));
    sim.emit(device_unlink(q.clone(), InodeRef::new(1, 9)));
    sim.emit(device_meta(q, InodeRef::new(1, 8), 0x105));
    let nodes = sim.plan_nodes();
    assert_eq!(recreated_devices(&nodes), vec![None, None], "{nodes:#?}");
}

#[test]
fn rm_mknod_rm_pairs_each_unlink_with_its_own_capture() {
    // The review's sequence: `rm n` (helper capture, inode 5, 1:3),
    // `mknod n c 1 5` (a new node at the same path), `rm n` again. The
    // second removal is seen once by the helper (inode 6, 1:5) and once
    // by the shim (zero inode). Each helper Unlink gets its own capture;
    // the shim's report gets none, and the first capture never leaks
    // onto a later removal at the same path.
    let mut sim = Sim::new();
    let p = sim.p("n");
    let first = InodeRef::new(1, 5);
    let second = InodeRef::new(1, 6);
    sim.emit(device_unlink(p.clone(), first));
    sim.emit(device_meta(p.clone(), first, 0x103));
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        inode: second,
        path: p.clone(),
        kind: FileKind::CharDevice,
        mode: 0o020666,
    }));
    sim.emit(device_unlink(p.clone(), InodeRef::new(0, 0)));
    sim.emit(device_unlink(p.clone(), second));
    sim.emit(device_meta(p.clone(), second, 0x105));
    assert_eq!(
        device_pairs(&sim),
        vec![(EventId(1), 0x103), (EventId(5), 0x105)]
    );
    // Whatever the path-level classification keeps, no capture is
    // used twice.
    let nodes = sim.plan_nodes();
    let devices = recreated_devices(&nodes);
    for rdev in [0x103, 0x105] {
        assert!(
            devices.iter().filter(|d| **d == Some(rdev)).count() <= 1,
            "{nodes:#?}"
        );
    }
    // Inode reuse: the second node got the first one's inode number.
    // Journal order still keeps the captures apart, and the shim's
    // report in between pairs with neither.
    let mut sim = Sim::new();
    let p = sim.p("n");
    sim.emit(device_unlink(p.clone(), first));
    sim.emit(device_meta(p.clone(), first, 0x103));
    sim.emit(device_unlink(p.clone(), InodeRef::new(0, 0)));
    sim.emit(device_unlink(p.clone(), first));
    sim.emit(device_meta(p.clone(), first, 0x105));
    assert_eq!(
        device_pairs(&sim),
        vec![(EventId(1), 0x103), (EventId(4), 0x105)]
    );
}

/// L4b: the normal Linux setup reports one `rm` of a device twice: the
/// shim (pre-call lstat identity) and the LSM tier (Unlink and
/// DeviceNodeMeta). Whatever order the reports land in, undo makes one
/// RecreatePath with the capture, and it applies.
#[test]
fn dual_tier_rm_of_a_device_node_restores_it_once() {
    use crate::inverse::InverseOp;
    let node = InodeRef::new(1, 5);
    // 0: shim first, helper saw the shim's Unlink and wrote only the
    //    meta; 1: both Unlinks, then the meta; 2: helper first.
    for order in 0..3 {
        let mut sim = Sim::new();
        let p = sim.p("null");
        let shim = device_unlink(p.clone(), node);
        let helper = device_unlink(p.clone(), node);
        match order {
            0 => {
                sim.emit(shim);
                sim.emit(device_meta(p.clone(), node, 0x103));
            }
            1 => {
                sim.emit(shim);
                sim.emit(helper);
                sim.emit(device_meta(p.clone(), node, 0x103));
            }
            _ => {
                sim.emit(helper);
                sim.emit(device_meta(p.clone(), node, 0x103));
                sim.emit(shim);
            }
        }
        let nodes = sim.plan_nodes();
        let recreates: Vec<_> = nodes
            .iter()
            .filter(|n| matches!(n.op, InverseOp::RecreatePath { .. }))
            .collect();
        assert_eq!(recreates.len(), 1, "order {order}: {nodes:#?}");
        assert!(
            matches!(
                &recreates[0].op,
                InverseOp::RecreatePath { device: Some(d), .. } if d.rdev == 0x103
            ),
            "order {order}: {nodes:#?}"
        );
        let log = sim.undo_with_mknod();
        assert_eq!(log.len(), 1, "order {order}: {log:#?}");
        assert!(log[0].starts_with("ok "), "order {order}: {log:#?}");
    }
}

/// L4b: `rm link` reported by the shim as SymlinkRemoved (the link's
/// own path and target) and by the LSM tier as a marker-only Unlink
/// (mode 0, it could not stat a symlink). Undo recreates the link and
/// leaves the target untouched.
#[test]
fn rm_of_a_symlink_recreates_the_link_and_leaves_the_target() {
    let mut sim = Sim::new();
    sim.seed_file("target", b"keep", 0o644);
    let target = sim.p("target");
    let link = sim.p("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let m = std::fs::symlink_metadata(&link).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved {
        target: target.to_str().unwrap().to_string(),
        path: link.clone(),
    }));
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(m.dev(), m.ino()),
        path: link.clone(),
        kind: FileKind::Regular,
        mode: 0,
    }));
    std::fs::remove_file(&link).unwrap();
    let log = sim.undo();
    assert!(log.iter().all(|l| l.starts_with("ok ")), "{log:#?}");
    assert_eq!(std::fs::read_link(&link).unwrap(), target);
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
}

/// D-22: `echo new > link` where `link` points at `target`. The shim
/// follows the link for a write-open and captures the target's
/// pre-image under the target's path; undo restores the target's bytes
/// and the link is left as it was.
#[test]
fn write_through_a_symlink_restores_the_target_and_keeps_the_link() {
    let mut sim = Sim::new();
    sim.seed_file("target", b"old bytes", 0o644);
    let target = sim.p("target");
    let link = sim.p("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    sim.pre_image(&target, FilePreImageSource::Other);
    std::fs::write(&link, b"new").unwrap();
    let log = sim.undo();
    assert!(log.iter().all(|l| l.starts_with("ok ")), "{log:#?}");
    assert_eq!(std::fs::read(&target).unwrap(), b"old bytes");
    assert_eq!(std::fs::read_link(&link).unwrap(), target);
}

/// Review item 1: `mv d1 d2 && rm d2` of a device, both tiers reporting
/// the rm. Provenance's no-bytes dedup and the device pairing must agree
/// on the Unlink to keep, in either report order: the node is recreated
/// once, with its capture, and renamed back.
#[test]
fn moved_then_removed_device_dual_tier_keeps_the_paired_unlink() {
    use crate::inverse::InverseOp;
    let node = InodeRef::new(1, 5);
    for helper_first in [false, true] {
        let mut sim = Sim::new();
        let (d1, d2) = (sim.p("d1"), sim.p("d2"));
        sim.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
            from: d1,
            to: d2.clone(),
            inode: node,
        }));
        if helper_first {
            sim.emit(device_unlink(d2.clone(), node));
            sim.emit(device_meta(d2.clone(), node, 0x103));
            sim.emit(device_unlink(d2.clone(), node));
        } else {
            sim.emit(device_unlink(d2.clone(), node));
            sim.emit(device_unlink(d2.clone(), node));
            sim.emit(device_meta(d2.clone(), node, 0x103));
        }
        let nodes = sim.plan_nodes();
        assert_eq!(nodes.len(), 2, "helper_first={helper_first}: {nodes:#?}");
        assert!(
            matches!(
                &nodes[0].op,
                InverseOp::RecreatePath { device: Some(d), .. } if d.rdev == 0x103
            ),
            "helper_first={helper_first}: {nodes:#?}"
        );
        assert!(
            matches!(&nodes[1].op, InverseOp::Rename { .. }),
            "helper_first={helper_first}: {nodes:#?}"
        );
    }
}

/// Review item 3: `ln -s t l && rm l` made and removed the link inside
/// the command. The shim's SymlinkRemoved is that entry's unlink, so the
/// whole thing is scratch: undo leaves no link behind.
#[test]
fn symlink_made_and_removed_in_the_command_is_scratch() {
    let mut sim = Sim::new();
    let link = sim.p("l");
    let target = sim.p("t").to_str().unwrap().to_string();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Symlink {
        target: target.clone(),
        path: link.clone(),
    }));
    sim.emit(CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved {
        target,
        path: link.clone(),
    }));
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(1, 9),
        path: link.clone(),
        kind: FileKind::Regular,
        mode: 0,
    }));
    let nodes = sim.plan_nodes();
    assert!(nodes.is_empty(), "{nodes:#?}");
    let log = sim.undo();
    assert!(log.is_empty(), "{log:#?}");
    assert!(std::fs::symlink_metadata(&link).is_err());
}

/// Review item 4: `rm l` (a symlink), `echo x > l`, `rm l`. Only the
/// LSM marker next to the SymlinkRemoved is its twin; the marker of the
/// later regular file at the same path is kept.
#[test]
fn only_the_marker_beside_a_symlink_removal_is_dropped() {
    let mut sim = Sim::new();
    let l = sim.p("l");
    let marker = |sim: &mut Sim, ino| {
        sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
            inode: InodeRef::new(1, ino),
            path: sim.p("l"),
            kind: FileKind::Regular,
            mode: 0,
        }))
    };
    sim.emit(CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved {
        target: "/elsewhere".into(),
        path: l.clone(),
    }));
    marker(&mut sim, 7);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        inode: InodeRef::new(1, 8),
        path: l.clone(),
        kind: FileKind::Regular,
        mode: 0o100644,
    }));
    marker(&mut sim, 8);
    let refs: Vec<&CaptureEvent> = sim.events.iter().collect();
    assert_eq!(
        crate::plan::symlink_removal_markers(&refs),
        vec![EventId(2)],
        "{:#?}",
        sim.events
    );
}

/// Review item 2: `mknod n c 1 3 && rm n` in one command. The helper
/// journals the node's Create, so the node is scratch: undo makes
/// nothing, even with the removal's capture journaled.
#[test]
fn device_made_and_removed_in_the_command_is_scratch() {
    let mut sim = Sim::new();
    let p = sim.p("n");
    let node = InodeRef::new(1, 5);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        inode: node,
        path: p.clone(),
        kind: FileKind::CharDevice,
        mode: 0o020666,
    }));
    sim.emit(device_unlink(p.clone(), node));
    sim.emit(device_meta(p.clone(), node, 0x103));
    let nodes = sim.plan_nodes();
    assert!(nodes.is_empty(), "{nodes:#?}");
    assert!(sim.undo_with_mknod().is_empty());
    assert!(std::fs::symlink_metadata(&p).is_err());
}

/// Review round 3, item 5: a mode-0 marker journaled before the
/// SymlinkRemoved belongs to an earlier entry at the path (here a file
/// whose removal the kernel tier could not stat) and is kept.
#[test]
fn marker_before_a_symlink_removal_is_kept() {
    let mut sim = Sim::new();
    let l = sim.p("l");
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(1, 7),
        path: l.clone(),
        kind: FileKind::Regular,
        mode: 0,
    }));
    sim.emit(CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved {
        target: "/elsewhere".into(),
        path: l.clone(),
    }));
    let refs: Vec<&CaptureEvent> = sim.events.iter().collect();
    assert!(crate::plan::symlink_removal_markers(&refs).is_empty());
}

/// Review round 3, item 2: a removed symlink whose target is unknown
/// (empty) is refused; undo makes neither a link nor a regular file.
#[test]
fn symlink_removal_with_unknown_target_is_refused() {
    use crate::inverse::InverseOp;
    let mut sim = Sim::new();
    let l = sim.p("l");
    sim.emit(CaptureEventKind::TreeOp(TreeOp::SymlinkRemoved {
        target: String::new(),
        path: l.clone(),
    }));
    let nodes = sim.plan_nodes();
    assert_eq!(nodes.len(), 1, "{nodes:#?}");
    assert!(
        matches!(&nodes[0].op, InverseOp::Refuse { class, .. } if class == "symlink-target-unknown"),
        "{nodes:#?}"
    );
    sim.undo();
    assert!(std::fs::symlink_metadata(&l).is_err());
}

fn device_pairs(sim: &Sim) -> Vec<(EventId, u64)> {
    let refs: Vec<&CaptureEvent> = sim.events.iter().collect();
    let mut pairs: Vec<(EventId, u64)> = crate::plan::pair_device_nodes(&refs)
        .into_iter()
        .map(|(id, d)| (id, d.rdev))
        .collect();
    pairs.sort();
    pairs
}

#[test]
fn dir_rename_over_a_deleted_entry_still_refuses_that_entry() {
    // `mv k t/x; rm t/x` (uncaptured), `mv m d/x; mv d t` with t empty by
    // then. The rename carries d/x onto t/x; k's history must still end
    // in a refusal, with no empty `k` put back.
    let mut sim = Sim::new();
    sim.seed_file("k", b"k\n", 0o644);
    sim.seed_file("m", b"m\n", 0o644);
    sim.seed_dir("t", 0o755);
    sim.seed_dir("d", 0o755);
    sim.snapshot();
    sim.mv("k", "t/x");
    sim.rm_uncaptured("t/x");
    sim.mv("m", "d/x");
    let (d, t) = (sim.p("d"), sim.p("t"));
    let inode = Sim::inode_of(&d);
    std::fs::rename(&d, &t).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Rename {
        from: d,
        to: t,
        inode,
    }));
    let nodes = sim.plan_nodes();
    assert!(
        nodes
            .iter()
            .any(|n| matches!(n.op, crate::inverse::InverseOp::Refuse { .. })),
        "{nodes:#?}"
    );
    let k = sim.p("k");
    assert!(
        !nodes.iter().any(|n| matches!(
            &n.op,
            crate::inverse::InverseOp::Rename { to, .. } if *to == k
        )),
        "{nodes:#?}"
    );
}

#[test]
fn reverse_rename_into_unseen_removed_parent_is_private_and_reported() {
    // `mv d/f x; rmdir d`, the rmdir not interposed: d's mode is unknown.
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o700);
    sim.seed_file("d/f", b"f\n", 0o600);
    sim.snapshot();
    sim.mv("d/f", "x");
    std::fs::remove_dir(sim.p("d")).unwrap();
    let log = sim.undo();
    assert_no_failures(&log);
    assert_eq!(
        std::fs::read(sim.p("d/f")).unwrap(),
        b"f\n",
        "{}",
        log.join("\n")
    );
    let m = std::fs::metadata(sim.p("d")).unwrap();
    assert_eq!(m.mode() & 0o777, 0o700, "{}", log.join("\n"));
    assert!(
        log.iter().any(|l| l.contains("0700")),
        "not reported\n{}",
        log.join("\n")
    );
}

// Re-review of #205 at 6cf28b3.

#[test]
fn dual_tier_moved_empty_dir_then_rm_rf_restores_source() {
    // `mv p build/p; rm -rf build`, p an empty directory, both tiers
    // reporting every unlink.
    let mut sim = Sim::new();
    sim.seed_dir("p", 0o700);
    sim.seed_dir("build", 0o755);
    sim.seed_file("build/out.o", b"o\n", 0o644);
    let before = sim.snapshot();
    sim.mv("p", "build/p");
    let build = sim.p("build");
    rm_rf_dual_tier(&mut sim, &build);
    assert_restored(&sim, &before);
}

fn dual_tier_moved_fifo_plan() -> (Sim, Vec<String>) {
    // `mv p build/p; rm -rf build`, p a fifo, both tiers reporting its
    // unlink with its kind.
    let mut sim = Sim::new();
    sim.seed_dir("build", 0o755);
    let c = std::ffi::CString::new(sim.p("p").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o640) }, 0);
    sim.mv("p", "build/p");
    let fifo = sim.p("build/p");
    let m = std::fs::symlink_metadata(&fifo).unwrap();
    for inode in [InodeRef::new(0, 0), InodeRef::new(m.dev(), m.ino())] {
        sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
            inode,
            path: fifo.clone(),
            kind: FileKind::Fifo,
            mode: m.mode(),
        }));
    }
    std::fs::remove_file(&fifo).unwrap();
    let log = sim.undo_with_mknod();
    (sim, log)
}

/// The helper's mknod, done in-process: fifos need no privilege.
struct LocalMknod;

impl crate::executor::PrivilegedOpRouter for LocalMknod {
    fn chown(&self, _: &Path, _: u32, _: u32, _: bool) -> crate::executor::PrivilegedOpOutcome {
        crate::executor::PrivilegedOpOutcome::Applied
    }

    fn mknod(
        &self,
        path: &Path,
        mode: u32,
        _: u64,
        _: Option<&crate::metadata::DeviceNode>,
    ) -> crate::executor::PrivilegedOpOutcome {
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), (mode & 0o777) as _) }, 0);
        crate::executor::PrivilegedOpOutcome::Applied
    }
}

#[test]
fn dual_tier_moved_fifo_is_recreated_once() {
    let (sim, log) = dual_tier_moved_fifo_plan();
    assert_no_failures(&log);
    assert!(
        std::fs::symlink_metadata(sim.p("p"))
            .unwrap()
            .file_type()
            .is_fifo(),
        "{}",
        log.join("\n")
    );
}

#[test]
fn kqueue_order_dir_removal_before_its_children_restores_the_private_dir() {
    // #214 on FreeBSD: kqueue can deliver a directory's NOTE_DELETE
    // before its children's, so the directory's Unlink is journaled
    // first and its RecreatePath lands after the child restores in
    // the plan. EnsureDir puts the directory back, at its journaled
    // 0700, ahead of them.
    let mut sim = Sim::new();
    sim.seed_dir("junk", 0o700);
    sim.seed_file("junk/a", b"a\n", 0o600);
    let before = sim.snapshot();
    let dir = sim.p("junk");
    let file = sim.p("junk/a");
    let dm = std::fs::symlink_metadata(&dir).unwrap();
    let fm = std::fs::symlink_metadata(&file).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(dm.dev(), dm.ino()),
        path: dir.clone(),
        kind: FileKind::Directory,
        mode: dm.mode(),
    }));
    sim.pre_image(&file, FilePreImageSource::Other);
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(fm.dev(), fm.ino()),
        path: file.clone(),
        kind: FileKind::Regular,
        mode: fm.mode(),
    }));
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    assert_restored(&sim, &before);
}

#[test]
fn file_moved_into_new_dir_then_rm_rf_with_a_marker_rmdir_leaves_no_stray_dir() {
    // #215 as the LSM tier journals it: the helper holds no fd on a
    // directory made mid-command, so its rmdir races and arrives as a
    // marker with the wire's Regular default. The born directory's mode
    // comes from its mkdir instead.
    let mut sim = Sim::new();
    sim.seed_dir("existing", 0o755);
    sim.seed_file("existing/f", b"f\n", 0o644);
    let before = sim.snapshot();
    sim.recorded_mkdir("d");
    sim.mv("existing/f", "d/");
    let d = sim.p("d");
    let f = sim.p("d/f");
    let fm = std::fs::symlink_metadata(&f).unwrap();
    let dm = std::fs::symlink_metadata(&d).unwrap();
    sim.pre_image(&f, FilePreImageSource::Other);
    std::fs::remove_file(&f).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(fm.dev(), fm.ino()),
        path: f,
        kind: FileKind::Regular,
        mode: fm.mode(),
    }));
    std::fs::remove_dir(&d).unwrap();
    sim.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode: InodeRef::new(dm.dev(), dm.ino()),
        path: d,
        kind: FileKind::Regular,
        mode: 0o100644,
    }));
    assert_restored(&sim, &before);
}

#[test]
fn file_moved_into_new_dir_then_rm_rf_leaves_no_stray_dir() {
    // #215: `mkdir d; mv existing/f d/; rm -rf d`. The file comes back
    // to existing/f and `d`, born in the command, is gone again.
    let mut sim = Sim::new();
    sim.seed_dir("existing", 0o755);
    sim.seed_file("existing/f", b"f\n", 0o644);
    let before = sim.snapshot();
    sim.recorded_mkdir("d");
    sim.mv("existing/f", "d/");
    sim.rm_rf("d");
    assert_restored(&sim, &before);
}

// L5: shapes that appear once the shim journals open64, mkdir and rmdir.

#[test]
fn scratch_file_moved_inside_new_dir_then_dir_removed_leaves_nothing() {
    // pip's wheel cache: `mkdir w; echo x > w/t; mv w/t w/x; rm -rf w`.
    let mut sim = Sim::new();
    sim.seed_file("keep", b"k\n", 0o644);
    let before = sim.snapshot();
    sim.mkdir("w");
    sim.write("w/t", b"x\n");
    sim.mv("w/t", "w/x");
    sim.rm_rf("w");
    assert_restored(&sim, &before);
}

#[test]
fn scratch_file_moved_then_removed_in_existing_dir_leaves_no_stray() {
    // `echo x > d/t; mv d/t d/x; rm d/x` with d pre-existing.
    let mut sim = Sim::new();
    sim.seed_dir("d", 0o755);
    sim.seed_file("d/keep", b"k\n", 0o644);
    let before = sim.snapshot();
    sim.write("d/t", b"x\n");
    sim.mv("d/t", "d/x");
    sim.rm_rf("d/x");
    assert_restored(&sim, &before);
}

#[test]
fn scratch_file_carried_by_its_dirs_rename_then_removed_leaves_nothing() {
    // Review round 4, item 4: `mkdir w; echo x > w/t; mv w w2; rm -rf w2`.
    // w/t moved with its directory, not by a rename of its own; it is
    // still scratch.
    let mut sim = Sim::new();
    sim.seed_file("keep", b"k\n", 0o644);
    let before = sim.snapshot();
    sim.mkdir("w");
    sim.write("w/t", b"x\n");
    sim.mv("w", "w2");
    sim.rm_rf("w2");
    let nodes = sim.plan_nodes();
    assert!(
        !nodes
            .iter()
            .any(|n| matches!(n.op, crate::inverse::InverseOp::RestoreContent { .. })),
        "{nodes:#?}"
    );
    assert_restored(&sim, &before);
}

fn undo_two(s: &Sim, split: usize, dry_run: bool) -> Vec<crate::ExecutionReport> {
    undo_commands(s, &[split], dry_run)
}

fn undo_commands(s: &Sim, splits: &[usize], dry_run: bool) -> Vec<crate::ExecutionReport> {
    use crate::orchestrator::{UndoOptions, run_undo_request};

    let mut commands = Vec::new();
    let mut start = 0;
    for end in splits.iter().copied().chain([s.events.len()]) {
        let mut command = command_record();
        command.command.seq += commands.len() as u64;
        let mut events = s.events[start..end].to_vec();
        for event in &mut events {
            event.command = command.command;
        }
        commands.push((command, events));
        start = end;
    }
    run_undo_request(
        commands.into_iter().rev(),
        &s.store,
        &s.blobs,
        &LiveStateProbe::new(),
        |_| FileExecutor::new(&s.blobs),
        &UndoOptions {
            dry_run,
            ..Default::default()
        },
    )
}

fn assert_request_refused(reports: &[crate::ExecutionReport], class: &str) {
    let records: Vec<_> = reports.iter().flat_map(|report| &report.records).collect();
    assert!(
        records.iter().any(|r| matches!(
            &r.op, crate::InverseOp::Refuse { class: found, .. } if found == class
        )),
        "{reports:#?}"
    );
    assert!(
        !records.iter().any(|r| matches!(
            r.outcome_kind,
            OutcomeKind::Applied | OutcomeKind::WouldApply
        )),
        "{reports:#?}"
    );
}

#[test]
fn older_create_is_visible_at_its_original_name_after_projecting_a_newer_rename() {
    let mut s = Sim::new();
    s.mkdir("d");
    s.write("d/f", b"bytes");
    let split = s.events.len();
    s.mv("d/f", "out");
    let post = s.snapshot();
    let dry = undo_two(&s, split, true);
    assert!(
        dry.iter().all(crate::ExecutionReport::fully_applied),
        "{dry:#?}"
    );
    assert_eq!(dry.iter().map(|r| r.records.len()).sum::<usize>(), 3);
    assert_eq!(s.snapshot(), post);
    let real = undo_two(&s, split, false);
    assert!(
        real.iter().all(crate::ExecutionReport::fully_applied),
        "{real:#?}"
    );
    assert!(s.snapshot().is_empty());
}

#[test]
fn undo_prunes_its_empty_staging_parents_in_one_or_two_commands() {
    for split in [false, true] {
        let mut s = Sim::new();
        s.seed_file("f", b"bytes", 0o644);
        let before = s.snapshot();
        s.mkdir("d");
        let cut = s.events.len();
        s.mkdir_unseen("d/sub");
        s.mkdir_unseen("d/sub/nested");
        s.mv("f", "d/sub/nested/f");
        s.rm_rf("d/sub/nested/f");
        std::fs::remove_dir(s.p("d/sub/nested")).unwrap();
        std::fs::remove_dir(s.p("d/sub")).unwrap();
        if split {
            let post = s.snapshot();
            let dry = undo_two(&s, cut, true);
            assert!(
                dry.iter().all(crate::ExecutionReport::fully_applied),
                "{dry:#?}"
            );
            assert_eq!(s.snapshot(), post);
            let real = undo_two(&s, cut, false);
            assert!(
                real.iter().all(crate::ExecutionReport::fully_applied),
                "{real:#?}"
            );
            assert_eq!(s.snapshot(), before);
        } else {
            assert_restored(&s, &before);
        }
    }
}

#[test]
fn a_newer_mode_restore_does_not_invalidate_an_empty_directory_check() {
    use crate::StateProbe;

    let mut s = Sim::new();
    s.mkdir("d");
    let path = s.p("d");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o300)).unwrap();
    if let CaptureEventKind::TreeOp(TreeOp::Create { mode, .. }) = &mut s.events[0].kind {
        *mode = 0o40300;
    }
    let split = s.events.len();
    let probe = LiveStateProbe::new();
    let before = probe.stat(&path).unwrap().meta;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let after = probe.stat(&path).unwrap().meta;
    s.emit(CaptureEventKind::MetadataChange {
        inode: Sim::inode_of(&path),
        path,
        before,
        after,
    });
    let reports = undo_two(&s, split, false);
    assert!(
        reports.iter().all(crate::ExecutionReport::fully_applied),
        "{reports:#?}"
    );
    assert!(s.snapshot().is_empty());
}

fn nested_scratch_directory(s: &mut Sim) {
    s.recorded_mkdir("a");
    s.recorded_mkdir("a/b");
    s.mv("f", "a/b/f");
    s.rm_rf("a/b");
}

#[test]
fn nested_scratch_directory_cleanup_precedes_removal_of_its_parent() {
    let mut s = Sim::new();
    s.seed_file("f", b"bytes", 0o644);
    let before = s.snapshot();
    nested_scratch_directory(&mut s);
    assert_restored(&s, &before);
}

#[test]
fn nested_scratch_directory_cleanup_is_in_the_prepared_multi_command_plan() {
    let mut s = Sim::new();
    s.seed_file("f", b"bytes", 0o644);
    let before = s.snapshot();
    nested_scratch_directory(&mut s);
    let split = s.events.len();
    s.write("newer", b"new");
    let post = s.snapshot();
    let dry = undo_two(&s, split, true);
    assert!(
        dry.iter().all(crate::ExecutionReport::fully_applied),
        "{dry:#?}"
    );
    assert_eq!(s.snapshot(), post);
    let real = undo_two(&s, split, false);
    assert!(
        real.iter().all(crate::ExecutionReport::fully_applied),
        "{real:#?}"
    );
    assert_eq!(s.snapshot(), before, "{real:#?}");
}

#[test]
fn parallel_reverse_rename_of_parent_precedes_child_rename() {
    let mut s = Sim::new();
    s.seed_file("f", b"bytes", 0o644);
    let before = s.snapshot();
    s.mkdir("d");
    s.mv("f", "d/f");
    s.mv_walk_skipping("d", "e", Some("d/f"));
    s.mkdir("d");
    let probe = LiveStateProbe::new();
    let plan = plan(command_record(), &s.events, &probe, &s.store);
    assert!(
        plan.nodes[1].cohort < plan.nodes[2].cohort,
        "{:#?}",
        plan.nodes
    );
    let exec = FileExecutor::new(&s.blobs);
    let reports =
        Orchestrator::new(&exec, &probe).run_parallel(&plan, false, ConflictPolicy::Abort, 4);
    assert_eq!(s.snapshot(), before, "{reports:#?}");
}

#[test]
fn late_kernel_rename_with_missing_source_refuses_before_removing_parent() {
    let mut s = Sim::new();
    s.seed_file("f", b"precious", 0o644);
    s.mkdir("d");
    s.mkdir("d/sub");
    let from = s.p("f");
    let to = s.p("d/sub/f");
    let inode = Sim::inode_of(&from);
    std::fs::rename(&from, &to).unwrap();
    s.rm_rf("d/sub/f");
    // The kernel's unlink reader reported the image and unlink before
    // its rename reader reported the move into the now-absent parent.
    s.emit(CaptureEventKind::TreeOp(TreeOp::Rename { from, to, inode }));
    let path = s.p("d/sub");
    let inode = Sim::inode_of(&path);
    std::fs::remove_dir(&path).unwrap();
    s.emit(CaptureEventKind::TreeOp(TreeOp::Unlink {
        inode,
        path,
        kind: FileKind::Regular,
        mode: 0,
    }));
    let post = s.snapshot();
    for dry_run in [true, false] {
        let reports = undo_commands(&s, &[], dry_run);
        assert_request_refused(&reports, "rename-source-unavailable");
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn first_regular_unlink_without_saved_bytes_refuses_before_dispatch() {
    let mut s = Sim::new();
    s.seed_file("old", b"lost", 0o600);
    s.rm_uncaptured("old");
    s.write("new", b"unrelated");
    let post = s.snapshot();
    for dry_run in [true, false] {
        assert_request_refused(&undo_commands(&s, &[], dry_run), "file-content-uncaptured");
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn retained_child_without_mkdir_evidence_is_reported() {
    let mut s = Sim::new();
    s.mkdir("d");
    s.write_unseen("d/f", b"captured bytes");
    s.rm_rf("d");
    let post = s.snapshot();
    for dry_run in [true, false] {
        assert_request_refused(
            &undo_commands(&s, &[], dry_run),
            "unproved-retained-directory",
        );
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn retained_scratch_directory_is_reported_as_skipped() {
    let mut s = Sim::new();
    s.recorded_mkdir("d");
    s.write_unseen("d/f", b"captured bytes");
    s.rm_rf("d");
    let probe = LiveStateProbe::new();
    let plan = plan(command_record(), &s.events, &probe, &s.store);
    let exec = FileExecutor::new(&s.blobs);
    let orch = Orchestrator::new(&exec, &probe);
    for dry_run in [true, false] {
        let report = orch.run(&plan, dry_run, ConflictPolicy::Abort);
        assert!(!report.fully_applied(), "{report:#?}");
        assert!(
            report
                .records
                .iter()
                .any(|r| matches!(r.op, crate::InverseOp::RemoveBornDir { .. })
                    && r.outcome_kind == OutcomeKind::Skipped),
            "{report:#?}"
        );
    }
    assert_eq!(std::fs::read(s.p("d/f")).unwrap(), b"captured bytes");
}

#[test]
fn missing_blob_for_a_transient_file_does_not_block_unrelated_undo() {
    let mut s = Sim::new();
    s.write("tmp", b"tmp");
    s.rm_rf("tmp");
    let split = s.events.len();
    s.write("newer", b"bytes");
    s.blobs = InMemoryBlobReader::new();
    let reports = undo_two(&s, split, false);
    assert!(
        reports.iter().all(crate::ExecutionReport::fully_applied),
        "{reports:#?}"
    );
    assert!(s.snapshot().is_empty());
}

#[test]
fn pip_style_reinstall_removes_temporary_names_reintroduced_by_reverse_renames() {
    use birth_scenarios::RenameImage;
    for capture in [RenameImage::Shim, RenameImage::Helper] {
        let mut s = Sim::new();
        s.seed_dir("site/__pycache__", 0o755);
        s.seed_file("site/__pycache__/module.pyc", b"old cache", 0o644);
        s.seed_dir("site/v1.dist-info", 0o755);
        s.seed_file("site/v1.dist-info/INSTALLER", b"old installer", 0o644);
        let before = s.snapshot();
        s.mv("site", "old-site");
        s.recorded_mkdir("site");
        s.recorded_mkdir("site/__pycache__");
        s.recorded_write("site/__pycache__/module.pyc.tmp", b"new cache");
        s.recorded_move(
            "site/__pycache__/module.pyc.tmp",
            "site/__pycache__/module.pyc",
            capture,
        );
        s.recorded_mkdir("site/v2.dist-info");
        s.recorded_write("site/v2.dist-info/INSTALLER.tmp", b"new installer");
        s.recorded_move(
            "site/v2.dist-info/INSTALLER.tmp",
            "site/v2.dist-info/INSTALLER",
            capture,
        );
        s.recorded_write("site/v2.dist-info/RECORD", b"wheel record");
        s.recorded_write("site/v2.dist-info/RECORD.tmp", b"final record");
        s.recorded_move(
            "site/v2.dist-info/RECORD.tmp",
            "site/v2.dist-info/RECORD",
            capture,
        );
        s.rm_rf("old-site");
        assert_restored(&s, &before);
    }
}

#[test]
fn projected_append_truncation_keeps_the_older_content_drift_check() {
    for drift in [false, true] {
        let mut s = Sim::new();
        s.seed_file("file", b"before", 0o600);
        s.write("file", b"after");
        let CaptureEventKind::FilePreImage {
            post_content_hash, ..
        } = &mut s.events.last_mut().unwrap().kind
        else {
            unreachable!()
        };
        *post_content_hash = Some(BlobHash::from_bytes(*blake3::hash(b"after").as_bytes()));
        let split = s.events.len();
        let path = s.p("file");
        s.emit(CaptureEventKind::FileAppendPreStash {
            inode: Sim::inode_of(&path),
            path: path.clone(),
            pre_size: 5,
        });
        let post: &[u8] = if drift {
            b"drift + append"
        } else {
            b"after + append"
        };
        std::fs::write(&path, post).unwrap();
        let dry = undo_two(&s, split, true);
        assert_eq!(std::fs::read(&path).unwrap(), post);
        let real = undo_two(&s, split, false);
        for reports in [dry, real] {
            let hard = reports
                .iter()
                .flat_map(|r| &r.records)
                .any(|r| r.outcome_kind == OutcomeKind::ConflictHard);
            assert_eq!(hard, drift, "{reports:#?}");
        }
        let expected: &[u8] = if drift { b"drift" } else { b"before" };
        assert_eq!(std::fs::read(&path).unwrap(), expected);
    }
}

fn report_existing_path_as_create(s: &mut Sim, name: &str, kind: FileKind) {
    let path = s.p(name);
    s.emit(CaptureEventKind::TreeOp(TreeOp::Create {
        inode: Sim::inode_of(&path),
        mode: std::fs::symlink_metadata(&path).unwrap().mode(),
        path,
        kind,
    }));
}

#[test]
fn directory_diff_create_does_not_delete_a_carried_child() {
    let mut s = Sim::new();
    s.seed_dir("d", 0o755);
    s.seed_file("d/f", b"precious", 0o644);
    s.mv_walk_skipping("d", "e", Some("d/f"));
    report_existing_path_as_create(&mut s, "e/f", FileKind::Regular);
    s.mv("e/f", "out");
    let post = s.snapshot();
    let log = s.undo();
    assert!(
        log.iter()
            .any(|entry| entry.contains("ambiguous-generation"))
    );
    assert_eq!(s.snapshot(), post);
}

#[test]
fn directory_diff_birth_keeps_an_original_destination_image() {
    for nested in [false, true] {
        let mut s = Sim::new();
        let (parent, moved) = if nested {
            ("d/sub", "e/sub")
        } else {
            ("d", "e")
        };
        s.seed_dir(parent, 0o755);
        s.seed_file(&format!("{parent}/f"), b"precious", 0o644);
        let before = s.snapshot();
        s.mv_walk_skipping("d", "e", Some(&format!("{parent}/f")));
        report_existing_path_as_create(&mut s, moved, FileKind::Directory);
        report_existing_path_as_create(&mut s, &format!("{moved}/f"), FileKind::Regular);
        s.recorded_write(&format!("{moved}/t"), b"temp");
        s.recorded_move(
            &format!("{moved}/t"),
            &format!("{moved}/f"),
            birth_scenarios::RenameImage::Shim,
        );
        assert_restored(&s, &before);
    }
}

#[test]
fn parallel_preflight_checks_siblings_of_a_blocking_conflict() {
    let mut s = Sim::new();
    s.seed_file("a", b"orig", 0o600);
    s.mkdir("d");
    s.write("new", b"x");
    s.mv("a", "b");
    s.write_unseen("a", b"outside");
    s.write_unseen("d/later", b"outside");
    let post = s.snapshot();
    let probe = LiveStateProbe::new();
    let exec = FileExecutor::new(&s.blobs);
    let plan = plan(command_record(), &s.events, &probe, &s.store);
    for dry_run in [true, false] {
        let report =
            Orchestrator::new(&exec, &probe).run_parallel(&plan, dry_run, ConflictPolicy::Abort, 4);
        assert_request_refused(&[report], "directory-not-empty");
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn partial_undo_keeps_the_incoming_bytes_of_an_ambiguous_replacement() {
    use crate::orchestrator::{UndoOptions, run_undo_request};

    let mut s = Sim::new();
    s.seed_dir("d", 0o700);
    s.seed_file("d/f", b"original destination", 0o644);
    s.seed_file("d/tmp", b"precious incoming contents", 0o640);
    report_existing_path_as_create(&mut s, "d/tmp", FileKind::Regular);
    s.mv("d/tmp", "d/f");
    let protected = s.snapshot();
    s.recorded_write("d/independent", b"scratch");
    let post = s.snapshot();

    for dry_run in [true, false] {
        let reports = run_undo_request(
            [(command_record(), s.events.clone())],
            &s.store,
            &s.blobs,
            &LiveStateProbe::new(),
            |_| FileExecutor::new(&s.blobs),
            &UndoOptions {
                dry_run,
                allow_partial: true,
                ..Default::default()
            },
        );
        assert!(reports[0].records.iter().any(|record| {
            matches!(&record.op, crate::InverseOp::Refuse { class, .. } if class == "ambiguous-generation")
        }), "{reports:#?}");
        let dependent: Vec<_> = reports[0]
            .records
            .iter()
            .filter(|record| record.op.primary_path() == Some(s.p("d/f").as_path()))
            .collect();
        assert_eq!(dependent.len(), 2, "{reports:#?}");
        assert!(
            dependent.iter().all(|record| {
                record.outcome_kind == OutcomeKind::Skipped
                    && record.detail.as_deref() == Some("depends on a refused transfer")
            }),
            "{reports:#?}"
        );
        assert_eq!(
            s.snapshot(),
            if dry_run { &post } else { &protected }.clone()
        );
    }
}

#[test]
fn partial_undo_does_not_chmod_a_replacement_when_its_restore_blob_is_missing() {
    use crate::orchestrator::{UndoOptions, run_undo_request};

    let mut s = Sim::new();
    s.seed_file("f", b"before", 0o644);
    s.recorded_write("t", b"secret");
    std::fs::set_permissions(s.p("t"), std::fs::Permissions::from_mode(0o600)).unwrap();
    s.recorded_move("t", "f", birth_scenarios::RenameImage::Shim);
    s.blobs = InMemoryBlobReader::new();
    let post = s.snapshot();
    for dry_run in [true, false] {
        let reports = run_undo_request(
            [(command_record(), s.events.clone())],
            &s.store,
            &s.blobs,
            &LiveStateProbe::new(),
            |_| FileExecutor::new(&s.blobs),
            &UndoOptions {
                dry_run,
                allow_partial: true,
                ..Default::default()
            },
        );
        assert_request_refused(&reports, "restore-source-unavailable");
        assert!(
            reports[0].records.iter().any(|r| {
                matches!(r.op, crate::InverseOp::RestoreMetadata { .. })
                    && r.outcome_kind == OutcomeKind::Skipped
            }),
            "{reports:#?}"
        );
        assert_eq!(s.snapshot(), post);
    }
}

fn change_mode(s: &mut Sim, name: &str, mode: u32) {
    use crate::StateProbe;

    let path = s.p(name);
    let before = LiveStateProbe.stat(&path).unwrap().meta;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    let after = LiveStateProbe.stat(&path).unwrap().meta;
    s.emit(CaptureEventKind::MetadataChange {
        inode: Sim::inode_of(&path),
        path,
        before,
        after,
    });
}

fn write_with_post_hash(s: &mut Sim, bytes: &[u8]) {
    s.write("f", bytes);
    let CaptureEventKind::FilePreImage {
        post_content_hash, ..
    } = &mut s.events.last_mut().unwrap().kind
    else {
        unreachable!()
    };
    *post_content_hash = Some(BlobHash::from_bytes(*blake3::hash(bytes).as_bytes()));
}

fn append_with_pre_size(s: &mut Sim, bytes: &[u8]) {
    use std::io::Write;

    let path = s.p("f");
    s.emit(CaptureEventKind::FileAppendPreStash {
        inode: Sim::inode_of(&path),
        pre_size: std::fs::metadata(&path).unwrap().len(),
        path: path.clone(),
    });
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

#[test]
fn inaccessible_directory_cannot_hide_an_older_create() {
    let mut s = Sim::new();
    s.seed_dir("d", 0o700);
    s.write("d/f", b"made by command");
    let split = s.events.len();
    change_mode(&mut s, "d", 0);
    let access = std::fs::symlink_metadata(s.p("d/f"));
    if access.is_ok() {
        change_mode(&mut s, "d", 0o700);
        return;
    }
    assert_eq!(
        access.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    for dry_run in [true, false] {
        let reports = undo_two(&s, split, dry_run);
        let dir = s.p("d");
        let mode = std::fs::metadata(&dir).unwrap().mode() & 0o7777;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_request_refused(&reports, "path-unverified");
        assert_eq!(mode, 0);
        assert_eq!(std::fs::read(s.p("d/f")).unwrap(), b"made by command");
        if dry_run {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o0)).unwrap();
        }
    }
}

#[test]
fn unreadable_live_content_refuses_before_changing_permissions() {
    assert_unreadable_content_refused(false);
}

#[test]
fn unreadable_projected_prefix_refuses_before_changing_permissions() {
    assert_unreadable_content_refused(true);
}

fn assert_unreadable_content_refused(append: bool) {
    let mut s = Sim::new();
    s.seed_file("f", b"old", 0o644);
    write_with_post_hash(&mut s, b"after");
    let mut splits = vec![s.events.len()];
    std::fs::write(s.p("f"), b"drift").unwrap();
    if append {
        append_with_pre_size(&mut s, b"+");
        splits.push(s.events.len());
    }
    let mode = if append { 0o200 } else { 0 };
    change_mode(&mut s, "f", mode);
    let path = s.p("f");
    let access = std::fs::read(&path);
    if access.is_ok() {
        return;
    }
    assert_eq!(
        access.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    for dry_run in [true, false] {
        let reports = undo_commands(&s, &splits, dry_run);
        let actual_mode = std::fs::metadata(&path).unwrap().mode() & 0o7777;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_request_refused(&reports, "path-unverified");
        assert_eq!(actual_mode, mode);
        let expected: &[u8] = if append { b"drift+" } else { b"drift" };
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        if dry_run {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

#[test]
fn projected_rename_through_symlink_parent_removes_the_same_child() {
    let mut s = Sim::new();
    std::os::unix::fs::symlink("d", s.p("alias")).unwrap();
    let before = s.snapshot();
    s.mkdir("d");
    s.write("d/f", b"bytes");
    let split = s.events.len();
    s.mv("alias/f", "out");
    assert_two_commands_restore(&s, split, &before);
}

fn assert_two_commands_restore(s: &Sim, split: usize, before: &BTreeMap<PathBuf, Entry>) {
    let post = s.snapshot();
    let dry = undo_two(s, split, true);
    assert_eq!(s.snapshot(), post);
    let real = undo_two(s, split, false);
    for reports in [dry, real] {
        assert_eq!(reports.iter().map(|r| r.records.len()).sum::<usize>(), 3);
        assert!(
            reports.iter().all(crate::ExecutionReport::fully_applied),
            "{reports:#?}"
        );
    }
    assert_eq!(&s.snapshot(), before);
}

#[test]
fn projected_case_variant_rename_parent_identifies_a_single_directory() {
    assert_case_variant_parents_restore(false);
}

#[test]
fn case_variant_create_parent_shares_its_directory_removal() {
    assert_case_variant_parents_restore(true);
}

fn assert_case_variant_parents_restore(create_through_alias: bool) {
    let mut s = Sim::new();
    let before = s.snapshot();
    s.mkdir("d");
    if !s.p("D").exists() {
        return; // Requires a case-insensitive volume.
    }
    let split = if create_through_alias {
        s.write("D/f", b"bytes");
        let split = s.events.len();
        s.write("newer", b"unrelated bytes");
        split
    } else {
        s.write("d/f", b"bytes");
        let split = s.events.len();
        s.mv("D/f", "out");
        split
    };
    assert_two_commands_restore(&s, split, &before);
}

#[test]
fn projected_rename_recognizes_the_filesystems_case_alias() {
    assert_leaf_alias_restored("f", "F");
}

#[test]
fn projected_rename_recognizes_the_filesystems_unicode_alias() {
    assert_leaf_alias_restored("é", "e\u{301}");
}

fn assert_leaf_alias_restored(recorded: &str, alternate: &str) {
    let mut s = Sim::new();
    let before = s.snapshot();
    s.write(recorded, b"bytes");
    if !s.p(alternate).exists() {
        return; // Requires case folding or Unicode normalization on the volume.
    }
    let split = s.events.len();
    s.mv(alternate, "out");
    let post = s.snapshot();
    for dry_run in [true, false] {
        let reports = undo_two(&s, split, dry_run);
        assert!(
            reports.iter().all(crate::ExecutionReport::fully_applied),
            "{reports:#?}"
        );
        assert_eq!(
            reports
                .iter()
                .map(|report| report.records.len())
                .sum::<usize>(),
            2
        );
        assert_eq!(&s.snapshot(), if dry_run { &post } else { &before });
    }
}

#[test]
fn restored_blob_prefix_is_checked_against_the_older_post_hash() {
    let mut s = Sim::new();
    s.seed_file("f", b"old", 0o644);
    write_with_post_hash(&mut s, b"after");
    let first = s.events.len();
    std::fs::write(s.p("f"), b"drift").unwrap();
    let expected = s.snapshot();
    append_with_pre_size(&mut s, b"+");
    let second = s.events.len();
    s.write("f", b"later overwrite");
    let post = s.snapshot();
    for dry_run in [true, false] {
        let reports = undo_commands(&s, &[first, second], dry_run);
        assert!(
            reports
                .iter()
                .flat_map(|r| &r.records)
                .any(|r| r.outcome_kind == OutcomeKind::ConflictHard),
            "{reports:#?}"
        );
        assert_eq!(
            s.snapshot(),
            if dry_run {
                post.clone()
            } else {
                expected.clone()
            }
        );
    }
}

#[test]
fn short_append_source_refuses_before_the_newer_command_runs() {
    let mut s = Sim::new();
    s.seed_file("f", b"before", 0o644);
    append_with_pre_size(&mut s, b"+");
    let split = s.events.len();
    s.write("newer", b"newer");
    std::fs::write(s.p("f"), b"z").unwrap();
    let post = s.snapshot();
    for dry_run in [true, false] {
        assert_request_refused(&undo_two(&s, split, dry_run), "append-source-unverified");
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn excluded_unreadable_path_does_not_block_the_selected_undo() {
    use crate::orchestrator::{UndoOptions, compile_paths_filter, run_undo_request};

    let mut s = Sim::new();
    s.seed_dir("d", 0o755);
    s.write("d/unrelated", b"x");
    s.write("chosen", b"y");
    let dir = s.p("d");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o0)).unwrap();
    if std::fs::symlink_metadata(s.p("d/unrelated")).is_ok() {
        return; // Requires an unprivileged filesystem probe.
    }

    let run = |patterns: &[String], dry_run| {
        run_undo_request(
            [(command_record(), s.events.clone())],
            &s.store,
            &s.blobs,
            &LiveStateProbe::new(),
            |_| FileExecutor::new(&s.blobs),
            &UndoOptions {
                dry_run,
                paths_filter: compile_paths_filter(patterns).unwrap(),
                ..Default::default()
            },
        )
    };

    for dry_run in [true, false] {
        let all_paths = run(&[], dry_run);
        assert_request_refused(&all_paths, "path-unverified");
        assert!(s.p("chosen").exists());

        let reports = run(&["**/chosen".into()], dry_run);
        assert_eq!(s.p("chosen").exists(), dry_run);
        assert_eq!(reports.len(), 1, "{reports:#?}");
        assert!(reports[0].fully_applied(), "{reports:#?}");
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(std::fs::read(s.p("d/unrelated")).unwrap(), b"x");
}

fn replace_outside_journal(s: &mut Sim, bytes: &[u8]) {
    s.seed_file("temp", bytes, 0o644);
    std::fs::rename(s.p("temp"), s.p("f")).unwrap();
}

#[test]
fn renamed_replacement_with_different_content_refuses_before_dispatch() {
    let mut s = Sim::new();
    s.seed_file("f", b"original", 0o644);
    write_with_post_hash(&mut s, b"after");
    let split = s.events.len();
    replace_outside_journal(&mut s, b"drift");
    s.mv("f", "out");
    let post = s.snapshot();

    for dry_run in [true, false] {
        assert_request_refused(&undo_two(&s, split, dry_run), "post-content-mismatch");
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn unreadable_replacement_refuses_before_restoring_permissions() {
    let mut s = Sim::new();
    s.seed_file("f", b"original", 0o644);
    write_with_post_hash(&mut s, b"after");
    let split = s.events.len();
    replace_outside_journal(&mut s, b"drift");
    change_mode(&mut s, "f", 0);
    let path = s.p("f");
    let access = std::fs::read(&path);
    if access.is_ok() {
        return; // Requires an unprivileged filesystem probe.
    }
    assert_eq!(
        access.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    for dry_run in [true, false] {
        let reports = undo_two(&s, split, dry_run);
        let mode = std::fs::metadata(&path).unwrap().mode() & 0o7777;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_request_refused(&reports, "path-unverified");
        assert_eq!(mode, 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"drift");
        if dry_run {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o0)).unwrap();
        }
    }
}

fn assert_append_replacement_refused(directory: bool) {
    let mut s = Sim::new();
    s.seed_file("f", b"x", 0o644);
    append_with_pre_size(&mut s, b"+");
    let split = s.events.len();
    s.write("newer", b"x");
    if directory {
        std::fs::remove_file(s.p("f")).unwrap();
        s.seed_dir("f", 0o755);
    } else {
        replace_outside_journal(&mut s, b"unrelated");
    }
    let post = s.snapshot();

    for dry_run in [true, false] {
        assert_request_refused(&undo_two(&s, split, dry_run), "append-source-unverified");
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn append_target_replaced_with_a_directory_refuses_before_dispatch() {
    assert_append_replacement_refused(true);
}

#[test]
fn append_target_replaced_with_another_inode_refuses_before_dispatch() {
    assert_append_replacement_refused(false);
}

#[test]
fn projected_append_source_from_an_unrelated_inode_refuses_before_dispatch() {
    let mut s = Sim::new();
    s.seed_file("f", b"x", 0o644);
    append_with_pre_size(&mut s, b"+");
    let split = s.events.len();
    replace_outside_journal(&mut s, b"unrelated");
    s.write("f", b"newer write");
    let post = s.snapshot();

    for dry_run in [true, false] {
        assert_request_refused(&undo_two(&s, split, dry_run), "append-source-unverified");
        assert_eq!(s.snapshot(), post);
    }
}

#[test]
fn dangling_symlink_parent_refuses_before_dispatch() {
    let mut s = Sim::new();
    s.seed_dir("d", 0o755);
    s.seed_file("d/f", b"x", 0o644);
    std::os::unix::fs::symlink("d", s.p("link")).unwrap();
    s.mv("link/f", "out");
    let split = s.events.len();
    s.write("newer", b"x");
    std::fs::remove_dir(s.p("d")).unwrap();
    let post = s.snapshot();

    for dry_run in [true, false] {
        assert_request_refused(&undo_two(&s, split, dry_run), "path-unverified");
        assert_eq!(s.snapshot(), post);
    }
}
