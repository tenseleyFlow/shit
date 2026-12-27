// SPDX-License-Identifier: AGPL-3.0-or-later

//! AU01.A engine-wire integration tests.
//!
//! Compiled only on BSDs; gated behind `#[ignore]` because they
//! require:
//!   - `/sbin/zfs` installed
//!   - a writable ZFS-backed dir at `SHIT_ZFS_TEST_DIR`
//!   - root (sudo / doas) to take snapshots and clone
//!
//! Driven by `tests/smoke/zfs-clone-engine-fbsd.sh`, which sets up
//! the dataset and invokes:
//!
//!   cargo test -p shit-capture --test zfs_clone_e2e -- \
//!     --ignored --nocapture
//!
//! under privilege.

#![cfg(any(
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly",
))]

use shit_capture::cow::zfs_clone::capture_zfs_clone;
use shit_capture::{CaptureOpts, CowEngine, CowTier, DefaultEngine};
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

fn require_env(var: &str) -> PathBuf {
    let v = std::env::var(var).unwrap_or_else(|_| {
        panic!("test requires {var} env var pointing to a writable ZFS-backed dir")
    });
    PathBuf::from(v)
}

#[test]
#[ignore]
fn capture_zfs_clone_returns_zfs_clone_tier_with_matching_bytes() {
    let src_dir = require_env("SHIT_ZFS_TEST_DIR");
    let blob_root = tempfile::tempdir_in(&src_dir).unwrap();
    let src_path = src_dir.join(format!("au01a-engine-{}.txt", std::process::id()));
    let payload = b"AU01.A engine-wire test content\n".repeat(64);

    {
        let mut f = File::create(&src_path).unwrap();
        f.write_all(&payload).unwrap();
        f.flush().unwrap();
    }
    let f = File::open(&src_path).unwrap();

    let outcome = capture_zfs_clone(f.as_raw_fd(), &src_path, blob_root.path())
        .expect("capture_zfs_clone failed");

    assert_eq!(
        outcome.tier,
        CowTier::ZfsClone,
        "expected ZfsClone tier, got {:?}",
        outcome.tier
    );

    let expected = shit_planner::BlobHash::from_bytes(*blake3::hash(&payload).as_bytes());
    assert_eq!(
        outcome.hash, expected,
        "captured blob hash != streaming hash"
    );

    let store = shit_store::BlobStore::open(blob_root.path()).unwrap();
    let bytes = store.get(outcome.hash).unwrap();
    assert_eq!(bytes, payload);

    std::fs::remove_file(&src_path).ok();
}

#[test]
#[ignore]
fn default_engine_picks_zfs_clone_on_zfs_backed_source() {
    let src_dir = require_env("SHIT_ZFS_TEST_DIR");
    let blob_root = tempfile::tempdir_in(&src_dir).unwrap();
    let src_path = src_dir.join(format!("au01a-default-{}.txt", std::process::id()));
    std::fs::write(&src_path, b"default engine zfs pick").unwrap();
    let f = File::open(&src_path).unwrap();

    let engine = DefaultEngine::new();
    let outcome = engine
        .capture(
            f.as_raw_fd(),
            &src_path,
            blob_root.path(),
            CaptureOpts::default(),
        )
        .expect("default engine capture failed");

    assert_eq!(
        outcome.tier,
        CowTier::ZfsClone,
        "DefaultEngine should pick ZfsClone first on ZFS; got {:?}",
        outcome.tier
    );

    std::fs::remove_file(&src_path).ok();
}

#[cfg(target_os = "freebsd")]
#[test]
#[ignore = "needs a writable ZFS fixture and permission to mount nullfs"]
fn snapshot_reader_rejects_nullfs_at_root_and_below_it() {
    use shit_capture::zfs_snapshot::{
        SnapshotId, SnapshotReadError, SystemZfs, Taken, ZfsOps, open_in_snapshot,
    };
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;

    struct Snapshot(SnapshotId);
    impl Drop for Snapshot {
        fn drop(&mut self) {
            let _ = SystemZfs.destroy(&self.0);
        }
    }

    struct Mount<'a>(&'a Path);
    impl Drop for Mount<'_> {
        fn drop(&mut self) {
            let _ = Command::new("/sbin/umount").arg(self.0).status();
        }
    }

    let zfs_dir = require_env("SHIT_ZFS_TEST_DIR").canonicalize().unwrap();
    let fixture = tempfile::tempdir_in(&zfs_dir).unwrap();
    let overlay = tempfile::tempdir().unwrap();
    std::fs::write(overlay.path().join("sentinel"), b"unrelated").unwrap();
    let dataset = SystemZfs.dataset_for(fixture.path()).unwrap().unwrap();
    let live = fixture.path().join("sentinel");
    std::fs::write(&live, b"snapshotted").unwrap();
    let id = SnapshotId {
        dataset: dataset.name,
        name: format!("shit-nullfs-{}", std::process::id()),
    };
    SystemZfs.snapshot(&id).unwrap();
    let _snapshot = Snapshot(id.clone());
    let taken = Taken {
        id,
        dev: live.metadata().unwrap().dev(),
        mountpoint: dataset.mountpoint,
        verify_mount: true,
    };
    let snap_root = taken.path_in_snapshot(&taken.mountpoint).unwrap();
    let snap_subdir = taken.path_in_snapshot(fixture.path()).unwrap();
    let snap_file = open_in_snapshot(&taken, &live, None).unwrap();
    assert_eq!(
        shit_capture::zfs_snapshot::hash_stream(snap_file.file)
            .unwrap()
            .1,
        11
    );

    for (target, path) in [
        (snap_subdir.as_path(), live.as_path()),
        (
            snap_root.as_path(),
            taken.mountpoint.join("sentinel").as_path(),
        ),
    ] {
        let status = Command::new("/sbin/mount_nullfs")
            .args(["-o", "ro"])
            .arg(overlay.path())
            .arg(target)
            .status()
            .unwrap();
        assert!(status.success(), "nullfs mount on {}", target.display());
        let _mount = Mount(target);
        let opened = open_in_snapshot(&taken, path, None);
        assert!(
            matches!(opened, Err(SnapshotReadError::MountTransition(_))),
            "{opened:?}"
        );
    }
}
