// SPDX-License-Identifier: AGPL-3.0-or-later

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Result, ensure};
use serde_json::Value;

const FIXED: [&str; 22] = [
    "nested",
    "nested-newer",
    "implicit",
    "implicit-split",
    "pip-shape",
    "carried-move",
    "carried-replace",
    "directory-atomic-split",
    "r3-alias",
    "r3-case",
    "r3-case-image",
    "r3-case-deep-image",
    "r3-nested",
    "r3-nested-image",
    "r3-back",
    "r3-back-image",
    "r3-image-split",
    "r3-image-split-after",
    "r3-reuse",
    "r3-reuse-split",
    "tempdir-transfer",
    "tempdir-transfer-split",
];

fn mutator(profile: &str, seed: u64, extra: &[&str]) -> Result<Vec<Value>> {
    let output = Command::new(env!("CARGO_BIN_EXE_shit-mutator"))
        .args(["--profile", profile, "--ops", "6", "--seed"])
        .arg(seed.to_string())
        .args(extra)
        .output()?;
    ensure!(
        output.status.success(),
        "{profile} {seed}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::Deserializer::from_slice(&output.stdout)
        .into_iter()
        .collect::<std::result::Result<_, _>>()?)
}

fn folds_names(root: &Path) -> Result<bool> {
    fs::write(root.join("caf\u{e9}"), b"")?;
    let folds = root.join("CAFE\u{301}").exists();
    fs::remove_file(root.join("caf\u{e9}"))?;
    Ok(folds)
}

/// Runs every command of a case and returns its log, or nothing when the
/// temporary directory cannot hold it.
fn run(
    profile: &str,
    seed: u64,
    commands: &[&str],
) -> Result<Option<(tempfile::TempDir, Vec<Value>)>> {
    let mut shape = vec!["--shape"];
    shape.extend(commands);
    let shape = mutator(profile, seed, &shape)?.remove(0);
    let root = tempfile::tempdir()?;
    if shape["casefold"] == true && !folds_names(root.path())? {
        return Ok(None);
    }
    let path = root.path().to_str().unwrap();
    let mut common = vec!["--root", path];
    common.extend(commands);
    mutator(profile, seed, &[&common[..], &["--prepare"]].concat())?;
    let ranges = shape["commands"].as_array().unwrap();
    let mut log = Vec::new();
    for (index, range) in ranges.iter().enumerate() {
        let command = (index + 1).to_string();
        let entries = mutator(
            profile,
            seed,
            &[&common[..], &["--command", &command]].concat(),
        )?;
        let expected = range[0].as_u64().unwrap()..range[1].as_u64().unwrap();
        assert!(
            entries
                .iter()
                .map(|entry| entry["index"].as_u64().unwrap())
                .eq(expected)
        );
        log.extend(entries);
    }
    for entry in &log {
        assert_eq!(entry["errno"], 0, "{profile} {seed}: {entry}");
    }
    Ok(Some((root, log)))
}

/// Gives access back so the temporary directory can be removed.
fn unlock(root: &Path) -> Result<()> {
    let status = Command::new("chmod")
        .args(["-R", "u+rwX"])
        .arg(root)
        .status()?;
    ensure!(status.success(), "chmod failed");
    Ok(())
}

#[test]
fn every_review_sequence_runs() -> Result<()> {
    for profile in FIXED {
        run(profile, 0, &[])?;
    }
    Ok(())
}

#[test]
fn review_sequences_leave_the_expected_trees() -> Result<()> {
    let (root, _) = run("implicit-split", 0, &[])?.unwrap();
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    assert_eq!(fs::read_dir(root.path().join("d"))?.count(), 0);

    let (root, _) = run("r3-reuse-split", 0, &[])?.unwrap();
    assert_eq!(fs::read(root.path().join("out"))?, b"new\n");
    assert_eq!(fs::read(root.path().join("e/f"))?, b"precious\n");

    let (root, _) = run("tempdir-transfer", 0, &[])?.unwrap();
    assert_eq!(fs::read(root.path().join("dest"))?, b"new binary\n");
    assert!(!root.path().join("tmp").exists());
    Ok(())
}

#[test]
fn seeded_sequences_run_for_many_seeds_and_repeat_exactly() -> Result<()> {
    for profile in [
        "dir-churn",
        "uncaptured-step",
        "repeat-path",
        "access",
        "names",
    ] {
        for seed in 0..25 {
            let commands: &[&str] = if seed % 2 == 0 {
                &[]
            } else {
                &["--commands", "3"]
            };
            let mut logs = Vec::new();
            for _ in 0..2 {
                let Some((root, mut log)) = run(profile, seed, commands)? else {
                    continue;
                };
                unlock(root.path())?;
                // The file system decides which inode a new file gets.
                for entry in &mut log {
                    entry.as_object_mut().unwrap().remove("inode_reused");
                }
                logs.push(log);
            }
            assert!(logs.windows(2).all(|pair| pair[0] == pair[1]));
        }
    }
    Ok(())
}

#[test]
fn a_recreated_file_reports_whether_it_reused_the_inode() -> Result<()> {
    let (_root, log) = run("uncaptured-step", 0, &[])?.unwrap();
    assert_eq!(log[1]["operation"], "unlink");
    assert_eq!(log[1]["uncaptured"], true);
    assert!(log[2]["inode_reused"].is_boolean());
    Ok(())
}

#[test]
fn independent_profiles_split_into_commands() -> Result<()> {
    let split = run("mixed", 19, &["--commands", "3"])?;
    let whole = run("mixed", 19, &[])?;
    assert_eq!(split.unwrap().1, whole.unwrap().1);
    Ok(())
}
