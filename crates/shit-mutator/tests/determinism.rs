// SPDX-License-Identifier: AGPL-3.0-or-later

use std::path::Path;
use std::process::Command;

use anyhow::Result;
use serde_json::Value;

fn run(root: &Path, seed: &str, profile: &str, ops: &str) -> Result<Vec<Value>> {
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_shit-mutator"));
        cmd.args(["--seed", seed, "--profile", profile, "--ops", ops, "--root"])
            .arg(root);
        cmd
    };
    let setup = command().arg("--prepare").output()?;
    assert!(
        setup.status.success(),
        "{}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let log = command().output()?;
    assert!(
        log.status.success(),
        "{}",
        String::from_utf8_lossy(&log.stderr)
    );
    Ok(serde_json::Deserializer::from_slice(&log.stdout)
        .into_iter()
        .collect::<std::result::Result<_, _>>()?)
}

#[test]
fn seed_reproduces_operation_log() -> Result<()> {
    let root = tempfile::tempdir()?;
    let first = run(&root.path().join("first"), "19", "mixed", "40")?;
    let second = run(&root.path().join("second"), "19", "mixed", "40")?;
    let other = run(&root.path().join("other"), "20", "mixed", "40")?;
    assert_eq!(first.len(), 40);
    assert_eq!(first, second);
    assert_ne!(first, other);
    Ok(())
}

#[test]
fn consecutive_children_wait_for_their_parents_next_operation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let log = run(root.path(), "19", "child-write", "3")?;
    assert_eq!(log.len(), 3);
    for entry in log {
        assert_eq!(entry["errno"], 0);
    }
    Ok(())
}
