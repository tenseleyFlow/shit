// SPDX-License-Identifier: AGPL-3.0-or-later

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Output};

fn reader(command: &str, root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shit-tree-dac"))
        .arg(command)
        .arg(root)
        .output()
        .expect("run shit-tree-dac")
}

#[test]
fn reads_only_a_root_that_the_harness_marked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("tree");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("file"), b"bytes").unwrap();

    for unmarked in [&root, temp.path(), Path::new("/"), Path::new("/etc")] {
        let output = reader("snapshot", unmarked);
        assert!(!output.status.success(), "{} was read", unmarked.display());
        assert!(output.stdout.is_empty());
    }

    let meta = root.metadata().unwrap();
    fs::write(
        temp.path().join("tree.shit-diff-root"),
        format!("{}:{}\n", meta.dev(), meta.ino()),
    )
    .unwrap();
    let output = reader("snapshot", &root);
    assert!(output.status.success());
    let plain = Command::new(env!("CARGO_BIN_EXE_shit-tree"))
        .arg("snapshot")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(output.stdout, plain.stdout);

    for other in ["diff", "classify"] {
        assert!(!reader(other, &root).status.success());
    }
}
