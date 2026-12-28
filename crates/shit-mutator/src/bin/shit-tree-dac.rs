// SPDX-License-Identifier: AGPL-3.0-or-later

//! Snapshots a tree that a command left unreadable to its owner. This is the
//! only program of the harness that gets `cap_dac_read_search`, so it does
//! nothing else, and only for a root that the harness marked.

use anyhow::ensure;
use shit_mutator::tree::{print_json, snapshot_marked};

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2 && args[0] == "snapshot",
        "usage: shit-tree-dac snapshot ROOT"
    );
    let owner = unsafe { libc::getuid() };
    ensure!(
        owner == unsafe { libc::geteuid() },
        "must not run set-user-ID"
    );
    print_json(&snapshot_marked(args[1].as_ref(), owner)?)
}
