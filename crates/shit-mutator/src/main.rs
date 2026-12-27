// SPDX-License-Identifier: AGPL-3.0-or-later

mod mutation;

use std::collections::BTreeMap;
use std::ffi::CString;

use std::fs::{self, File, FileTimes};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use serde::Serialize;

#[derive(Debug, Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Profile {
    Create,
    Write,
    Append,
    TruncateFd,
    TruncatePath,
    Unlink,
    Rename,
    RenameOver,
    Exchange,
    Mkdir,
    Rmdir,
    Hardlink,
    Symlink,
    SymlinkBytes,
    Chmod,
    Chown,
    Utimes,
    XattrSet,
    XattrRemove,
    Acl,
    Mmap,
    Mkfifo,
    Tmpfile,
    CopyFileRange,
    ChildWrite,
    RemovedCwd,
    Mixed,
    LargeTree,
}

#[derive(Parser)]
struct Args {
    #[arg(long)]
    seed: u64,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=4096))]
    ops: u16,
    #[arg(long)]
    root: PathBuf,
    #[arg(long, value_enum)]
    profile: Profile,
    /// Populate an empty root without executing the command.
    #[arg(long, conflicts_with = "only")]
    prepare: bool,
    /// Run one operation by its zero-based index in the original plan.
    #[arg(long, value_parser = clap::value_parser!(u16))]
    only: Option<u16>,
}

#[derive(Debug)]
struct Action {
    index: u16,
    op: Profile,
    path: CString,
    other: CString,
    bytes: [u8; 4],
    offset: u64,
}

impl Action {
    fn new(index: u16, op: Profile, value: u64) -> Self {
        use Profile::*;
        let path = match op {
            Write | Append | TruncateFd | TruncatePath | Chmod | Utimes | Mmap | ChildWrite => {
                format!("data-{}", value % 4)
            }
            Rmdir | RemovedCwd => format!("dir-{index}"),
            _ => format!("node-{index}"),
        };
        Self {
            index,
            op,
            path: CString::new(path).unwrap(),
            other: CString::new(format!("other-{index}")).unwrap(),
            bytes: (value as u32).to_le_bytes(),
            offset: (value >> 32) % 8,
        }
    }

    fn path(&self) -> &str {
        self.path.to_str().unwrap()
    }

    fn other(&self) -> &str {
        self.other.to_str().unwrap()
    }
}

fn plan(seed: u64, profile: Profile, ops: u16) -> Vec<Action> {
    // SplitMix64 fixes the seed-to-plan mapping across libcs and platforms.
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    };
    let operations = &Profile::value_variants()[..Profile::value_variants().len() - 2];
    (0..ops)
        .map(|index| {
            let op = match profile {
                Profile::Mixed | Profile::LargeTree => {
                    operations[(next() % operations.len() as u64) as usize]
                }
                op => op,
            };
            Action::new(index, op, next())
        })
        .collect()
}

fn prepare(plan: &[Action], root: &Path, profile: Profile) -> Result<()> {
    use Profile::*;
    fs::create_dir_all(root)?;
    if root.read_dir()?.next().is_some() {
        bail!("fixture root must be empty: {}", root.display());
    }

    let mut paths = BTreeMap::new();
    const DATA: &[u8] = b"original 0123456789 abcdefghijkl\n";
    for action in plan {
        match action.op {
            Create | Mkdir | Symlink | SymlinkBytes | Mkfifo | Tmpfile => {}
            Rmdir | RemovedCwd => {
                paths.insert(action.path(), None);
            }
            _ => {
                paths.insert(action.path(), Some(DATA));
            }
        }
        if matches!(
            action.op,
            RenameOver | Exchange | RemovedCwd | CopyFileRange
        ) {
            paths.insert(action.other(), Some(b"other 0123456789 abcdefghijklmn\n"));
        }
    }
    for (path, data) in paths {
        let path = root.join(path);
        if let Some(data) = data {
            fs::write(&path, data)?;
        } else {
            fs::create_dir(&path)?;
        }
        fix_mtime(&path)?;
    }
    if matches!(profile, LargeTree) {
        for index in 0..12_000 {
            fs::write(root.join(format!("baseline-{index:05}")), b"baseline\n")?;
        }
    }
    for action in plan {
        if matches!(action.op, XattrSet | XattrRemove) {
            mutation::seed_xattr(&root.join(action.path()))?;
        }
    }
    fix_mtime(root)?;
    Ok(())
}

fn fix_mtime(path: &Path) -> io::Result<()> {
    let time = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    File::open(path)?.set_times(FileTimes::new().set_accessed(time).set_modified(time))
}

#[derive(Debug, Serialize)]
struct Entry {
    index: u16,
    operation: Profile,
    syscall: &'static str,
    args: Vec<String>,
    errno: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped: Option<&'static str>,
}

impl Entry {
    fn result(&mut self, result: io::Result<()>) {
        if let Err(err) = result {
            self.errno = err.raw_os_error().unwrap_or(libc::EIO);
        }
    }
}

fn run(plan: &[Action], only: Option<u16>) -> Vec<Entry> {
    let mut log = Vec::<Entry>::new();
    let mut pending: Option<(usize, mutation::Child)> = None;
    for action in plan
        .iter()
        .filter(|action| only.is_none_or(|i| i == action.index))
    {
        let previous_gate = pending.as_ref().map(|(_, child)| child.gate_fd());
        let (entry, child) = mutation::apply(action, previous_gate);
        if let Some((index, child)) = pending.take() {
            log[index].result(child.finish());
        }
        if let Some(child) = child {
            pending = Some((log.len(), child));
        }
        log.push(entry);
    }
    if let Some((index, child)) = pending {
        // A final or isolated child still runs after its parent's next filesystem operation.
        let _ = fs::symlink_metadata(".");
        log[index].result(child.finish());
    }
    log
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.only.is_some_and(|i| i >= args.ops) {
        bail!("--only must be less than --ops");
    }
    let plan = plan(args.seed, args.profile, args.ops);
    if args.prepare {
        return prepare(&plan, &args.root, args.profile).context("prepare fixture");
    }
    mutation::check_shim()?;
    std::env::set_current_dir(&args.root).context("enter fixture")?;
    let mut out = BufWriter::new(io::stdout().lock());
    for entry in run(&plan, args.only) {
        serde_json::to_writer(&mut out, &entry)?;
        writeln!(out)?;
    }
    out.flush()?;
    Ok(())
}
