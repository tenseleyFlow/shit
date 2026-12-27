// SPDX-License-Identifier: AGPL-3.0-or-later

//! Ordered sequences of dependent steps, run as one or several commands.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use anyhow::{Result, bail, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::{Random, fix_mtime, mutation};

pub(crate) const STEP_FLAG: &str = "--uncaptured-step";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Sequence {
    // Fixed sequences from the reviews of the undo planner.
    Nested,
    NestedNewer,
    Implicit,
    ImplicitSplit,
    PipShape,
    CarriedMove,
    CarriedReplace,
    DirectoryAtomicSplit,
    R3Alias,
    R3Case,
    R3CaseImage,
    R3CaseDeepImage,
    R3Nested,
    R3NestedImage,
    R3Back,
    R3BackImage,
    R3ImageSplit,
    R3ImageSplitAfter,
    R3Reuse,
    R3ReuseSplit,
    TempdirTransfer,
    TempdirTransferSplit,
    // Seeded variations of the same classes.
    DirChurn,
    UncapturedStep,
    RepeatPath,
    Access,
    Names,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case")]
pub(crate) enum Step {
    Mkdir {
        path: String,
    },
    Symlink {
        path: String,
        target: String,
    },
    Create {
        path: String,
        data: String,
    },
    Write {
        path: String,
        data: String,
    },
    Append {
        path: String,
        data: String,
    },
    Replace {
        path: String,
        temp: String,
        data: String,
    },
    Rename {
        path: String,
        to: String,
    },
    Unlink {
        path: String,
    },
    Rmdir {
        path: String,
    },
    RemoveTree {
        path: String,
    },
    List {
        path: String,
    },
    Chmod {
        path: String,
        mode: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Action {
    step: Step,
    uncaptured: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Script {
    setup: Vec<Step>,
    commands: Vec<Vec<Action>>,
    casefold: bool,
    restricted: bool,
}

/// What the harness must provide, and which log indices each command writes.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Shape {
    pub(crate) commands: Vec<(usize, usize)>,
    /// The root must fold case and Unicode normalization.
    pub(crate) casefold: bool,
    /// Snapshots must read entries whose mode denies access to the owner.
    pub(crate) restricted: bool,
    /// Operations depend on each other and cannot be run one at a time.
    pub(crate) dependent: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct Entry<'a> {
    index: usize,
    command: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    uncaptured: bool,
    #[serde(flatten)]
    step: &'a Step,
    errno: i32,
    /// Whether a new file took the inode number of the one removed from its path.
    #[serde(skip_serializing_if = "Option::is_none")]
    inode_reused: Option<bool>,
}

fn s(value: impl Into<String>) -> String {
    value.into()
}

fn mkdir(path: impl Into<String>) -> Step {
    Step::Mkdir { path: path.into() }
}

fn create(path: impl Into<String>, data: impl Into<String>) -> Step {
    Step::Create {
        path: path.into(),
        data: data.into(),
    }
}

fn replace(path: impl Into<String>, temp: impl Into<String>, data: impl Into<String>) -> Step {
    Step::Replace {
        path: path.into(),
        temp: temp.into(),
        data: data.into(),
    }
}

fn rename(path: impl Into<String>, to: impl Into<String>) -> Step {
    Step::Rename {
        path: path.into(),
        to: to.into(),
    }
}

fn unlink(path: impl Into<String>) -> Step {
    Step::Unlink { path: path.into() }
}

fn remove_tree(path: impl Into<String>) -> Step {
    Step::RemoveTree { path: path.into() }
}

fn chmod(path: impl Into<String>, mode: u32) -> Step {
    Step::Chmod {
        path: path.into(),
        mode,
    }
}

impl From<Step> for Action {
    fn from(step: Step) -> Self {
        Self {
            step,
            uncaptured: false,
        }
    }
}

fn uncaptured(step: Step) -> Action {
    Action {
        step,
        uncaptured: true,
    }
}

impl Sequence {
    fn seeded(self) -> bool {
        use Sequence::*;
        matches!(
            self,
            DirChurn | UncapturedStep | RepeatPath | Access | Names
        )
    }

    pub(crate) fn script(self, seed: u64, ops: u16, commands: Option<u16>) -> Result<Script> {
        if !self.seeded() {
            let script = self.fixed();
            ensure!(
                commands.is_none_or(|n| usize::from(n) == script.commands.len()),
                "this sequence has {} command(s)",
                script.commands.len()
            );
            return Ok(script);
        }
        let mut random = Random::new(seed);
        let (setup, actions) = match self {
            Sequence::DirChurn => dir_churn(&mut random, ops),
            Sequence::UncapturedStep => uncaptured_step(&mut random, ops),
            Sequence::RepeatPath => repeat_path(&mut random, ops),
            Sequence::Access => access(&mut random, ops),
            Sequence::Names => names(&mut random, ops),
            _ => unreachable!("fixed sequences returned above"),
        };
        let commands = commands.map_or(1, usize::from);
        ensure!(
            commands <= actions.len(),
            "{commands} commands need at least as many steps, not {}",
            actions.len()
        );
        Ok(Script {
            setup,
            commands: (0..commands)
                .map(|k| {
                    actions[actions.len() * k / commands..actions.len() * (k + 1) / commands]
                        .to_vec()
                })
                .collect(),
            casefold: self == Sequence::Names,
            restricted: self == Sequence::Access,
        })
    }

    fn fixed(self) -> Script {
        use Sequence::*;
        const PRECIOUS: &str = "precious\n";
        const NEW: &str = "replacement\n";
        let precious = || vec![mkdir("d"), create("d/f", PRECIOUS)];
        let deep = || {
            vec![
                mkdir("d"),
                mkdir("d/one"),
                mkdir("d/one/two"),
                create("d/one/two/f", PRECIOUS),
            ]
        };
        let away = || rename("d", "e");
        let pair = |parent: &str| replace(format!("{parent}/f"), format!("{parent}/t"), NEW);
        let out = |parent: &str| rename(format!("{parent}/f"), "out");
        let nested = || {
            vec![
                mkdir("a"),
                mkdir("a/b"),
                rename("f", "a/b/f"),
                remove_tree("a/b"),
            ]
        };
        let implicit = || {
            vec![
                uncaptured(mkdir("d/sub")),
                rename("f", "d/sub/f").into(),
                unlink("d/sub/f").into(),
                uncaptured(Step::Rmdir { path: s("d/sub") }),
            ]
        };
        let reuse = || vec![mkdir("d"), create("d/f", "new\n"), out("d")];
        let transfer = || {
            vec![
                mkdir("tmp"),
                create("tmp/x", "new binary\n"),
                rename("tmp/x", "dest"),
            ]
        };
        let rmdir_tmp = || Step::Rmdir { path: s("tmp") };
        let captured =
            |steps: Vec<Step>| -> Vec<Action> { steps.into_iter().map(Action::from).collect() };
        let one = |steps: Vec<Step>| vec![captured(steps)];

        let (setup, commands) = match self {
            Nested => (vec![create("f", PRECIOUS)], one(nested())),
            NestedNewer => (
                vec![create("f", PRECIOUS)],
                vec![
                    captured(nested()),
                    captured(vec![create("newer", "unrelated")]),
                ],
            ),
            Implicit => {
                let mut actions = captured(vec![mkdir("d")]);
                actions.extend(implicit());
                (vec![create("f", PRECIOUS)], vec![actions])
            }
            ImplicitSplit => (
                vec![create("f", PRECIOUS)],
                vec![captured(vec![mkdir("d")]), implicit()],
            ),
            PipShape => (
                vec![
                    mkdir("site"),
                    mkdir("site/__pycache__"),
                    mkdir("site/v1.dist-info"),
                    create("site/__pycache__/module.pyc", "old cache\n"),
                    create("site/v1.dist-info/INSTALLER", "old installer\n"),
                ],
                one(vec![
                    rename("site", "old-site"),
                    mkdir("site"),
                    mkdir("site/__pycache__"),
                    replace(
                        "site/__pycache__/module.pyc",
                        "site/__pycache__/module.pyc.tmp",
                        NEW,
                    ),
                    mkdir("site/v2.dist-info"),
                    replace(
                        "site/v2.dist-info/INSTALLER",
                        "site/v2.dist-info/INSTALLER.tmp",
                        NEW,
                    ),
                    create("site/v2.dist-info/RECORD", "wheel record"),
                    replace(
                        "site/v2.dist-info/RECORD",
                        "site/v2.dist-info/RECORD.tmp",
                        NEW,
                    ),
                    remove_tree("old-site"),
                ]),
            ),
            CarriedMove => (precious(), one(vec![away(), out("e")])),
            CarriedReplace => (precious(), one(vec![away(), pair("e")])),
            DirectoryAtomicSplit => (
                Vec::new(),
                vec![
                    captured(vec![mkdir("d"), create("d/f", "first"), pair("d")]),
                    captured(vec![create("unrelated", "unrelated")]),
                ],
            ),
            R3Alias => (
                vec![
                    mkdir("d"),
                    Step::Symlink {
                        path: s("alias"),
                        target: s("e"),
                    },
                    create("d/f", PRECIOUS),
                ],
                one(vec![away(), out("alias")]),
            ),
            R3Case => (precious(), one(vec![away(), out("E")])),
            R3CaseImage => (precious(), one(vec![away(), pair("E")])),
            R3CaseDeepImage => (deep(), one(vec![away(), pair("E/one/two")])),
            R3Nested => (deep(), one(vec![away(), out("e/one/two")])),
            R3NestedImage => (deep(), one(vec![away(), pair("e/one/two")])),
            R3Back => (precious(), one(vec![away(), rename("e", "d"), out("d")])),
            R3BackImage => (precious(), one(vec![away(), rename("e", "d"), pair("d")])),
            R3ImageSplit => (
                precious(),
                vec![captured(vec![away()]), captured(vec![pair("e")])],
            ),
            R3ImageSplitAfter => (
                precious(),
                vec![
                    captured(vec![away()]),
                    captured(vec![Step::List { path: s("e") }]),
                    captured(vec![pair("e")]),
                ],
            ),
            R3Reuse => {
                let mut steps = vec![away()];
                steps.extend(reuse());
                (precious(), one(steps))
            }
            R3ReuseSplit => (precious(), vec![captured(vec![away()]), captured(reuse())]),
            TempdirTransfer => {
                let mut steps = transfer();
                steps.push(rmdir_tmp());
                (vec![create("dest", "original binary\n")], one(steps))
            }
            TempdirTransferSplit => (
                vec![create("dest", "original binary\n")],
                vec![captured(transfer()), captured(vec![rmdir_tmp()])],
            ),
            DirChurn | UncapturedStep | RepeatPath | Access | Names => {
                unreachable!("seeded profiles are generated")
            }
        };
        Script {
            setup,
            commands,
            casefold: matches!(self, R3Case | R3CaseImage | R3CaseDeepImage),
            restricted: false,
        }
    }
}

/// The names in a fixture, so generated steps always find what they act on.
#[derive(Debug, Default)]
struct Names(BTreeMap<String, bool>);

impl Names {
    fn after(steps: &[Step]) -> Self {
        let mut names = Self::default();
        for step in steps {
            names.apply(step);
        }
        names
    }

    fn take(&mut self, root: &str) -> Vec<(String, bool)> {
        let prefix = format!("{root}/");
        let paths: Vec<_> = self
            .0
            .keys()
            .filter(|path| *path == root || path.starts_with(&prefix))
            .cloned()
            .collect();
        paths
            .into_iter()
            .map(|path| self.0.remove_entry(&path).unwrap())
            .collect()
    }

    fn apply(&mut self, step: &Step) {
        match step {
            Step::Mkdir { path } => {
                self.0.insert(path.clone(), true);
            }
            Step::Symlink { path, .. } | Step::Create { path, .. } | Step::Replace { path, .. } => {
                self.0.insert(path.clone(), false);
            }
            Step::Rename { path, to } => {
                for (old, is_dir) in self.take(path) {
                    self.0.insert(format!("{to}{}", &old[path.len()..]), is_dir);
                }
            }
            Step::Unlink { path } | Step::Rmdir { path } | Step::RemoveTree { path } => {
                self.take(path);
            }
            Step::Write { .. } | Step::Append { .. } | Step::List { .. } | Step::Chmod { .. } => {}
        }
    }

    fn pick(&self, random: &mut Random, dirs: bool, within: Option<&str>) -> Option<String> {
        let found: Vec<_> = self
            .0
            .iter()
            .filter(|(path, is_dir)| {
                **is_dir == dirs
                    && match within {
                        Some(dir) => path
                            .strip_prefix(dir)
                            .and_then(|rest| rest.strip_prefix('/'))
                            .is_some_and(|name| !name.contains('/')),
                        None => true,
                    }
            })
            .map(|(path, _)| path.clone())
            .collect();
        (!found.is_empty()).then(|| found[random.below(found.len())].clone())
    }
}

type Plan = (Vec<Step>, Vec<Action>);

/// Alternates an operation on a directory with one on a file inside it.
fn dir_churn(random: &mut Random, ops: u16) -> Plan {
    let setup = vec![
        mkdir("d0"),
        create("d0/f0", "d0 f0 original\n"),
        create("d0/f1", "d0 f1 original\n"),
        mkdir("d0/sub"),
        create("d0/sub/f0", "d0 sub f0 original\n"),
        mkdir("d1"),
        create("d1/f0", "d1 f0 original\n"),
        create("d1/f1", "d1 f1 original\n"),
    ];
    let mut names = Names::after(&setup);
    let mut actions = Vec::new();
    let mut hot = s("d0");
    for index in 0..ops {
        let mut steps = Vec::new();
        if index % 2 == 0 {
            let dir = names.pick(random, true, None).unwrap_or_default();
            let away = format!("n{index}");
            let kinds = if dir.is_empty() { 1 } else { 6 };
            hot = match random.below(kinds) {
                0 => {
                    steps.push(mkdir(&away));
                    away
                }
                1 => {
                    steps.push(rename(&dir, &away));
                    away
                }
                2 => {
                    steps.extend([rename(&dir, &away), mkdir(&dir)]);
                    dir
                }
                3 => {
                    steps.extend([rename(&dir, &away), rename(&away, &dir)]);
                    dir
                }
                4 => {
                    steps.extend([remove_tree(&dir), mkdir(&dir)]);
                    dir
                }
                _ => {
                    let nested = format!("{dir}/{away}");
                    steps.push(mkdir(&nested));
                    nested
                }
            };
        } else {
            let data = format!("churn {index}\n");
            let temp = format!("{hot}/.t{index}");
            let fresh = format!("{hot}/c{index}");
            match (names.pick(random, false, Some(&hot)), random.below(5)) {
                (Some(file), 0) => steps.push(rename(file, format!("out{index}"))),
                (Some(file), 1) => steps.push(unlink(file)),
                (Some(file), 2 | 3) => steps.push(replace(file, temp, data)),
                (_, 4) => steps.push(create(fresh, data)),
                (None, 0) => steps.extend([
                    create(&fresh, "scratch\n"),
                    rename(fresh, format!("out{index}")),
                ]),
                (None, 1) => steps.extend([create(&fresh, "scratch\n"), unlink(fresh)]),
                _ => steps.extend([create(&fresh, "scratch\n"), replace(fresh, temp, data)]),
            }
        }
        for step in steps {
            names.apply(&step);
            actions.push(step.into());
        }
    }
    (setup, actions)
}

/// Puts a step the preload library cannot see between two it can, on one path.
/// The first path always loses its file there and gets a new one back.
fn uncaptured_step(random: &mut Random, ops: u16) -> Plan {
    let mut setup = Vec::new();
    let mut actions = Vec::new();
    for index in 0..ops {
        let path = format!("u{index}");
        let temp = format!(".t{index}");
        setup.push(create(&path, format!("u{index} original\n")));
        actions.push(content_step(random, &path, &temp, "first\n").into());
        let kind = if index == 0 { 0 } else { random.below(4) };
        let present = match kind {
            0 => {
                actions.push(uncaptured(unlink(&path)));
                false
            }
            1 => {
                actions.push(uncaptured(unlink(&path)));
                actions.push(uncaptured(create(&path, "outside, new file\n")));
                true
            }
            _ => {
                let step = content_step(random, &path, &temp, "outside\n");
                actions.push(uncaptured(step));
                true
            }
        };
        actions.push(
            match (present, random.below(4)) {
                (true, 0) => unlink(path),
                (true, _) => content_step(random, &path, &temp, "last\n"),
                (false, 0 | 1) => create(path, "last\n"),
                (false, _) => replace(path, temp, "last\n"),
            }
            .into(),
        );
    }
    (setup, actions)
}

fn content_step(random: &mut Random, path: &str, temp: &str, data: &str) -> Step {
    let (path, data) = (path.to_owned(), data.to_owned());
    match random.below(3) {
        0 => Step::Write { path, data },
        1 => Step::Append { path, data },
        _ => replace(path, temp, data),
    }
}

/// Writes, replaces, removes and recreates one file.
fn repeat_path(random: &mut Random, ops: u16) -> Plan {
    let setup = vec![create("data", "data original\n")];
    let mut actions = Vec::new();
    let mut present = true;
    for index in 0..ops {
        let data = format!("version {index}\n");
        let temp = format!(".t{index}");
        if !present {
            actions.push(create("data", data).into());
            present = true;
            continue;
        }
        match random.below(5) {
            0 => {
                actions.push(unlink("data").into());
                present = false;
            }
            1 => actions.extend([unlink("data").into(), create("data", data).into()]),
            _ => actions.push(content_step(random, "data", &temp, &data).into()),
        }
    }
    (setup, actions)
}

/// Takes read or write access away around a change, and gives it back in half
/// of the cases. Each operation has its own directory.
fn access(random: &mut Random, ops: u16) -> Plan {
    let mut setup = Vec::new();
    let mut actions = Vec::<Action>::new();
    for index in 0..ops {
        let dir = format!("a{index}");
        let file = format!("{dir}/f");
        let temp = format!("{dir}/.t");
        let new = format!("{dir}/new");
        setup.extend([
            mkdir(&dir),
            create(&file, format!("a{index} original\n")),
            chmod(&dir, 0o755),
            chmod(&file, 0o644),
        ]);
        let file_mode = [0o000, 0o200, 0o400][random.below(3)];
        let dir_mode = [0o000, 0o300, 0o500][random.below(3)];
        let mut steps = Vec::new();
        let (target, mode) = match random.below(6) {
            0 => {
                steps.push(content_step(random, &file, &temp, "changed\n"));
                steps.push(chmod(&file, file_mode));
                (file, 0o644)
            }
            1 => {
                steps.extend([rename(&file, &new), chmod(&new, file_mode)]);
                (new, 0o644)
            }
            2 => {
                steps.push(chmod(&file, file_mode));
                steps.push(replace(&file, &temp, "changed\n"));
                (file, 0o644)
            }
            3 => {
                steps.extend([create(&new, "born\n"), chmod(&dir, dir_mode)]);
                (dir, 0o755)
            }
            4 => {
                steps.push(content_step(random, &file, &temp, "changed\n"));
                steps.push(chmod(&dir, dir_mode));
                (dir, 0o755)
            }
            _ => {
                // Search and write, but no listing: names inside still work.
                steps.extend([chmod(&dir, 0o300), create(&new, "born\n"), unlink(&file)]);
                (dir, 0o755)
            }
        };
        if random.below(2) == 0 {
            steps.push(chmod(target, mode));
        }
        actions.extend(steps.into_iter().map(Action::from));
    }
    (setup, actions)
}

/// Uses a second spelling of a name that the root treats as the same entry.
fn names(random: &mut Random, ops: u16) -> Plan {
    const SPELLINGS: [[&str; 2]; 3] = [
        ["name.txt", "NAME.txt"],
        ["caf\u{e9}", "cafe\u{301}"],
        ["dir", "DIR"],
    ];
    let setup = vec![
        create(SPELLINGS[0][0], "name original\n"),
        create(SPELLINGS[1][0], "caf\u{e9} original\n"),
        mkdir(SPELLINGS[2][0]),
        create("dir/f", "dir f original\n"),
    ];
    let mut spelling = [0; 3];
    let mut actions = Vec::<Action>::new();
    for index in 0..ops {
        let slot = random.below(SPELLINGS.len());
        let current = SPELLINGS[slot][spelling[slot]];
        let other = SPELLINGS[slot][1 - spelling[slot]];
        let temp = format!("t{index}");
        let data = format!("version {index}\n");
        match random.below(4) {
            // Linux keeps the old spelling here and reports success.
            0 => actions.push(rename(current, other).into()),
            1 => {
                actions.extend([rename(current, &temp).into(), rename(temp, other).into()]);
                spelling[slot] = 1 - spelling[slot];
            }
            _ => {
                let (path, temp) = if slot == 2 {
                    (format!("{other}/F"), format!("{other}/{temp}"))
                } else {
                    (s(other), temp)
                };
                actions.push(content_step(random, &path, &temp, &data).into());
            }
        }
    }
    (setup, actions)
}

impl Step {
    fn path(&self) -> &str {
        match self {
            Self::Mkdir { path }
            | Self::Symlink { path, .. }
            | Self::Create { path, .. }
            | Self::Write { path, .. }
            | Self::Append { path, .. }
            | Self::Replace { path, .. }
            | Self::Rename { path, .. }
            | Self::Unlink { path }
            | Self::Rmdir { path }
            | Self::RemoveTree { path }
            | Self::List { path }
            | Self::Chmod { path, .. } => path,
        }
    }

    fn apply(&self) -> io::Result<()> {
        let exclusive = |path: &str, data: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut file| file.write_all(data.as_bytes()))
        };
        match self {
            Self::Mkdir { path } => fs::create_dir(path),
            Self::Symlink { path, target } => symlink(target, path),
            Self::Create { path, data } => exclusive(path, data),
            Self::Write { path, data } => OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(path)
                .and_then(|mut file| file.write_all(data.as_bytes())),
            Self::Append { path, data } => OpenOptions::new()
                .append(true)
                .open(path)
                .and_then(|mut file| file.write_all(data.as_bytes())),
            Self::Replace { path, temp, data } => {
                exclusive(temp, data).and_then(|()| fs::rename(temp, path))
            }
            Self::Rename { path, to } => fs::rename(path, to),
            Self::Unlink { path } => fs::remove_file(path),
            Self::Rmdir { path } => fs::remove_dir(path),
            Self::RemoveTree { path } => fs::remove_dir_all(path),
            Self::List { path } => fs::read_dir(path)
                .and_then(|mut entries| entries.try_for_each(|entry| entry.map(drop))),
            Self::Chmod { path, mode } => {
                fs::set_permissions(path, fs::Permissions::from_mode(*mode))
            }
        }
    }
}

fn errno(result: io::Result<()>) -> i32 {
    result.map_or_else(|error| error.raw_os_error().unwrap_or(libc::EIO), |()| 0)
}

/// Runs one step in a child without the preload library.
fn run_uncaptured(step: &Step) -> Result<i32> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg(STEP_FLAG)
        .arg(serde_json::to_string(step)?)
        .env_remove("LD_PRELOAD")
        .env_remove("DYLD_INSERT_LIBRARIES");
    if std::env::var_os("SHIT_DIFF_EXPECT_SHIM").is_some() {
        command.env("SHIT_DIFF_EXPECT_SHIM", "absent");
    }
    let output = command.output()?;
    if !output.status.success() {
        bail!(
            "uncaptured step failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub(crate) fn child(step: &str) -> Result<()> {
    mutation::check_shim()?;
    let step: Step = serde_json::from_str(step)?;
    println!("{}", errno(step.apply()));
    Ok(())
}

impl Script {
    pub(crate) fn shape(&self) -> Shape {
        let mut start = 0;
        Shape {
            commands: self
                .commands
                .iter()
                .map(|command| {
                    let end = start + command.len();
                    (std::mem::replace(&mut start, end), end)
                })
                .collect(),
            casefold: self.casefold,
            restricted: self.restricted,
            dependent: true,
        }
    }

    pub(crate) fn prepare(&self, root: &Path) -> Result<()> {
        fs::create_dir_all(root)?;
        ensure!(
            root.read_dir()?.next().is_none(),
            "fixture root must be empty: {}",
            root.display()
        );
        std::env::set_current_dir(root)?;
        for step in &self.setup {
            step.apply()?;
        }
        // Children first: setting them up is what changed their directories.
        for path in Names::after(&self.setup).0.keys().rev() {
            if !fs::symlink_metadata(path)?.is_symlink() {
                fix_mtime(Path::new(path))?;
            }
        }
        fix_mtime(Path::new("."))?;
        Ok(())
    }

    pub(crate) fn run(&self, command: usize) -> Result<Vec<Entry<'_>>> {
        let first = self.shape().commands[command - 1].0;
        let mut removed = BTreeMap::<&str, u64>::new();
        let inode = |path: &str| fs::symlink_metadata(path).ok().map(|meta| meta.ino());
        self.commands[command - 1]
            .iter()
            .enumerate()
            .map(|(offset, action)| {
                let step = &action.step;
                if matches!(step, Step::Unlink { .. }) {
                    if let Some(inode) = inode(step.path()) {
                        removed.insert(step.path(), inode);
                    }
                }
                let errno = if action.uncaptured {
                    run_uncaptured(step)?
                } else {
                    errno(step.apply())
                };
                let inode_reused = match step {
                    Step::Create { path, .. } | Step::Replace { path, .. } => removed
                        .remove(path.as_str())
                        .map(|old| inode(path) == Some(old)),
                    _ => None,
                };
                Ok(Entry {
                    index: first + offset,
                    command,
                    uncaptured: action.uncaptured,
                    step,
                    errno,
                    inode_reused,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(sequence: Sequence, seed: u64, ops: u16, commands: u16) -> Script {
        sequence.script(seed, ops, Some(commands)).unwrap()
    }

    fn actions(script: &Script) -> impl Iterator<Item = &Action> {
        script.commands.iter().flatten()
    }

    #[test]
    fn the_review_sequences_keep_their_command_counts() {
        let fixed: Vec<_> = Sequence::value_variants()
            .iter()
            .filter(|sequence| !sequence.seeded())
            .collect();
        assert_eq!(fixed.len(), 22);
        for sequence in fixed {
            let name = sequence.to_possible_value().unwrap();
            let name = name.get_name();
            let commands = match name {
                "nested-newer" => 2,
                name if name.ends_with("-split-after") => 3,
                name if name.ends_with("-split") => 2,
                _ => 1,
            };
            let script = sequence.script(0, 1, None).unwrap();
            assert_eq!(script.commands.len(), commands, "{name}");
            assert_eq!(script.casefold, name.contains("-case"), "{name}");
            assert!(sequence.script(0, 1, Some(commands as u16 + 1)).is_err());
        }
    }

    #[test]
    fn splitting_a_review_sequence_keeps_its_steps() {
        use Sequence::*;
        for (single, split) in [
            (Implicit, ImplicitSplit),
            (CarriedReplace, R3ImageSplit),
            (R3Reuse, R3ReuseSplit),
            (TempdirTransfer, TempdirTransferSplit),
        ] {
            let single = single.script(0, 1, None).unwrap();
            let split = split.script(0, 1, None).unwrap();
            assert_eq!(single.setup, split.setup);
            assert!(actions(&single).eq(actions(&split)));
        }
    }

    #[test]
    fn a_seeded_plan_does_not_depend_on_the_command_count() {
        for &sequence in Sequence::value_variants().iter().filter(|s| s.seeded()) {
            for seed in 0..50 {
                let one = script(sequence, seed, 6, 1);
                let three = script(sequence, seed, 6, 3);
                assert_eq!(three.commands.len(), 3);
                assert!(three.commands.iter().all(|command| !command.is_empty()));
                assert!(actions(&one).eq(actions(&three)));
                assert_eq!(one, script(sequence, seed, 6, 1));
                assert_ne!(one, script(sequence, seed + 1000, 6, 1));
                let ranges = three.shape().commands;
                assert_eq!(ranges[0].0, 0);
                assert!(ranges.windows(2).all(|pair| pair[0].1 == pair[1].0));
                assert_eq!(ranges[2].1, actions(&one).count());
            }
        }
        assert!(Sequence::RepeatPath.script(1, 1, Some(9)).is_err());
    }

    #[test]
    fn directory_churn_reuses_names_and_acts_inside_changed_directories() {
        let mut reused = 0;
        for seed in 0..50 {
            let script = script(Sequence::DirChurn, seed, 6, 1);
            let steps: Vec<_> = actions(&script).map(|action| &action.step).collect();
            assert!(matches!(
                steps[0],
                Step::Mkdir { .. } | Step::Rename { .. } | Step::RemoveTree { .. }
            ));
            reused += usize::from(steps.windows(2).any(|pair| match pair {
                [
                    Step::Rename { path, .. } | Step::RemoveTree { path },
                    Step::Mkdir { path: new },
                ] => path == new,
                _ => false,
            }));
        }
        assert!(reused > 10, "{reused}");
    }

    #[test]
    fn uncaptured_steps_sit_between_captured_steps_on_their_path() {
        for seed in 0..50 {
            let script = script(Sequence::UncapturedStep, seed, 3, 1);
            let actions: Vec<_> = actions(&script).collect();
            assert!(matches!(actions[1].step, Step::Unlink { .. }));
            assert!(matches!(
                actions[2].step,
                Step::Create { .. } | Step::Replace { .. }
            ));
            for (index, action) in actions.iter().enumerate() {
                if action.uncaptured {
                    assert_eq!(actions[index - 1].step.path(), action.step.path());
                    assert_eq!(actions[index + 1].step.path(), action.step.path());
                }
            }
        }
    }

    #[test]
    fn access_is_restored_in_some_plans_and_left_restricted_in_others() {
        let (mut restored, mut left) = (0, 0);
        for seed in 0..50 {
            let script = script(Sequence::Access, seed, 1, 1);
            let last = actions(&script)
                .filter_map(|action| match action.step {
                    Step::Chmod { mode, .. } => Some(mode),
                    _ => None,
                })
                .last()
                .unwrap();
            if matches!(last, 0o644 | 0o755) {
                restored += 1;
            } else {
                left += 1;
            }
        }
        assert!(restored > 10 && left > 10, "{restored} {left}");
    }

    #[test]
    fn tracked_names_follow_a_directory_rename() {
        let mut names = Names::after(&[mkdir("d"), create("d/f", ""), create("data", "")]);
        names.apply(&rename("d", "e"));
        assert_eq!(names.0.keys().collect::<Vec<_>>(), ["data", "e", "e/f"]);
        names.apply(&remove_tree("e"));
        assert_eq!(names.0.keys().collect::<Vec<_>>(), ["data"]);
    }
}
