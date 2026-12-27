// SPDX-License-Identifier: AGPL-3.0-or-later

#[path = "../tree_metadata.rs"]
mod tree_metadata;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Snapshot {
        root: PathBuf,
    },
    Diff {
        before: PathBuf,
        after: PathBuf,
    },
    Classify {
        before: PathBuf,
        post: PathBuf,
        after: PathBuf,
        #[arg(long)]
        status: u8,
        #[arg(long)]
        undo_log: PathBuf,
        /// Number of commands the undo was asked to cover.
        #[arg(long, default_value_t = 1)]
        commands: u64,
    },
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    File,
    Directory,
    Symlink,
    Fifo,
    Socket,
    BlockDevice,
    CharDevice,
}

type Bytes = String;
type Attrs = BTreeMap<Bytes, Bytes>;
type Tree = BTreeMap<Bytes, Node>;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Node {
    kind: Kind,
    content: Option<String>,
    mode: u32,
    uid: u32,
    gid: u32,
    xattrs: Attrs,
    acl: Attrs,
    target: Option<Bytes>,
    links: Vec<Bytes>,
    mtime: (i64, i64),
    rdev: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unreadable: Vec<String>,
}

pub(crate) fn hex(bytes: &[u8]) -> Bytes {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0xf) as usize] as char);
    }
    result
}

fn snapshot(root: &Path) -> Result<Tree> {
    ensure!(
        root.symlink_metadata()?.is_dir(),
        "root must be a directory"
    );
    let mut tree = Tree::new();
    let mut inodes = BTreeMap::<(u64, u64), Vec<Bytes>>::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let relative = path.strip_prefix(root)?;
        let name = if relative.as_os_str().is_empty() {
            hex(b".")
        } else {
            hex(relative.as_os_str().as_bytes())
        };
        let meta = path
            .symlink_metadata()
            .with_context(|| format!("stat {}", path.display()))?;
        let kind = meta.file_type();
        let mut unreadable = Vec::new();
        let (kind, content, target, rdev) = if kind.is_file() {
            let content = capture(hash_file(&path), &path, "content", &mut unreadable)?;
            (Kind::File, content, None, None)
        } else if kind.is_dir() {
            if let Some(children) = capture(path.read_dir(), &path, "children", &mut unreadable)? {
                for child in children {
                    pending.push(child?.path());
                }
            }
            (Kind::Directory, None, None, None)
        } else if kind.is_symlink() {
            let target = fs::read_link(&path)?;
            (
                Kind::Symlink,
                None,
                Some(hex(target.as_os_str().as_bytes())),
                None,
            )
        } else if kind.is_fifo() {
            (Kind::Fifo, None, None, None)
        } else if kind.is_socket() {
            (Kind::Socket, None, None, None)
        } else if kind.is_block_device() {
            (Kind::BlockDevice, None, None, Some(meta.rdev()))
        } else if kind.is_char_device() {
            (Kind::CharDevice, None, None, Some(meta.rdev()))
        } else {
            anyhow::bail!("unsupported file type at {}", path.display());
        };
        if kind != Kind::Directory && meta.nlink() > 1 {
            inodes
                .entry((meta.dev(), meta.ino()))
                .or_default()
                .push(name.clone());
        }
        let (xattrs, acl) = capture(
            tree_metadata::read(&path, kind == Kind::Directory),
            &path,
            "attributes",
            &mut unreadable,
        )?
        .unwrap_or_default();
        tree.insert(
            name,
            Node {
                kind,
                content,
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
                xattrs,
                acl,
                target,
                links: Vec::new(),
                mtime: (meta.mtime(), meta.mtime_nsec()),
                rdev,
                unreadable,
            },
        );
    }
    for mut paths in inodes.into_values().filter(|paths| paths.len() > 1) {
        paths.sort_unstable();
        for name in &paths {
            tree.get_mut(name).unwrap().links.clone_from(&paths);
        }
    }
    Ok(tree)
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    io::copy(&mut File::open(path)?, &mut hasher)?;
    Ok(hasher.finalize().to_hex().to_string())
}

fn capture<T>(
    result: io::Result<T>,
    path: &Path,
    field: &str,
    unreadable: &mut Vec<String>,
) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            unreadable.push(field.to_owned());
            Ok(None)
        }
        Err(error) => Err(error).with_context(|| format!("read {field} of {}", path.display())),
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Difference<'a> {
    path: &'a str,
    fields: Vec<&'static str>,
}

fn diff<'a>(before: &'a Tree, after: &'a Tree) -> Vec<Difference<'a>> {
    before
        .keys()
        .chain(after.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|path| {
            let fields = match (before.get(path), after.get(path)) {
                (Some(_), None) => vec!["missing"],
                (None, Some(_)) => vec!["added"],
                (Some(a), Some(b)) => [
                    ("type", a.kind != b.kind),
                    ("content", a.content != b.content),
                    ("mode", a.mode != b.mode),
                    ("uid", a.uid != b.uid),
                    ("gid", a.gid != b.gid),
                    ("xattrs", a.xattrs != b.xattrs),
                    ("acl", a.acl != b.acl),
                    ("target", a.target != b.target),
                    ("link-group", a.links != b.links),
                    ("mtime", a.mtime != b.mtime),
                    ("rdev", a.rdev != b.rdev),
                    (
                        "unreadable",
                        !a.unreadable.is_empty() || !b.unreadable.is_empty(),
                    ),
                ]
                .into_iter()
                .filter_map(|(field, changed)| changed.then_some(field))
                .collect(),
                (None, None) => unreachable!(),
            };
            (!fields.is_empty()).then_some(Difference { path, fields })
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    Exact,
    DirMtime,
    Refused,
    Wrong,
}

#[derive(Serialize)]
struct Report<'a> {
    outcome: Outcome,
    undo_status: u8,
    command_changes: Vec<Difference<'a>>,
    before_to_after: Vec<Difference<'a>>,
    post_to_after: Vec<Difference<'a>>,
}

fn classify<'a>(
    before: &'a Tree,
    post: &'a Tree,
    after: &'a Tree,
    status: u8,
    refused: bool,
) -> Report<'a> {
    let before_to_after = diff(before, after);
    let post_to_after = diff(post, after);
    let outcome = match status {
        0 if before_to_after.is_empty() => Outcome::Exact,
        0 if before_to_after.iter().all(|entry| {
            entry.fields == ["mtime"] && before[entry.path].kind == Kind::Directory
        }) =>
        {
            Outcome::DirMtime
        }
        0 => Outcome::Wrong,
        _ if post_to_after.is_empty() && refused => Outcome::Refused,
        _ => Outcome::Wrong,
    };
    Report {
        outcome,
        undo_status: status,
        command_changes: diff(before, post),
        before_to_after,
        post_to_after,
    }
}

fn undo_refused(status: u8, log: &str, commands: u64) -> Result<bool> {
    let summary = log
        .lines()
        .find_map(|line| line.strip_prefix("undo report: "))
        .context("undo did not return a command report")?;
    let mut fields = summary.split_ascii_whitespace();
    let mut count = |field| -> Result<u64> {
        fields
            .next()
            .and_then(|part| part.split_once('='))
            .filter(|(key, _)| *key == field)
            .context("invalid undo report count")?
            .1
            .parse()
            .context("invalid undo report count value")
    };
    let reported = count("commands")?;
    ensure!(
        reported == commands,
        "expected {commands} undo command(s), not {reported}"
    );
    let applied = count("applied")?;
    count("skipped")?;
    let refused = count("refused")?;
    let failed = count("failed")?;
    let conflicts = count("conflicts")?;
    ensure!(
        fields.next() == Some("dry_run=false") && fields.next().is_none(),
        "invalid undo report suffix"
    );
    let unsuccessful = failed > 0 || conflicts > 0 || (refused > 0 && applied == 0);
    // Some commands undone and others refused: builds differ on the status.
    let mixed = !unsuccessful && refused > 0;
    ensure!(
        status == u8::from(unsuccessful) || (mixed && status == 1),
        "undo exit status does not match the command report"
    );
    let has_conflict = log.lines().any(|line| {
        line.strip_prefix("  conflict (")
            .and_then(|line| line.split_once("): "))
            .is_some_and(|(_, detail)| !detail.is_empty() && detail != "(no detail)")
    });
    let has_refusal = log
        .lines()
        .skip_while(|line| *line != "Refused (out of scope for shit undo):")
        .nth(1)
        .and_then(|line| line.strip_prefix("  "))
        .is_some_and(|detail| !detail.trim().is_empty());
    ensure!(
        conflicts == 0 || has_conflict,
        "undo conflict lacks a reason"
    );
    ensure!(refused == 0 || has_refusal, "undo refusal lacks a reason");
    Ok(failed == 0 && (conflicts > 0 || (refused > 0 && !mixed)))
}

fn read_tree(path: &Path) -> Result<Tree> {
    serde_json::from_reader(BufReader::new(File::open(path)?))
        .with_context(|| format!("read snapshot {}", path.display()))
}

fn print_json(value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(io::stdout().lock(), value)?;
    println!();
    Ok(())
}

fn main() -> Result<()> {
    match Args::parse().command {
        Command::Snapshot { root } => print_json(&snapshot(&root)?),
        Command::Diff { before, after } => {
            print_json(&diff(&read_tree(&before)?, &read_tree(&after)?))
        }
        Command::Classify {
            before,
            post,
            after,
            status,
            undo_log,
            commands,
        } => print_json(&classify(
            &read_tree(&before)?,
            &read_tree(&post)?,
            &read_tree(&after)?,
            status,
            undo_refused(status, &fs::read_to_string(undo_log)?, commands)?,
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn diff_reports_each_metadata_field() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        fs::write(root.join("file"), b"baseline")?;
        let tree = snapshot(root)?;
        let path = hex(b"file");
        type FieldEdit = (&'static str, fn(&mut Node));
        let fields: &[FieldEdit] = &[
            ("type", |n| n.kind = Kind::Symlink),
            ("content", |n| n.content = None),
            ("mode", |n| n.mode ^= 0o100),
            ("uid", |n| n.uid ^= 1),
            ("gid", |n| n.gid ^= 1),
            ("xattrs", |n| {
                n.xattrs.insert(hex(b"user.a"), hex(b"b"));
            }),
            ("acl", |n| {
                n.acl.insert(hex(b"access"), hex(b"acl"));
            }),
            ("target", |n| n.target = Some(hex(b"\xff"))),
            ("link-group", |n| n.links = vec![hex(b"file"), hex(b"link")]),
            ("mtime", |n| n.mtime.1 ^= 1),
            ("rdev", |n| n.rdev = Some(1)),
            ("unreadable", |n| n.unreadable.push("content".to_owned())),
        ];
        for (field, mutate) in fields {
            let mut changed = snapshot(root)?;
            mutate(changed.get_mut(&path).unwrap());
            assert_eq!(
                diff(&tree, &changed),
                vec![Difference {
                    path: &path,
                    fields: vec![field]
                }]
            );
        }
        let mut changed = snapshot(root)?;
        changed.remove(&path);
        assert_eq!(diff(&tree, &changed)[0].fields, ["missing"]);
        assert_eq!(diff(&changed, &tree)[0].fields, ["added"]);
        assert!(diff(&tree, &tree).is_empty());
        Ok(())
    }

    #[test]
    fn snapshots_bytes_and_link_topology() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let raw_name = OsStr::from_bytes(b"\xff");
        let name = match fs::write(root.join(raw_name), b"bytes") {
            Ok(()) => raw_name,
            Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => {
                let name = OsStr::new("target");
                fs::write(root.join(name), b"bytes")?;
                name
            }
            Err(error) => return Err(error.into()),
        };
        let link = root.join("link");
        fs::hard_link(root.join(name), &link)?;
        std::os::unix::fs::symlink(name, root.join("symlink"))?;

        let source_key = hex(name.as_bytes());
        let link_key = hex(b"link");
        let group = [link_key.clone(), source_key.clone()];
        let content = Some(blake3::hash(b"bytes").to_hex().to_string());
        let tree = snapshot(root)?;
        assert_eq!(tree[&source_key].links, group);
        assert_eq!(tree[&link_key].links, group);
        assert_eq!(tree[&source_key].content, content);
        assert_eq!(tree[&link_key].content, content);
        assert_eq!(tree[&hex(b"symlink")].target.as_ref(), Some(&source_key));

        fs::remove_file(&link)?;
        fs::write(&link, b"bytes")?;
        let after = snapshot(root)?;
        assert!(after[&source_key].links.is_empty());
        assert!(after[&link_key].links.is_empty());
        assert_eq!(after[&source_key].content, content);
        assert_eq!(after[&link_key].content, content);
        Ok(())
    }

    #[test]
    fn classifies_success_and_nonzero_by_observed_tree() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let before = snapshot(temp.path())?;
        fs::write(temp.path().join("file"), b"new")?;
        let post = snapshot(temp.path())?;
        for (after, status, refused, outcome) in [
            (&before, 0, false, Outcome::Exact),
            (&post, 0, true, Outcome::Wrong),
            (&post, 1, true, Outcome::Refused),
            (&before, 1, true, Outcome::Wrong),
            (&post, 1, false, Outcome::Wrong),
        ] {
            assert_eq!(
                classify(&before, &post, after, status, refused).outcome,
                outcome
            );
        }
        Ok(())
    }

    #[test]
    fn requires_a_valid_undo_report_and_a_reason() -> Result<()> {
        let header = "undo report: commands=1 applied=0 skipped=0 refused=0 failed=0 conflicts=1 dry_run=false";
        assert!(undo_refused(2, "error: unrecognized option --yes", 1).is_err());
        assert!(undo_refused(1, header, 1).is_err());
        assert!(undo_refused(
            1,
            &format!("{header}\n  conflict (ConflictMissing): path is missing\n"),
            1,
        )?);
        let applied = header
            .replace("commands=1", "commands=3")
            .replace("conflicts=1", "conflicts=0");
        assert!(!undo_refused(0, &applied, 3)?);
        assert!(undo_refused(0, &applied, 1).is_err());
        Ok(())
    }

    #[test]
    fn grades_a_partly_refused_undo_against_the_tree() -> Result<()> {
        let log = "undo report: commands=2 applied=1 skipped=0 refused=1 failed=0 conflicts=0 dry_run=false\n\n\
            Refused (out of scope for shit undo):\n  older command refused for missing evidence\n";
        for status in [0, 1] {
            assert!(!undo_refused(status, log, 2)?);
        }
        assert!(undo_refused(2, log, 2).is_err());
        assert!(undo_refused(0, &log.replace("applied=1", "applied=0"), 2).is_err());
        assert!(undo_refused(1, &log.replace("applied=1", "applied=0"), 2)?);
        assert!(undo_refused(1, &log.replace("refused=1", "refused=0"), 2).is_err());

        let temp = tempfile::tempdir()?;
        let before = snapshot(temp.path())?;
        fs::write(temp.path().join("older"), b"kept")?;
        let after = snapshot(temp.path())?;
        fs::write(temp.path().join("newer"), b"undone")?;
        let post = snapshot(temp.path())?;
        let report = classify(&before, &post, &after, 1, undo_refused(1, log, 2)?);
        assert_eq!(report.outcome, Outcome::Wrong);
        assert!(!report.post_to_after.is_empty());
        Ok(())
    }

    #[test]
    fn classifies_only_successful_directory_mtime_differences() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::create_dir(temp.path().join("nested"))?;
        fs::write(temp.path().join("file"), b"baseline")?;
        let before = snapshot(temp.path())?;
        let mut after = snapshot(temp.path())?;
        for directory in [b".".as_slice(), b"nested"] {
            after.get_mut(&hex(directory)).unwrap().mtime.1 ^= 1;
        }
        let report = classify(&before, &before, &after, 0, false);
        assert_eq!(report.outcome, Outcome::DirMtime);
        assert_eq!(serde_json::to_value(report.outcome)?, "dir-mtime");
        assert_eq!(report.before_to_after.len(), 2);
        assert_eq!(
            classify(&before, &before, &after, 1, true).outcome,
            Outcome::Wrong
        );

        after.get_mut(&hex(b"file")).unwrap().mtime.1 ^= 1;
        assert_eq!(
            classify(&before, &before, &after, 0, false).outcome,
            Outcome::Wrong
        );
        after.get_mut(&hex(b"file")).unwrap().mtime.1 ^= 1;
        after.get_mut(&hex(b"nested")).unwrap().mode ^= 0o100;
        assert_eq!(
            classify(&before, &before, &after, 0, false).outcome,
            Outcome::Wrong
        );
        Ok(())
    }
}
