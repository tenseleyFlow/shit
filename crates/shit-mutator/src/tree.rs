// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::BTreeMap;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::tree_metadata;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    File,
    Directory,
    Symlink,
    Fifo,
    Socket,
    BlockDevice,
    CharDevice,
}

pub type Bytes = String;
pub type Attrs = BTreeMap<Bytes, Bytes>;
pub type Tree = BTreeMap<Bytes, Node>;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub kind: Kind,
    pub content: Option<String>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub xattrs: Attrs,
    pub acl: Attrs,
    pub target: Option<Bytes>,
    pub links: Vec<Bytes>,
    pub mtime: (i64, i64),
    pub rdev: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
}

pub fn hex(bytes: &[u8]) -> Bytes {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0xf) as usize] as char);
    }
    result
}

pub fn print_json(value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(io::stdout().lock(), value)?;
    println!();
    Ok(())
}

pub fn snapshot(root: &Path) -> Result<Tree> {
    Walk::default().run(root)
}

/// What a privileged walk may read: entries of one user on one filesystem.
struct Fence {
    owner: u32,
    device: u64,
}

impl Fence {
    fn admit(&self, meta: &Metadata, path: &Path) -> Result<()> {
        ensure!(
            meta.uid() == self.owner && meta.dev() == self.device,
            "{} belongs to another user or filesystem",
            path.display()
        );
        Ok(())
    }
}

#[derive(Default)]
struct Walk {
    fence: Option<Fence>,
    tree: Tree,
    inodes: BTreeMap<(u64, u64), Vec<Bytes>>,
}

impl Walk {
    fn run(mut self, root: &Path) -> Result<Tree> {
        ensure!(
            root.symlink_metadata()?.is_dir(),
            "root must be a directory"
        );
        self.visit(root, Path::new(""))?;
        for mut paths in self.inodes.into_values().filter(|paths| paths.len() > 1) {
            paths.sort_unstable();
            for name in &paths {
                self.tree.get_mut(name).unwrap().links.clone_from(&paths);
            }
        }
        Ok(self.tree)
    }

    /// Opens an entry without following a symlink. Behind a fence it must
    /// still be the entry that was admitted.
    fn open(&self, path: &Path, meta: &Metadata, flags: libc::c_int) -> Result<io::Result<File>> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | flags)
            .open(path);
        if let (Some(_), Ok(file)) = (&self.fence, &file) {
            let opened = file.metadata()?;
            ensure!(
                (opened.dev(), opened.ino()) == (meta.dev(), meta.ino()),
                "{} changed while it was read",
                path.display()
            );
        }
        Ok(file)
    }

    /// Records one entry. Behind a fence `path` starts at an open directory,
    /// so the kernel resolves only the last name, whatever happens above it.
    fn visit(&mut self, path: &Path, relative: &Path) -> Result<()> {
        let name = if relative.as_os_str().is_empty() {
            hex(b".")
        } else {
            hex(relative.as_os_str().as_bytes())
        };
        let meta = path
            .symlink_metadata()
            .with_context(|| format!("stat {}", path.display()))?;
        if let Some(fence) = &self.fence {
            fence.admit(&meta, relative)?;
        }
        let kind = meta.file_type();
        let mut unreadable = Vec::new();
        let (kind, content, target, rdev) = if kind.is_file() {
            let content = self.open(path, &meta, 0)?.and_then(hash);
            let content = capture(content, path, "content", &mut unreadable)?;
            (Kind::File, content, None, None)
        } else if kind.is_dir() {
            // The descriptor stays open until the children are done.
            let (_directory, base) = if self.fence.is_some() {
                let opened = self.open(path, &meta, libc::O_DIRECTORY)?;
                let opened = capture(opened, path, "children", &mut unreadable)?;
                let base = opened.as_ref().map(descriptor_path);
                (opened, base)
            } else {
                (None, Some(path.to_owned()))
            };
            let children =
                base.map(|base| capture(base.read_dir(), path, "children", &mut unreadable));
            if let Some(children) = children.transpose()?.flatten() {
                for child in children {
                    let child = child?;
                    self.visit(&child.path(), &relative.join(child.file_name()))?;
                }
            }
            (Kind::Directory, None, None, None)
        } else if kind.is_symlink() {
            let target = fs::read_link(path)?;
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
            self.inodes
                .entry((meta.dev(), meta.ino()))
                .or_default()
                .push(name.clone());
        }
        let (xattrs, acl) = capture(
            tree_metadata::read(path, kind == Kind::Directory),
            path,
            "attributes",
            &mut unreadable,
        )?
        .unwrap_or_default();
        self.tree.insert(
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
        Ok(())
    }
}

fn descriptor_path(file: &File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn hash(mut file: File) -> io::Result<String> {
    let mut hasher = blake3::Hasher::new();
    io::copy(&mut file, &mut hasher)?;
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

/// Snapshots a directory that the harness made, for a reader with privileges.
///
/// The harness vouches for `root` with a file beside it, named like it with
/// `.shit-diff-root` appended, that holds `DEVICE:INODE` of the directory.
/// The root, the marker and their parent must belong to `owner`, and nobody
/// else may be able to write the last two. Below the root every step starts
/// at an open directory and no symlink is followed. An entry of another user
/// or filesystem ends the walk. Needs `/proc`.
pub fn snapshot_marked(root: &Path, owner: u32) -> Result<Tree> {
    use std::io::Read;

    let open = |path: &Path, flags| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | flags)
            .open(path)
            .with_context(|| format!("open {}", path.display()))
    };
    let private = |meta: &Metadata| meta.uid() == owner && meta.mode() & 0o022 == 0;

    ensure!(root.is_absolute(), "the root must be an absolute path");
    let (parent, name) = root.parent().zip(root.file_name()).context("not a root")?;
    let parent = open(parent, libc::O_DIRECTORY)?;
    ensure!(
        private(&parent.metadata()?),
        "others can write beside the root"
    );
    let beside = descriptor_path(&parent);
    let mut marker_name = name.to_owned();
    marker_name.push(".shit-diff-root");
    let marker = open(&beside.join(marker_name), 0).context("the root has no marker")?;
    let meta = marker.metadata()?;
    ensure!(
        meta.is_file() && private(&meta),
        "the marker is not a private file"
    );
    let mut marked = String::new();
    marker.take(64).read_to_string(&mut marked)?;

    let directory = open(&beside.join(name), libc::O_DIRECTORY)?;
    let meta = directory.metadata()?;
    ensure!(
        marked.trim_end() == format!("{}:{}", meta.dev(), meta.ino()),
        "the marker names another directory"
    );
    let fence = Fence {
        owner,
        device: meta.dev(),
    };
    fence.admit(&meta, root)?;
    let walk = Walk {
        fence: Some(fence),
        ..Walk::default()
    };
    walk.run(&descriptor_path(&directory).join("."))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    const SECRET: &[u8] = b"outside";

    struct Fixture {
        temp: tempfile::TempDir,
        root: PathBuf,
        owner: u32,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let root = temp.path().join("tree");
            fs::create_dir_all(root.join("dir/inner"))?;
            fs::write(root.join("dir/inner/file"), b"inside")?;
            fs::hard_link(root.join("dir/inner/file"), root.join("link"))?;
            fs::write(temp.path().join("secret"), SECRET)?;
            let owner = temp.path().metadata()?.uid();
            let fixture = Self { temp, root, owner };
            fixture.mark()?;
            Ok(fixture)
        }

        fn marker(&self) -> PathBuf {
            self.temp.path().join("tree.shit-diff-root")
        }

        fn mark(&self) -> Result<()> {
            let meta = self.root.metadata()?;
            Ok(fs::write(
                self.marker(),
                format!("{}:{}\n", meta.dev(), meta.ino()),
            )?)
        }

        fn error(&self) -> String {
            format!(
                "{:#}",
                snapshot_marked(&self.root, self.owner).expect_err("the root was read")
            )
        }
    }

    #[test]
    fn a_marked_root_reads_like_a_plain_one() -> Result<()> {
        let fixture = Fixture::new()?;
        symlink("nowhere", fixture.root.join("dangling"))?;
        let tree = snapshot_marked(&fixture.root, fixture.owner)?;
        assert_eq!(tree, snapshot(&fixture.root)?);
        assert_eq!(tree.len(), 6);
        assert_eq!(tree[&hex(b"link")].links.len(), 2);
        Ok(())
    }

    #[test]
    fn a_root_needs_a_marker_of_its_own() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::remove_file(fixture.marker())?;
        assert!(fixture.error().contains("no marker"));

        // The marker of one directory does not vouch for its replacement.
        fixture.mark()?;
        fs::rename(&fixture.root, fixture.temp.path().join("old"))?;
        fs::create_dir(&fixture.root)?;
        assert!(fixture.error().contains("names another directory"));

        fs::rename(fixture.marker(), fixture.temp.path().join("marker"))?;
        symlink("marker", fixture.marker())?;
        assert!(fixture.error().contains("no marker"));
        Ok(())
    }

    #[test]
    fn a_root_must_be_private_to_its_owner() -> Result<()> {
        let mut fixture = Fixture::new()?;
        for path in [fixture.marker(), fixture.temp.path().to_owned()] {
            let mode = path.metadata()?.permissions();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode.mode() | 0o020))?;
            assert!(!fixture.error().is_empty());
            fs::set_permissions(&path, mode)?;
        }
        snapshot_marked(&fixture.root, fixture.owner)?;
        fixture.owner += 1;
        assert!(!fixture.error().is_empty());
        assert!(snapshot_marked(Path::new("/"), 0).is_err());
        assert!(snapshot_marked(Path::new("tree"), fixture.owner).is_err());
        Ok(())
    }

    #[test]
    fn symlinks_lead_nowhere() -> Result<()> {
        let fixture = Fixture::new()?;
        symlink("../secret", fixture.root.join("file"))?;
        symlink("..", fixture.root.join("up"))?;
        let tree = snapshot_marked(&fixture.root, fixture.owner)?;
        let secret = blake3::hash(SECRET).to_hex().to_string();
        assert!(
            tree.values()
                .all(|node| node.content.as_ref() != Some(&secret))
        );
        assert_eq!(tree[&hex(b"up")].kind, Kind::Symlink);
        assert!(!tree.contains_key(&hex(b"up/secret")));

        let real = fixture.temp.path().join("real");
        fs::rename(&fixture.root, &real)?;
        symlink("real", &fixture.root)?;
        assert!(!fixture.error().is_empty());
        Ok(())
    }

    #[test]
    fn a_replaced_entry_is_not_read() -> Result<()> {
        let fixture = Fixture::new()?;
        let path = fixture.root.join("link");
        let meta = path.symlink_metadata()?;
        let walk = Walk {
            fence: Some(Fence {
                owner: fixture.owner,
                device: meta.dev(),
            }),
            ..Walk::default()
        };
        assert!(walk.open(&path, &meta, 0)?.is_ok());
        fs::remove_file(&path)?;
        fs::hard_link(fixture.temp.path().join("secret"), &path)?;
        assert!(walk.open(&path, &meta, 0).is_err());
        fs::remove_file(&path)?;
        symlink("../secret", &path)?;
        assert!(walk.open(&path, &meta, 0)?.is_err());
        Ok(())
    }

    #[test]
    fn entries_of_other_users_and_filesystems_end_the_walk() -> Result<()> {
        let fixture = Fixture::new()?;
        let meta = fixture.root.metadata()?;
        let admit = |owner, device| Fence { owner, device }.admit(&meta, Path::new("dir"));
        admit(meta.uid(), meta.dev())?;
        assert!(admit(meta.uid() + 1, meta.dev()).is_err());
        assert!(admit(meta.uid(), meta.dev() + 1).is_err());
        Ok(())
    }
}
