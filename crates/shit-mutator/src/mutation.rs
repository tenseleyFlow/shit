// SPDX-License-Identifier: AGPL-3.0-or-later

use std::ffi::CStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, PermissionsExt, symlink};
use std::path::Path;

use anyhow::Result;

use crate::{Action, Entry, Profile};

const XATTR: &CStr = c"user.shit.diff";
const ACL: &CStr = c"system.posix_acl_access";

fn syscall(result: libc::c_int) -> io::Result<()> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(crate) fn check_shim() -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(expected) = std::env::var_os("SHIT_DIFF_EXPECT_SHIM") {
        let shim = std::env::var("SHIT_DIFF_SHIM")?;
        let maps = fs::read_to_string("/proc/self/maps")?;
        let loaded = maps.lines().any(|line| line.ends_with(&shim));
        anyhow::ensure!(
            expected == if loaded { "present" } else { "absent" },
            "preload shim mapping in /proc/self/maps: expected {expected:?}, loaded={loaded}"
        );
    }
    Ok(())
}

pub(crate) fn apply(action: &Action, previous_gate: Option<RawFd>) -> (Entry, Option<Child>) {
    use Profile::*;
    let path = action.path();
    let other = action.other();
    let bytes = &action.bytes;
    let bytes_hex = || {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join("")
    };
    let offset = action.offset;
    let len = 12 + offset;
    let mut args = vec![path.to_owned()];
    let mut child = None;
    let mut skipped = None;
    let (call, result) = match action.op {
        Create => {
            args.extend(["O_RDWR|O_CREAT|O_EXCL".into(), bytes_hex()]);
            (
                "std::fs open / Write::write_all",
                File::create_new(path).and_then(|mut f| f.write_all(bytes)),
            )
        }
        Write => {
            args.extend([offset.to_string(), bytes_hex()]);
            (
                "FileExt::write_all_at",
                OpenOptions::new()
                    .write(true)
                    .open(path)
                    .and_then(|f| f.write_all_at(bytes, offset)),
            )
        }
        Append => {
            args.extend(["O_WRONLY|O_APPEND".into(), bytes_hex()]);
            (
                "std::fs open / Write::write_all",
                OpenOptions::new()
                    .append(true)
                    .open(path)
                    .and_then(|mut f| f.write_all(bytes)),
            )
        }
        TruncateFd => {
            args.push(len.to_string());
            (
                "File::set_len",
                OpenOptions::new()
                    .write(true)
                    .open(path)
                    .and_then(|f| f.set_len(len)),
            )
        }
        TruncatePath => {
            args.push(len.to_string());
            (
                "truncate",
                syscall(unsafe { libc::truncate(action.path.as_ptr(), len as libc::off_t) }),
            )
        }
        Unlink => ("std::fs::remove_file", fs::remove_file(path)),
        Rename | RenameOver => {
            args.push(other.into());
            ("std::fs::rename", fs::rename(path, other))
        }
        Exchange => {
            args.extend([other.into(), "RENAME_EXCHANGE".into()]);
            (
                "renameat2",
                linux_operation(&mut skipped, || linux::exchange(action)),
            )
        }
        Mkdir => ("std::fs::create_dir", fs::create_dir(path)),
        Rmdir => ("std::fs::remove_dir", fs::remove_dir(path)),
        Hardlink => {
            args.push(other.into());
            ("std::fs::hard_link", fs::hard_link(path, other))
        }
        Symlink | SymlinkBytes => {
            use std::os::unix::ffi::OsStrExt;
            let target: &[u8] = if matches!(action.op, Symlink) {
                b"missing-target"
            } else {
                b"missing-\xff"
            };
            args.push(format!("{target:02x?}"));
            (
                "symlink",
                symlink(std::ffi::OsStr::from_bytes(target), path),
            )
        }
        Chmod => {
            let mode = 0o700 | (offset as u32);
            args.push(format!("{mode:o}"));
            (
                "chmod",
                fs::set_permissions(path, fs::Permissions::from_mode(mode)),
            )
        }
        Chown => {
            let result = match alternate_group() {
                Ok(Some(gid)) => {
                    args.extend(["uid=-1".into(), format!("gid={gid}")]);
                    syscall(unsafe { libc::chown(action.path.as_ptr(), !0, gid) })
                }
                Ok(None) => {
                    skipped = Some("no supplementary group distinct from effective gid");
                    Ok(())
                }
                Err(err) => Err(err),
            };
            ("chown", result)
        }
        Utimes => {
            let seconds = 1_650_000_000 + offset;
            let time = libc::timeval {
                tv_sec: seconds as _,
                tv_usec: 123,
            };
            args.extend([seconds.to_string(), time.tv_usec.to_string()]);
            (
                "libc::utimes (libc-selected syscall)",
                syscall(unsafe { libc::utimes(action.path.as_ptr(), [time; 2].as_ptr()) }),
            )
        }
        XattrSet => {
            args.extend([XATTR.to_string_lossy().into_owned(), bytes_hex()]);
            (
                "setxattr",
                linux_operation(&mut skipped, || linux::setxattr(&action.path, XATTR, bytes)),
            )
        }
        XattrRemove => {
            args.push(XATTR.to_string_lossy().into_owned());
            (
                "removexattr",
                linux_operation(&mut skipped, || linux::removexattr(&action.path)),
            )
        }
        Acl => {
            args.extend([
                ACL.to_string_lossy().into_owned(),
                "user::rw-,user:65534:r--,group::r--,mask::r--,other::r--".into(),
            ]);
            (
                "setxattr",
                linux_operation(&mut skipped, || linux::set_acl(&action.path)),
            )
        }
        Mmap => {
            args.extend(["MAP_SHARED".into(), offset.to_string(), bytes_hex()]);
            ("mmap/msync", mmap_write(path, offset as usize, bytes))
        }
        Mkfifo => {
            args.push("0600".into());
            (
                "libc::mkfifo (libc-selected syscall)",
                syscall(unsafe { libc::mkfifo(action.path.as_ptr(), 0o600) }),
            )
        }
        Tmpfile => {
            args.extend([
                "O_TMPFILE|O_RDWR".into(),
                "0600".into(),
                "AT_SYMLINK_FOLLOW".into(),
                bytes_hex(),
            ]);
            (
                "libc::open / Write::write_all / libc::linkat",
                linux_operation(&mut skipped, || linux::tmpfile(action)),
            )
        }
        CopyFileRange => {
            args.extend([other.into(), "8".into()]);
            (
                "copy_file_range",
                linux_operation(&mut skipped, || linux::copy(action)),
            )
        }
        ChildWrite => {
            args.extend([offset.to_string(), bytes_hex()]);
            let result = Child::start(action, previous_gate).map(|started| {
                child = Some(started);
            });
            ("libc::fork / libc::open / libc::pwrite", result)
        }
        RemovedCwd => {
            args.extend([other.into(), "AT_REMOVEDIR".into(), bytes_hex()]);
            (
                "chdir / libc::unlinkat / Write::write_all",
                write_after_rmdir(action),
            )
        }
        Mixed | LargeTree => unreachable!("plans contain concrete operations"),
    };
    let mut entry = Entry {
        index: action.index,
        operation: action.op,
        api: call,
        args,
        errno: 0,
        skipped,
    };
    entry.result(result);
    (entry, child)
}

fn linux_operation(
    skipped: &mut Option<&'static str>,
    f: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if cfg!(target_os = "linux") {
        f()
    } else {
        *skipped = Some("Linux operation unsupported on this platform");
        Ok(())
    }
}

fn alternate_group() -> io::Result<Option<libc::gid_t>> {
    let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    syscall(n)?;
    if n == 0 {
        return Ok(None);
    }
    let mut groups = vec![0; n as usize];
    let n = unsafe { libc::getgroups(n, groups.as_mut_ptr()) };
    syscall(n)?;
    groups.truncate(n as usize);
    let effective = unsafe { libc::getegid() };
    Ok(groups.into_iter().filter(|group| *group != effective).min())
}

fn mmap_write(path: &str, offset: usize, bytes: &[u8]) -> io::Result<()> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let len = offset + bytes.len();
    // The fixture and all truncation operations leave at least this many bytes.
    let mapping = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if mapping == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            mapping.cast::<u8>().add(offset),
            bytes.len(),
        );
        let result = syscall(libc::msync(mapping, len, libc::MS_SYNC));
        result.and(syscall(libc::munmap(mapping, len)))
    }
}

fn write_after_rmdir(action: &Action) -> io::Result<()> {
    let root = File::open(".")?;
    let mut file = OpenOptions::new().write(true).open(action.other())?;
    std::env::set_current_dir(action.path())?;
    let result = syscall(unsafe {
        libc::unlinkat(root.as_raw_fd(), action.path.as_ptr(), libc::AT_REMOVEDIR)
    })
    .and_then(|()| file.write_all(&action.bytes));
    result.and(syscall(unsafe { libc::fchdir(root.as_raw_fd()) }))
}

pub(crate) struct Child {
    pid: libc::pid_t,
    gate: OwnedFd,
    status: OwnedFd,
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [-1; 2];
    syscall(unsafe { libc::pipe(ends.as_mut_ptr()) })?;
    Ok(unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) })
}

impl Child {
    pub(crate) fn gate_fd(&self) -> RawFd {
        self.gate.as_raw_fd()
    }

    fn start(action: &Action, previous_gate: Option<RawFd>) -> io::Result<Self> {
        let (read_gate, write_gate) = pipe()?;
        let (read_status, write_status) = pipe()?;
        let pid = unsafe { libc::fork() };
        syscall(pid)?;
        if pid == 0 {
            // Only async-signal-safe calls in the child. A one-byte read waits
            // until the parent has finished the next operation and closes the pipe.
            unsafe {
                libc::close(write_gate.as_raw_fd());
                libc::close(read_status.as_raw_fd());
                if let Some(fd) = previous_gate {
                    libc::close(fd);
                }
                let mut byte = 0u8;
                while libc::read(read_gate.as_raw_fd(), (&mut byte as *mut u8).cast(), 1) < 0 {
                    if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                        libc::_exit(125);
                    }
                }
                let fd = libc::open(action.path.as_ptr(), libc::O_WRONLY);
                let written = if fd < 0 {
                    -1
                } else {
                    libc::pwrite(
                        fd,
                        action.bytes.as_ptr().cast(),
                        action.bytes.len(),
                        action.offset as libc::off_t,
                    )
                };
                let errno = if written < 0 {
                    io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EIO)
                } else if written as usize == action.bytes.len() {
                    0
                } else {
                    libc::EIO
                };
                let status = errno.to_ne_bytes();
                if libc::write(
                    write_status.as_raw_fd(),
                    status.as_ptr().cast(),
                    status.len(),
                ) != status.len() as isize
                {
                    libc::_exit(125);
                }
                libc::_exit(0);
            }
        }
        Ok(Self {
            pid,
            gate: write_gate,
            status: read_status,
        })
    }

    pub(crate) fn finish(self) -> io::Result<()> {
        use std::io::Read;

        drop(self.gate);
        let mut status = 0;
        loop {
            let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
            if rc == self.pid {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let mut errno = [0; 4];
        File::from(self.status).read_exact(&mut errno)?;
        let errno = i32::from_ne_bytes(errno);
        if errno == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(errno))
        }
    }
}

pub(crate) fn seed_xattr(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    linux_operation(&mut None, || {
        linux::setxattr(&path, XATTR, b"original xattr")
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    pub(super) fn exchange(action: &Action) -> io::Result<()> {
        syscall(unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                action.path.as_ptr(),
                libc::AT_FDCWD,
                action.other.as_ptr(),
                libc::RENAME_EXCHANGE,
            ) as libc::c_int
        })
    }

    pub(super) fn setxattr(path: &CStr, name: &CStr, value: &[u8]) -> io::Result<()> {
        syscall(unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        })
    }

    pub(super) fn removexattr(path: &CStr) -> io::Result<()> {
        syscall(unsafe { libc::removexattr(path.as_ptr(), XATTR.as_ptr()) })
    }

    pub(super) fn set_acl(path: &CStr) -> io::Result<()> {
        // Linux POSIX ACL xattr ABI uses little-endian version 2 and
        // (tag, permission, id) tuples. A named user keeps the ACL on disk.
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (1u16, 6u16, u32::MAX),
            (2, 4, 65534),
            (4, 4, u32::MAX),
            (16, 4, u32::MAX),
            (32, 4, u32::MAX),
        ] {
            value.extend(tag.to_le_bytes());
            value.extend(perm.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        setxattr(path, ACL, &value)
    }

    pub(super) fn tmpfile(action: &Action) -> io::Result<()> {
        let fd = unsafe { libc::open(c".".as_ptr(), libc::O_TMPFILE | libc::O_RDWR, 0o600) };
        syscall(fd)?;
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(&action.bytes)?;
        let source = std::ffi::CString::new(format!("/proc/self/fd/{fd}")).unwrap();
        syscall(unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                action.path.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        })
    }

    pub(super) fn copy(action: &Action) -> io::Result<()> {
        let src = File::open(action.path())?;
        let dst = OpenOptions::new().write(true).open(action.other())?;
        let copied = unsafe {
            libc::syscall(
                libc::SYS_copy_file_range,
                src.as_raw_fd(),
                std::ptr::null_mut::<libc::loff_t>(),
                dst.as_raw_fd(),
                std::ptr::null_mut::<libc::loff_t>(),
                8usize,
                0u32,
            )
        };
        if copied == 8 {
            Ok(())
        } else if copied < 0 {
            Err(io::Error::last_os_error())
        } else {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod linux {
    use super::*;

    pub(super) fn exchange(_: &Action) -> io::Result<()> {
        unreachable!()
    }
    pub(super) fn setxattr(_: &CStr, _: &CStr, _: &[u8]) -> io::Result<()> {
        unreachable!()
    }
    pub(super) fn removexattr(_: &CStr) -> io::Result<()> {
        unreachable!()
    }
    pub(super) fn set_acl(_: &CStr) -> io::Result<()> {
        unreachable!()
    }
    pub(super) fn tmpfile(_: &Action) -> io::Result<()> {
        unreachable!()
    }
    pub(super) fn copy(_: &Action) -> io::Result<()> {
        unreachable!()
    }
}
