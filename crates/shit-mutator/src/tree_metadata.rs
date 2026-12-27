// SPDX-License-Identifier: AGPL-3.0-or-later

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::tree::{Attrs, hex};

pub(crate) fn read(path: &Path, directory: bool) -> io::Result<(Attrs, Attrs)> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    platform::read(&path, directory)
}

fn bytes(mut read: impl FnMut(*mut libc::c_void, usize) -> libc::ssize_t) -> io::Result<Vec<u8>> {
    let size = read(std::ptr::null_mut(), 0);
    if size < 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::Unsupported {
            Ok(Vec::new())
        } else {
            Err(error)
        };
    }
    let mut buffer = vec![0; size as usize];
    if !buffer.is_empty() {
        let size = read(buffer.as_mut_ptr().cast(), buffer.len());
        if size < 0 {
            return Err(io::Error::last_os_error());
        }
        buffer.truncate(size as usize);
    }
    Ok(buffer)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform {
    use super::*;

    pub(super) fn read(path: &CStr, _: bool) -> io::Result<(Attrs, Attrs)> {
        let list = bytes(|buf, size| unsafe {
            #[cfg(target_os = "linux")]
            {
                libc::llistxattr(path.as_ptr(), buf.cast(), size)
            }
            #[cfg(target_os = "macos")]
            {
                libc::listxattr(path.as_ptr(), buf.cast(), size, libc::XATTR_NOFOLLOW)
            }
        })?;
        let mut xattrs = Attrs::new();
        #[cfg(target_os = "linux")]
        let mut acl = Attrs::new();
        #[cfg(target_os = "macos")]
        let acl = super::native_acl::read(path, &[(0x100, b"extended")])?;
        for name in list
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
        {
            let key = CString::new(name)?;
            let value = bytes(|buf, size| unsafe {
                #[cfg(target_os = "linux")]
                {
                    libc::lgetxattr(path.as_ptr(), key.as_ptr(), buf.cast(), size)
                }
                #[cfg(target_os = "macos")]
                {
                    libc::getxattr(
                        path.as_ptr(),
                        key.as_ptr(),
                        buf.cast(),
                        size,
                        0,
                        libc::XATTR_NOFOLLOW,
                    )
                }
            })?;
            #[cfg(target_os = "linux")]
            if matches!(
                name,
                b"system.posix_acl_access" | b"system.posix_acl_default"
            ) {
                acl.insert(hex(name), hex(&value));
                continue;
            }
            xattrs.insert(hex(name), hex(&value));
        }
        Ok((xattrs, acl))
    }
}

#[cfg(target_os = "freebsd")]
mod platform {
    use super::*;

    pub(super) fn read(path: &CStr, directory: bool) -> io::Result<(Attrs, Attrs)> {
        let mut xattrs = Attrs::new();
        for (namespace, prefix) in [
            (libc::EXTATTR_NAMESPACE_USER, &b"user."[..]),
            (libc::EXTATTR_NAMESPACE_SYSTEM, &b"system."[..]),
        ] {
            let list = bytes(|buf, size| unsafe {
                libc::extattr_list_link(path.as_ptr(), namespace, buf, size)
            });
            // FreeBSD reserves the system namespace for privileged readers.
            let list = match list {
                Err(error)
                    if namespace == libc::EXTATTR_NAMESPACE_SYSTEM
                        && error.kind() == io::ErrorKind::PermissionDenied =>
                {
                    continue;
                }
                list => list?,
            };
            let mut names = list.as_slice();
            while let Some((&len, tail)) = names.split_first() {
                let (name, rest) = tail.split_at_checked(len as usize).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "truncated extattr name")
                })?;
                let key = CString::new(name)?;
                let value = bytes(|buf, size| unsafe {
                    libc::extattr_get_link(path.as_ptr(), namespace, key.as_ptr(), buf, size)
                })?;
                xattrs.insert(hex(&[prefix, name].concat()), hex(&value));
                names = rest;
            }
        }
        let types: &[(libc::c_int, &[u8])] = if directory {
            &[(2, b"access"), (3, b"default"), (4, b"nfsv4")]
        } else {
            &[(2, b"access"), (4, b"nfsv4")]
        };
        Ok((xattrs, super::native_acl::read(path, types)?))
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod native_acl {
    use super::*;

    unsafe extern "C" {
        fn acl_get_link_np(path: *const libc::c_char, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_to_text(acl: *mut libc::c_void, len: *mut libc::ssize_t) -> *mut libc::c_char;
        fn acl_free(object: *mut libc::c_void) -> libc::c_int;
    }

    pub(super) fn read(path: &CStr, types: &[(libc::c_int, &[u8])]) -> io::Result<Attrs> {
        let mut attrs = Attrs::new();
        for &(kind, name) in types {
            let acl = unsafe { acl_get_link_np(path.as_ptr(), kind) };
            if acl.is_null() {
                let error = io::Error::last_os_error();
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENOENT | libc::ENOTSUP | libc::EINVAL)
                ) {
                    continue;
                }
                return Err(error);
            }
            let text = unsafe { acl_to_text(acl, std::ptr::null_mut()) };
            let error = io::Error::last_os_error();
            unsafe { acl_free(acl) };
            if text.is_null() {
                return Err(error);
            }
            attrs.insert(hex(name), hex(unsafe { CStr::from_ptr(text).to_bytes() }));
            unsafe { acl_free(text.cast()) };
        }
        Ok(attrs)
    }
}
