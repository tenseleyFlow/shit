// SPDX-License-Identifier: AGPL-3.0-or-later

//! FreeBSD libc entry points that call internal syscalls instead of the public open wrappers.

use crate::{entry_note, next, policy};
use libc::{
    FILE, O_APPEND, O_CLOEXEC, O_CREAT, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, c_char, c_int,
};
use std::cell::Cell;
use std::ffi::CStr;
use std::sync::OnceLock;

core::arch::global_asm!(
    ".symver fopen, fopen@FBSD_1.0",
    ".symver mkstemp, mkstemp@FBSD_1.0",
    ".symver mkostemp, mkostemp@FBSD_1.3",
    ".symver mkstemps, mkstemps@FBSD_1.0",
    ".symver mkostemps, mkostemps@FBSD_1.3",
    ".symver mkdtemp, mkdtemp@FBSD_1.0",
);

macro_rules! real {
    ($name:ident, $ty:ty) => {{
        static SYMBOL: OnceLock<usize> = OnceLock::new();
        let addr = policy::with_saved_errno(|| {
            next::lookup(&SYMBOL, concat!(stringify!($name), "\0").as_bytes())
        });
        if addr == 0 {
            None
        } else {
            // SAFETY: this is the next definition of the corresponding libc symbol.
            Some(unsafe { std::mem::transmute::<usize, $ty>(addr) })
        }
    }};
}

type Mkstemp = unsafe extern "C" fn(*mut c_char) -> c_int;
type MkstempWithInt = unsafe extern "C" fn(*mut c_char, c_int) -> c_int;
type Mkostemps = unsafe extern "C" fn(*mut c_char, c_int, c_int) -> c_int;

fn temp_file(template: *mut c_char, flags: c_int, call: impl FnOnce() -> c_int) -> c_int {
    let capture = policy::with_saved_errno(|| {
        policy::generated_entry_begin(&entry_note::wire_path(template))
    });
    let fd = call();
    if fd >= 0
        && let Some(capture) = capture
    {
        policy::with_saved_errno(|| {
            capture.file_created(
                &entry_note::wire_path(template),
                fd,
                flags | O_RDWR | O_CREAT | O_EXCL,
            );
        });
    }
    fd
}

/// # Safety
/// `template` must satisfy the libc `mkstemp` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mkstemp(template: *mut c_char) -> c_int {
    let Some(real) = real!(mkstemp, Mkstemp) else {
        return no_symbol(-1);
    };
    temp_file(template, 0, || unsafe { real(template) })
}

/// # Safety
/// `template` must satisfy the libc `mkostemp` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mkostemp(template: *mut c_char, flags: c_int) -> c_int {
    let Some(real) = real!(mkostemp, MkstempWithInt) else {
        return no_symbol(-1);
    };
    temp_file(template, flags, || unsafe { real(template, flags) })
}

/// # Safety
/// `template` and `suffix_len` must satisfy the libc `mkstemps` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mkstemps(template: *mut c_char, suffix_len: c_int) -> c_int {
    let Some(real) = real!(mkstemps, MkstempWithInt) else {
        return no_symbol(-1);
    };
    temp_file(template, 0, || unsafe { real(template, suffix_len) })
}

/// # Safety
/// `template` and `suffix_len` must satisfy the libc `mkostemps` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mkostemps(
    template: *mut c_char,
    suffix_len: c_int,
    flags: c_int,
) -> c_int {
    let Some(real) = real!(mkostemps, Mkostemps) else {
        return no_symbol(-1);
    };
    temp_file(template, flags, || unsafe {
        real(template, suffix_len, flags)
    })
}

/// # Safety
/// `template` must satisfy the libc `mkdtemp` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mkdtemp(template: *mut c_char) -> *mut c_char {
    type Mkdtemp = unsafe extern "C" fn(*mut c_char) -> *mut c_char;
    let Some(real) = real!(mkdtemp, Mkdtemp) else {
        return no_symbol(std::ptr::null_mut());
    };
    let capture = policy::with_saved_errno(|| {
        policy::generated_entry_begin(&entry_note::wire_path(template))
    });
    // SAFETY: the caller supplies libc's writable template buffer.
    let result = unsafe { real(template) };
    if !result.is_null()
        && let Some(capture) = capture
    {
        policy::with_saved_errno(|| capture.directory_created(&entry_note::wire_path(result)));
    }
    result
}

fn no_symbol<T>(failure: T) -> T {
    // SAFETY: set_errno writes the calling thread's errno slot.
    unsafe { policy::set_errno(libc::ENOSYS) };
    failure
}

/// Classify known characters for capture. Unknown modes go to libc untouched.
fn observed_fopen_flags(mode: &[u8]) -> Option<c_int> {
    let (&first, modifiers) = mode.split_first()?;
    let (mut access, mut flags) = match first {
        b'r' => (O_RDONLY, 0),
        b'w' => (O_WRONLY, O_CREAT | O_TRUNC),
        b'a' => (O_WRONLY, O_CREAT | O_APPEND),
        _ => return None,
    };
    for &modifier in modifiers {
        match modifier {
            b'+' => access = O_RDWR,
            b'x' => flags |= O_EXCL,
            b'e' => flags |= O_CLOEXEC,
            b'b' => {}
            _ => return None,
        }
    }
    Some(access | flags)
}

/// `fopen(3)` uses libc's internal `_open` on FreeBSD.
///
/// # Safety
/// `path` and `mode` must satisfy the libc `fopen` contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fopen(path: *const c_char, mode: *const c_char) -> *mut FILE {
    type Fopen = unsafe extern "C" fn(*const c_char, *const c_char) -> *mut FILE;
    // SAFETY: __error returns the calling thread's errno slot.
    let errno = unsafe { *libc::__error() };
    let Some(real) = real!(fopen, Fopen) else {
        return no_symbol(std::ptr::null_mut());
    };
    let Some(mode_text) = (!mode.is_null()).then(|| unsafe { CStr::from_ptr(mode).to_bytes() })
    else {
        unsafe { policy::set_errno(errno) };
        return unsafe { real(path, mode) };
    };
    let Some(flags) = observed_fopen_flags(mode_text) else {
        unsafe { policy::set_errno(errno) };
        return unsafe { real(path, mode) };
    };

    let result = Cell::new(std::ptr::null_mut());
    policy::write_open(
        "open",
        flags,
        || policy::OpenTarget::Path(entry_note::wire_path(path)),
        |attempt_flags| {
            // The shared open policy only adds O_EXCL. Let libc interpret
            // the original mode, with an extra x for that one attempt.
            let mut exclusive = Vec::new();
            let libc_mode = if attempt_flags != flags {
                exclusive.extend_from_slice(mode_text);
                exclusive.extend_from_slice(b"x\0");
                exclusive.as_ptr().cast::<c_char>()
            } else {
                mode
            };
            unsafe { policy::set_errno(errno) };
            // SAFETY: libc_mode is either the caller's mode or a live C string.
            let stream = unsafe { real(path, libc_mode) };
            result.set(stream);
            if stream.is_null() {
                -1
            } else {
                policy::with_saved_errno(|| unsafe { libc::fileno(stream) })
            }
        },
    );
    result.get()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::test_capture;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn fopen_reports_the_birth_and_captures_an_existing_files_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        let create = test_capture::capture(|| unsafe {
            let stream = fopen(name.as_ptr(), c"w+be".as_ptr());
            assert!(!stream.is_null());
            assert_ne!(
                libc::fcntl(libc::fileno(stream), libc::F_GETFD) & libc::FD_CLOEXEC,
                0
            );
            assert!(libc::fputs(c"original".as_ptr(), stream) >= 0);
            assert_eq!(libc::fclose(stream), 0);
        });
        assert_eq!(create.len(), 1, "{create:#?}");
        assert_eq!(create[0].syscall, "open_create");
        assert!(create[0].obs.is_some());
        let overwrite = test_capture::capture(|| unsafe {
            let stream = fopen(name.as_ptr(), c"w".as_ptr());
            assert!(!stream.is_null());
            assert_eq!(libc::fclose(stream), 0);
        });
        assert_eq!(overwrite.len(), 1, "{overwrite:#?}");
        assert_eq!(overwrite[0].pre_image.as_ref().unwrap().bytes, b"original");
        assert!(std::fs::read(&path).unwrap().is_empty());
    }

    #[test]
    fn fopen_leaves_unrecognized_modes_to_libc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid");
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        let notes = test_capture::capture(|| unsafe {
            assert!(fopen(name.as_ptr(), c"q".as_ptr()).is_null());
            assert_eq!(*libc::__error(), libc::EINVAL);
        });
        assert!(notes.is_empty());
        assert!(!path.exists());
    }

    fn check_temp_file(suffix: &str, cloexec: bool, create: impl FnOnce(*mut c_char) -> c_int) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("entry.XXXXXX{suffix}"));
        let mut template = CString::new(path.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        let notes = test_capture::capture(|| {
            let fd = create(template.as_mut_ptr().cast());
            assert!(fd >= 0, "{}", std::io::Error::last_os_error());
            // SAFETY: fd was returned by the successful creator.
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC != 0,
                cloexec
            );
            assert_eq!(unsafe { libc::close(fd) }, 0);
        });
        let actual = CStr::from_bytes_until_nul(&template).unwrap();
        assert!(actual.to_bytes().ends_with(suffix.as_bytes()));
        let actual_path = std::path::Path::new(std::ffi::OsStr::from_bytes(actual.to_bytes()));
        assert!(actual_path.is_file());
        assert_eq!(notes.len(), 1, "{notes:#?}");
        assert_eq!(notes[0].syscall, "open_create");
        assert_eq!(notes[0].arg.as_bytes(), actual.to_bytes());
        assert!(notes[0].obs.is_some());
    }

    #[test]
    fn mkstemp_reports_the_generated_birth() {
        check_temp_file("", false, |template| unsafe { mkstemp(template) });
    }

    #[test]
    fn mkostemp_reports_the_generated_birth_and_keeps_flags() {
        check_temp_file("", true, |template| unsafe {
            mkostemp(template, O_CLOEXEC)
        });
    }

    #[test]
    fn mkstemps_reports_the_generated_birth_and_keeps_the_suffix() {
        check_temp_file(".suffix", false, |template| unsafe {
            mkstemps(template, 7)
        });
    }

    #[test]
    fn mkostemps_reports_the_generated_birth_and_keeps_flags_and_suffix() {
        check_temp_file(".suffix", true, |template| unsafe {
            mkostemps(template, 7, O_CLOEXEC)
        });
    }

    #[test]
    fn mkdtemp_reports_the_generated_directory_birth() {
        use shit_proto::entry_evidence::Operation;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("entry.XXXXXX");
        let mut template = CString::new(path.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        let notes = test_capture::capture(|| {
            let pointer = template.as_mut_ptr().cast();
            assert_eq!(unsafe { mkdtemp(pointer) }, pointer);
        });
        let actual = CStr::from_bytes_until_nul(&template).unwrap();
        let actual_path = std::path::Path::new(std::ffi::OsStr::from_bytes(actual.to_bytes()));
        assert!(actual_path.is_dir());
        assert_eq!(notes.len(), 1, "{notes:#?}");
        assert_eq!(notes[0].syscall, "mkdir");
        assert_eq!(notes[0].arg.as_bytes(), actual.to_bytes());
        assert_eq!(notes[0].obs.as_ref().unwrap().op, Operation::Mkdir);
    }
}
