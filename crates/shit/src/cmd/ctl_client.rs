// SPDX-License-Identifier: AGPL-3.0-or-later

//! Generic daemon ctl-socket client used by gc / pin / forget / list.
//!
//! `shit status` predates this and has its own copy; refactoring it to
//! share this helper is a tidy-up follow-up that doesn't change
//! behavior. Until then, two implementations is the lesser cost.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use shit_proto::{CtlRequest, CtlResponse, decode_frame, encode_frame};

use crate::exitcode::{CliError, DAEMON_UNAVAILABLE, GENERIC_FAILURE};

const TIMEOUT: Duration = Duration::from_secs(60);

/// Send one CtlRequest, wait one CtlResponse. Maps connection errors
/// to `CliError::Failed { code: DAEMON_UNAVAILABLE }` so the CLI
/// exit-code contract holds.
pub fn call(path: &Path, req: &CtlRequest) -> Result<CtlResponse, CliError> {
    let mut stream = UnixStream::connect(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => CliError::fail(
            DAEMON_UNAVAILABLE,
            format!("daemon not running (no ctl socket at {})", path.display()),
        ),
        _ => CliError::fail(GENERIC_FAILURE, format!("connect ctl: {e}")),
    })?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    let bytes =
        encode_frame(req).map_err(|e| CliError::fail(GENERIC_FAILURE, format!("encode: {e}")))?;
    stream
        .write_all(&bytes)
        .map_err(|e| CliError::fail(GENERIC_FAILURE, format!("write: {e}")))?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let total = 4 + u32::from_be_bytes(header) as usize;
    if !(5..=shit_proto::MAX_FRAME_SIZE).contains(&total) {
        return Err(CliError::fail(
            GENERIC_FAILURE,
            format!("invalid control response length: {total}"),
        ));
    }
    let mut frame = vec![0; total];
    frame[..4].copy_from_slice(&header);
    stream.read_exact(&mut frame[4..])?;
    let resp = decode_frame(&frame)
        .map_err(|e| CliError::fail(GENERIC_FAILURE, format!("decode: {e}")))?;
    Ok(resp)
}
