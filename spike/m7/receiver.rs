// SPDX-License-Identifier: AGPL-3.0-or-later
use shit_proto::{ShimAck, decode_shim_notification, encode_frame};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;

fn main() {
    let listener = UnixListener::bind("shit-shim.sock").unwrap();
    let target = std::env::current_dir().unwrap().join("gui/b");
    let mut seen = Vec::new();
    let mut found = false;
    println!("ready");
    for conn in listener.incoming() {
        let mut stream = conn.unwrap();
        let mut header = [0; 4];
        stream.read_exact(&mut header).unwrap();
        let n = u32::from_be_bytes(header) as usize;
        // The driver sends a zero-length barrier after waitpid, including
        // for commands that never connected or did not wait for an ACK.
        if n == 0 {
            writeln!(stream, "{} {}", u8::from(found), seen.join(",")).unwrap();
            seen.clear();
            found = false;
            continue;
        }
        assert!(n <= 64 << 20);
        let mut frame = header.to_vec();
        frame.resize(n + 4, 0);
        stream.read_exact(&mut frame[4..]).unwrap();
        let note = decode_shim_notification(&frame).unwrap();
        seen.push(note.syscall);
        for pre in note.pre_image.iter().chain(&note.extra_pre_images) {
            if std::path::Path::new(&pre.path) == target && pre.bytes == b"old\n" {
                found = true;
            }
        }
        let _ = stream.write_all(&encode_frame(&ShimAck::Allow).unwrap());
    }
}
