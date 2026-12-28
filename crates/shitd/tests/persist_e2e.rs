// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end: spawn shitd, send a SessionOpen + PreExec + PostExec +
//! SessionClose via the UDS, then open the on-disk sqlite and assert the
//! command row landed with the right shape.

use shit_planner::{CaptureEventKind, CommandId, PlannerStore};
use shit_proto::{
    ConflictPolicyWire, CtlRequest, CtlResponse, HookMessage, ShellKind, ShimAck, ShimCommandKey,
    ShimNotification, ShimPreImage, UndoRequest, decode_frame, encode_frame, encode_shim_frame,
};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use uuid::Uuid;

fn shitd_bin() -> &'static str {
    env!("CARGO_BIN_EXE_shitd")
}

fn wait_for(path: &Path, deadline: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

struct Daemon {
    child: Child,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn hook_messages_persist_to_sqlite() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config.toml");
    let sock = tmp.path().join("hook.sock");
    let ctl = tmp.path().join("ctl.sock");
    let state = tmp.path().join("state");
    std::fs::write(
        &cfg,
        format!(
            r#"
idle_timeout_secs = 300
hook_socket_path = "{}"
ctl_socket_path = "{}"
state_dir = "{}"
lock_path = "{}/daemon.lock"
log_level = "warn"
"#,
            sock.display(),
            ctl.display(),
            state.display(),
            state.display(),
        ),
    )
    .unwrap();

    let stderr_file = std::fs::File::create(tmp.path().join("shitd.stderr")).unwrap();
    let child = Command::new(shitd_bin())
        .arg("--config")
        .arg(&cfg)
        // S24.A: persist-e2e test exercises hook journaling, not the
        // helper tier.
        .env("SHIT_HELPER_DISABLED", "1")
        .stdout(Stdio::null())
        .stderr(stderr_file)
        .spawn()
        .unwrap();
    let _d = Daemon { child };

    assert!(
        wait_for(&sock, Duration::from_secs(30)),
        "hook sock did not appear"
    );

    // Send: SessionOpen, PreExec, PostExec, SessionClose
    let session = Uuid::from_u128(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
    let client = UnixDatagram::unbound().unwrap();

    client
        .send_to(
            &encode_frame(&HookMessage::SessionOpen {
                session,
                shell_kind: ShellKind::Bash,
                parent_pid: 4242,
                tty: "/dev/ttys999".into(),
                ts_unix_nanos: 1,
            })
            .unwrap(),
            &sock,
        )
        .unwrap();
    client
        .send_to(
            &encode_frame(&HookMessage::PreExec {
                session,
                seq: 17,
                pid: 9876,
                cwd_inode: 100,
                cwd_dev: 200,
                cwd_path: "/tmp/persist_e2e".to_string(),
                ts_unix_nanos: 2,
                shell_kind: ShellKind::Bash,
                depth: 1,
                // AU26: PreExec carries cmd_string for refuse-list
                // matching. PostExec below will upsert with None;
                // the COALESCE in `put_command` must preserve this
                // value rather than clobber it to NULL.
                cmd_string: Some("git push origin main".to_string()),
            })
            .unwrap(),
            &sock,
        )
        .unwrap();
    client
        .send_to(
            &encode_frame(&HookMessage::PostExec {
                session,
                seq: 17,
                exit_code: 0,
                ts_unix_nanos: 3,
            })
            .unwrap(),
            &sock,
        )
        .unwrap();
    client
        .send_to(
            &encode_frame(&HookMessage::SessionClose {
                session,
                ts_unix_nanos: 4,
            })
            .unwrap(),
            &sock,
        )
        .unwrap();

    // Give the daemon a moment to ingest. UDS DGRAM is fire-and-forget so we
    // can't ack-wait; poll until the row appears.
    let index_path = state.join("index.sqlite");
    assert!(wait_for(&index_path, Duration::from_secs(5)));

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last_state = String::new();
    while Instant::now() < deadline {
        let idx = shit_store::Index::open(&index_path).unwrap();
        use shit_planner::{CommandId, PlannerStore};
        if let Some(cmd) = idx.command_by_id(CommandId { session, seq: 17 }) {
            if cmd.exit_code == Some(0) {
                assert_eq!(cmd.pid, 9876);
                assert_eq!(cmd.shell_kind, ShellKind::Bash);
                assert!(cmd.ended_at.is_some());
                // AU26: PreExec's cmd_string must survive the
                // PostExec upsert. The COALESCE in put_command
                // prevents the post-exec amend (which ships
                // cmd_string=None) from clobbering the PreExec
                // value.
                assert_eq!(
                    cmd.cmd_string.as_deref(),
                    Some("git push origin main"),
                    "cmd_string from PreExec must survive PostExec upsert via COALESCE"
                );
                return;
            } else {
                last_state = format!("{cmd:?}");
            }
        }
        drop(idx);
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("command row never reached completed state; last={last_state}");
}

#[test]
fn post_exec_drains_queued_shim_preimages_before_undo() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let hook = root.join("hook.sock");
    let ctl = root.join("ctl.sock");
    let shim = root.join("shit-shim.sock");
    let state = root.join("state");
    let cfg = root.join("config.toml");
    std::fs::write(
        &cfg,
        format!(
            "idle_timeout_secs = 0\nhook_socket_path = {:?}\nctl_socket_path = {:?}\nstate_dir = {:?}\nlock_path = {:?}\n",
            hook, ctl, state, state.join("daemon.lock"),
        ),
    ).unwrap();
    let daemon = Daemon {
        child: Command::new(shitd_bin())
            .arg("--config")
            .arg(&cfg)
            .env("SHIT_HELPER_DISABLED", "1")
            .env("SHIT_STRICT_CAPTURE", "0")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    };
    for socket in [&hook, &ctl, &shim] {
        assert!(
            wait_for(socket, Duration::from_secs(10)),
            "missing {socket:?}"
        );
    }

    let session = Uuid::now_v7();
    let command = CommandId { session, seq: 1 };
    let pid = std::process::id();
    let sender = UnixDatagram::unbound().unwrap();
    let send = |message| {
        sender
            .send_to(&encode_frame(&message).unwrap(), &hook)
            .unwrap()
    };
    send(HookMessage::SessionOpen {
        session,
        shell_kind: ShellKind::Bash,
        parent_pid: pid,
        tty: String::new(),
        ts_unix_nanos: 0,
    });
    let start = |seq| {
        send(HookMessage::PreExec {
            session,
            seq,
            pid,
            cwd_inode: 0,
            cwd_dev: 0,
            cwd_path: root.to_str().unwrap().to_string(),
            ts_unix_nanos: 0,
            shell_kind: ShellKind::Bash,
            depth: 1,
            cmd_string: Some("close drain fixture".into()),
        })
    };
    start(command.seq);
    let index = shit_store::Index::open(state.join("index.sqlite")).unwrap();
    wait_until(|| index.command_by_id(command).is_some());

    let daemon_pid = libc::pid_t::try_from(daemon.child.id()).unwrap();
    pause_child(daemon_pid);
    let first = root.join("before-post-exec");
    let second = root.join("after-post-exec");
    for path in [&first, &second] {
        std::fs::write(path, b"original\n").unwrap();
    }
    let original_metadata = [&first, &second].map(|path| std::fs::metadata(path).unwrap());
    let mutate_with_paused_daemon = |command, path: &Path| {
        let mut stream = send_preimage(&shim, command, path);
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let error = stream.read(&mut [0]).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ));
        std::fs::write(path, b"changed\n").unwrap();
    };
    mutate_with_paused_daemon(command, &first);
    send(HookMessage::PostExec {
        session,
        seq: command.seq,
        exit_code: 0,
        ts_unix_nanos: 0,
    });
    mutate_with_paused_daemon(command, &second);
    // SAFETY: the daemon is still this test's child.
    assert_eq!(unsafe { libc::kill(daemon_pid, libc::SIGCONT) }, 0);
    wait_until(|| {
        index
            .command_by_id(command)
            .is_some_and(|record| record.ended_at.is_some())
    });
    let events = index.events_for_command(command);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event.kind, CaptureEventKind::FilePreImage { .. }))
            .count(),
        2,
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event.kind, CaptureEventKind::CaptureRefused { .. })),
        "{events:?}"
    );

    let mut client = UnixStream::connect(&ctl).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .write_all(
            &encode_frame(&CtlRequest::Undo(UndoRequest {
                steps: 1,
                dry_run: false,
                on_conflict: ConflictPolicyWire::Abort,
                paths: Vec::new(),
                apply_shell_state: false,
            }))
            .unwrap(),
        )
        .unwrap();
    let CtlResponse::UndoReport(report) = decode_frame(&read_frame(&mut client)).unwrap() else {
        panic!("expected an undo report");
    };
    assert!(report.ops_applied >= 2, "{report:?}");
    assert_eq!(
        report.ops_refused + report.ops_failed + report.ops_conflicted,
        0,
        "{report:?}"
    );
    for (path, original) in [&first, &second].into_iter().zip(original_metadata) {
        assert_eq!(std::fs::read(path).unwrap(), b"original\n");
        let restored = std::fs::metadata(path).unwrap();
        assert_eq!(restored.mode(), original.mode());
        assert_eq!(restored.modified().unwrap(), original.modified().unwrap());
    }

    let mut late_client = send_preimage(&shim, command, &first);
    assert!(matches!(
        decode_frame(&read_frame(&mut late_client)).unwrap(),
        ShimAck::Allow
    ));
    wait_until(|| {
        index.events_for_command(command).iter().any(|event| matches!(&event.kind,
        CaptureEventKind::CaptureRefused { detail, .. } if detail.contains("after the command finished")
    ))
    });

    let final_command = CommandId { seq: 2, ..command };
    start(final_command.seq);
    wait_until(|| index.command_by_id(final_command).is_some());
    pause_child(daemon_pid);
    mutate_with_paused_daemon(final_command, &first);
    send(HookMessage::SessionClose {
        session,
        ts_unix_nanos: 0,
    });
    // SAFETY: the daemon is still this test's child.
    assert_eq!(unsafe { libc::kill(daemon_pid, libc::SIGCONT) }, 0);
    wait_until(|| {
        index
            .events_for_command(final_command)
            .iter()
            .any(|event| matches!(event.kind, CaptureEventKind::FilePreImage { .. }))
    });
    assert!(
        !index
            .events_for_command(final_command)
            .iter()
            .any(|event| matches!(event.kind, CaptureEventKind::CaptureRefused { .. }))
    );
}

fn pause_child(pid: libc::pid_t) {
    // SAFETY: this test owns the child and the pointer passed to waitpid.
    unsafe {
        assert_eq!(libc::kill(pid, libc::SIGSTOP), 0);
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, libc::WUNTRACED), pid);
        assert!(libc::WIFSTOPPED(status));
    }
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for daemon state"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn send_preimage(sock: &Path, command: CommandId, path: &Path) -> UnixStream {
    let metadata = std::fs::metadata(path).unwrap();
    let path_string = path.to_str().unwrap().to_string();
    let note = ShimNotification {
        pid: std::process::id(),
        syscall: "open".into(),
        arg: path_string.clone(),
        ts_unix_nanos: 0,
        pre_image: Some(ShimPreImage {
            path: path_string,
            dev: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            size: metadata.size(),
            mtime_unix_nanos: i128::from(metadata.mtime()) * 1_000_000_000
                + i128::from(metadata.mtime_nsec()),
            bytes: std::fs::read(path).unwrap(),
            xattr: None,
            flags: 0,
            observed: None,
        }),
        extra_pre_images: Vec::new(),
        failure: None,
        pre_stat: None,
        call_id: 0,
        outcome: None,
        command_key: Some(ShimCommandKey {
            session: command.session,
            seq: command.seq,
        }),
        obs: None,
    };
    let mut stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(&encode_shim_frame(&note).unwrap())
        .unwrap();
    stream
}

fn read_frame(stream: &mut UnixStream) -> Vec<u8> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).unwrap();
    let mut frame = prefix.to_vec();
    frame.resize(4 + u32::from_be_bytes(prefix) as usize, 0);
    stream.read_exact(&mut frame[4..]).unwrap();
    frame
}
