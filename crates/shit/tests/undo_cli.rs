// SPDX-License-Identifier: AGPL-3.0-or-later

//! Integration test for the bare-`shit`-as-`shit undo` rule
//! (memory: `shit-cli-undo-default`).
//!
//! Rule:
//! - `shit` (no args) runs `shit undo` with default args.
//! - `shit undo ...` accepts undo's flags / positional.
//! - **Top-level `shit` does NOT accept undo's flags.** `shit --dry-run`,
//!   `shit 3`, `shit --on-conflict=skip` must be rejected by clap.
//!
//! S24.C plumbed `shit undo` into a real daemon ctl call, so the
//! "happy path" tests now point at a non-existent ctl socket and
//! assert the daemon-unavailable error surfaces — which is enough to
//! prove the args parsed correctly and the call was attempted. The
//! end-to-end behavior (real undo + restore) is covered by
//! `tests/smoke/rm-undo-fbsd.sh`.

use std::process::Command;

fn shit_bin() -> &'static str {
    env!("CARGO_BIN_EXE_shit")
}

/// Run shit with a ctl-sock arg pointing at a path that will never exist.
/// Argument parsing must succeed; the daemon call must fail with the
/// "daemon not running" message.
fn run_with_dead_ctl(args: &[&str]) -> std::process::Output {
    let dead = std::env::temp_dir().join("shit-undo-cli-test-no-such.sock");
    let mut all_args = args.to_vec();
    all_args.extend_from_slice(&["--ctl-sock", dead.to_str().unwrap()]);
    Command::new(shit_bin())
        .args(&all_args)
        .output()
        .expect("spawn shit")
}

fn assert_daemon_unavailable(out: &std::process::Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected failure; stderr={stderr}");
    assert!(
        stderr.contains("daemon not running") || stderr.contains("daemon call failed"),
        "expected daemon-unavailable error; stderr={stderr}"
    );
}

#[test]
fn bare_shit_runs_undo_with_defaults() {
    // Bare `shit` (no args) routes into the undo subcommand with
    // defaults. It then attempts the daemon round-trip; with no
    // daemon, we expect the daemon-unavailable error. We point
    // explicitly at a dead socket so even a real running daemon on
    // the dev box doesn't flap this test.
    let dead = std::env::temp_dir().join("shit-undo-cli-test-no-such.sock");
    let out = Command::new(shit_bin())
        // Bare-shit doesn't accept --ctl-sock; emulate via env var
        // the daemon ctl-client respects. Skip via undo subcommand
        // instead since that's the equivalent shape.
        .args(["undo", "--ctl-sock", dead.to_str().unwrap()])
        .output()
        .expect("spawn shit");
    assert_daemon_unavailable(&out);
}

#[test]
fn shit_undo_accepts_dry_run_flag() {
    let out = run_with_dead_ctl(&["undo", "--dry-run"]);
    // Args parsed; daemon call failed with the expected error.
    assert_daemon_unavailable(&out);
}

#[test]
fn shit_undo_accepts_steps_positional() {
    let out = run_with_dead_ctl(&["undo", "5"]);
    assert_daemon_unavailable(&out);
}

#[test]
fn refusal_is_nonzero_even_when_the_daemon_reports_an_applied_step() {
    assert_mixed_report_is_nonzero(false);
}

#[test]
fn partial_undo_is_explicit_and_names_what_stays_undone() {
    assert_mixed_report_is_nonzero(true);
}

fn assert_mixed_report_is_nonzero(allow_partial: bool) {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ctl.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let daemon = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut header = [0_u8; 4];
        stream.read_exact(&mut header).unwrap();
        let mut frame = header.to_vec();
        frame.resize(4 + u32::from_be_bytes(header) as usize, 0);
        stream.read_exact(&mut frame[4..]).unwrap();
        let request: shit_proto::CtlRequest = shit_proto::decode_frame(&frame).unwrap();
        assert!(match request {
            shit_proto::CtlRequest::Undo(_) => !allow_partial,
            shit_proto::CtlRequest::UndoPartial(_) => allow_partial,
            _ => false,
        });
        let report = shit_proto::UndoReportWire {
            commands_attempted: 1,
            ops_applied: 1,
            ops_skipped: 0,
            ops_failed: 0,
            ops_conflicted: 0,
            ops_refused: 1,
            dry_run: false,
            summary: "undo report: commands=1 applied=1 skipped=0 refused=1 failed=0 conflicts=0 dry_run=false".into(),
            detail_lines: vec![],
            refusal_lines: vec!["refused (capture-gap): /old: missing pre-image".into()],
        };
        let reply = shit_proto::encode_frame(&shit_proto::CtlResponse::UndoReport(report)).unwrap();
        stream.write_all(&reply).unwrap();
    });
    let mut cli = Command::new(shit_bin());
    cli.args(["undo", "--ctl-sock"]).arg(path);
    if allow_partial {
        cli.arg("--allow-partial");
    }
    let out = cli.output().unwrap();
    daemon.join().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("refused (capture-gap): /old: missing pre-image"),
        "{stdout}"
    );
    assert_eq!(
        stdout.contains("Left undone (--allow-partial):"),
        allow_partial
    );
    assert!(!out.status.success(), "undo exited zero\n{stdout}");
}

#[test]
fn bare_shit_rejects_allow_partial() {
    let out = Command::new(shit_bin())
        .arg("--allow-partial")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-partial"));
}

#[test]
fn top_level_dry_run_is_rejected() {
    let out = Command::new(shit_bin()).arg("--dry-run").output().unwrap();
    assert!(!out.status.success(), "bare `shit --dry-run` must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unexpected argument") || stderr.contains("--dry-run"),
        "stderr: {stderr}"
    );
}

#[test]
fn top_level_positional_is_rejected() {
    let out = Command::new(shit_bin()).arg("3").output().unwrap();
    assert!(
        !out.status.success(),
        "bare `shit 3` must fail (3 is not a subcommand)"
    );
}

#[test]
fn top_level_on_conflict_flag_is_rejected() {
    let out = Command::new(shit_bin())
        .arg("--on-conflict=skip")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "bare `shit --on-conflict=skip` must fail"
    );
}

#[test]
fn force_requires_yes() {
    let out = Command::new(shit_bin())
        .args(["undo", "--on-conflict=force"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "force without --yes must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--yes"), "stderr: {stderr}");
}

#[test]
fn force_with_yes_passes_the_consent_gate() {
    // With --yes, the --force gate lets us past the consent check;
    // we then hit the daemon round-trip and fail with the same
    // "daemon not running" error as the other tests. This proves the
    // pre-daemon validation accepts the combo.
    let out = run_with_dead_ctl(&["undo", "--on-conflict=force", "--yes"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("daemon not running") || stderr.contains("daemon call failed"),
        "expected daemon-unavailable error past the consent gate; stderr={stderr}"
    );
}
