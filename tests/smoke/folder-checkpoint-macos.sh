#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SMOKE_NAME: folder-checkpoint-macos
# SMOKE_PLATFORM: macos
# SMOKE_TIER_REQUIRED: any
# SMOKE_RUNNER_HINT: macos-15
# SMOKE_TIMEOUT_SEC: 240

set -euo pipefail
if [ "$(uname -s)" != Darwin ]; then
    printf '%s\n' "SKIP: folder checkpoint requires macOS"
    exit 0
fi

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${SHIT_SMOKE_BIN_DIR:=${repo}/target/release}"
# Pass an explicit template because macOS mktemp -t can choose a path
# longer than Darwin's sun_path once the helper appends its socket name.
SHIT_SMOKE_TMP="$(mktemp -d /private/tmp/shit-smoke.XXXXXX)"
trap 'rm -rf -- "${SHIT_SMOKE_TMP}"' EXIT
export SHIT_SMOKE_TMP SHIT_SMOKE_BIN_DIR
export XDG_RUNTIME_DIR="${SHIT_SMOKE_TMP}/runtime"
export XDG_STATE_HOME="${SHIT_SMOKE_TMP}/state-home"
export XDG_CONFIG_HOME="${SHIT_SMOKE_TMP}/config"
mkdir -m 700 -- "${XDG_RUNTIME_DIR}" "${XDG_STATE_HOME}" "${XDG_CONFIG_HOME}"
export SHIT_HELPER_DISABLED=1 SHIT_STRICT_CAPTURE=0

python3 - <<'PY'
import contextlib
import json
import os
from pathlib import Path
import shlex
import sqlite3
import statistics
import subprocess as sp
import time
import uuid

scratch = Path(os.environ["SHIT_SMOKE_TMP"]).resolve()
bins = Path(os.environ["SHIT_SMOKE_BIN_DIR"]).resolve()
hook = Path(os.environ["XDG_RUNTIME_DIR"]) / "shit.sock"
ctl = hook.with_name("shit-ctl.sock")
watched = scratch / "watched"
outside = scratch / "outside"
watched.mkdir()
outside.mkdir()
scope = f"Folder checkpoint for {watched} covers direct children only."
limitation = "Changes elsewhere by programs without the preload library were not observed."


def run(*args, check=True):
    result = sp.run(args, text=True, capture_output=True)
    if check and result.returncode:
        raise RuntimeError(f"{args!r} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result


def cli(*args, check=True):
    return run(bins / "shit", *args, check=check)


def hook_send(*args):
    return cli("hook-send", *args, "--sock", hook)


def wait_for(predicate, reason):
    deadline = time.monotonic() + 5
    while not predicate():
        assert time.monotonic() < deadline, reason
        time.sleep(0.01)


@contextlib.contextmanager
def daemon(name, *, bounds="", state=None, helper=False):
    state = state or scratch / f"state-{name}"
    config = scratch / f"{name}.toml"
    config.write_text(
        f"state_dir = {json.dumps(str(state))}\n"
        f"folder_checkpoint_dirs = [{json.dumps(str(watched))}]\n{bounds}\n",
    )
    log = scratch / f"{name}.log"
    with log.open("w") as log_file, sp.Popen(
        [bins / "shitd", "--config", config], stdout=log_file, stderr=log_file, stdin=sp.DEVNULL,
        env=dict(os.environ, SHIT_HELPER_DISABLED="0" if helper else "1"),
    ) as process:
        try:
            wait_for(lambda: ctl.is_socket() and hook.is_socket(), "daemon never bound hooks")
            session = str(uuid.uuid4())
            hook_send("session-open", "--session", session, "--pid", str(os.getpid()),
                      "--shell", "bash", "--tty", "scratch")
            yield session, state
        except BaseException:
            print(log.read_text())
            for daemon_log in state.glob("log/daemon.jsonl*"):
                print(daemon_log.read_text()[-12000:])
            raise
        finally:
            process.terminate()
            process.wait(timeout=10)


def bracket(instance, seq, cwd, argv, shell_cd=None):
    session, state = instance
    os.chdir(cwd)
    try:
        t0 = time.perf_counter_ns()
        pre = hook_send("pre-exec", "--session", session, "--seq", str(seq), "--shell", "bash",
                        "--pid", str(os.getpid()), "--cwd", cwd, "--cmdline", shlex.join(argv))
        elapsed = (time.perf_counter_ns() - t0) / 1e6
        run(*argv)
        if shell_cd is not None:
            os.chdir(shell_cd)
        hook_send("post-exec", "--session", session, "--seq", str(seq), "--exit-code", "0")
        with sqlite3.connect(state / "index.sqlite") as db:
            wait_for(lambda: db.execute(
                "SELECT ended_logical FROM commands WHERE seq = ?", (seq,),
            ).fetchone()[0] is not None, "command did not close")
        return elapsed, pre.stderr
    finally:
        os.chdir(scratch)


def tree(root):
    snapshot = {}
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        readable = bool(st.st_mode & 0o400)
        contents = path.read_bytes() if path.is_file() and readable else None
        xattrs = {}
        if readable:
            for key in run("/usr/bin/xattr", "-s", path).stdout.splitlines():
                if key == "com.apple.provenance":
                    continue
                xattrs[key] = run("/usr/bin/xattr", "-psx", key, path).stdout
        snapshot[path.relative_to(root)] = (
            contents, st.st_mode, st.st_uid, st.st_gid, st.st_flags, st.st_mtime_ns, xattrs,
        )
    return snapshot


def file(directory, name, data, mode=0o641):
    p = directory / name
    p.write_bytes(data)
    p.chmod(mode)
    run("/usr/bin/xattr", "-w", "org.shit.checkpoint.smoke", name, p)
    run("/usr/bin/chflags", "hidden", p)
    os.utime(p, ns=(1_700_000_000_123_456_789, 1_700_000_000_123_456_789))
    return p


def undo(check=True, dry=False):
    return cli("undo", "--ctl-sock", ctl, *(["--dry-run"] if dry else []), check=check)


def reset(directory):
    run("/usr/bin/find", directory, "-depth", "-mindepth", "1", "-delete")


with daemon("exact") as instance:
    commands = [
        ["/bin/rm", "b"],
        ["/bin/mv", "a", "b"],
        ["/bin/cp", "a", "b"],
        ["/usr/bin/sed", "-i", "", "s/old/new/", "b"],
        ["/bin/chmod", "600", "b"],
        ["/usr/bin/touch", "-mt", "202510101010", "b"],
        ["/bin/sh", "-c", "> b"],
        ["/bin/cp", "a", "created"],
        ["/bin/mkdir", "empty"],
        ["/bin/rmdir", "empty"],
    ]
    for seq, argv in enumerate(commands, start=1):
        reset(watched)
        file(watched, "a", b"source\n", 0o644)
        file(watched, "b", b"old bytes\n")
        if argv[0] == "/bin/rmdir":
            (watched / "empty").mkdir()
        before = tree(watched)
        _, wait_error = bracket(instance, seq, watched, argv)
        assert not wait_error, (argv, wait_error)
        after = tree(watched)
        assert before != after, argv
        show = cli("show", f"{instance[0]}:{seq}", "--ctl-sock", ctl).stdout
        assert scope in show and limitation in show, show
        for dry in (True, False):
            output = undo(dry=dry).stdout
            assert scope in output and limitation in output, output
            assert tree(watched) == (after if dry else before), (argv, dry, tree(watched), before)
        print(f"exact undo: {shlex.join(argv)}", flush=True)

    for seq, argv in enumerate(commands[:8], start=11):
        reset(outside)
        file(outside, "a", b"outside source\n")
        file(outside, "b", b"outside old bytes\n")
        bracket(instance, seq, outside, argv)
        after = tree(outside)
        result = undo()
        assert "applied=0" in result.stdout and scope not in result.stdout, result.stdout
        assert tree(outside) == after, argv
    print("unopted platform commands retained helperless base behavior", flush=True)


def refused(name, code, prepare, argv, *, bounds="", cwd=None, shell_cd=None, state=None):
    reset(watched)
    file(watched, "b", b"original\n")
    prepare()
    with daemon(name, bounds=bounds, state=state) as instance:
        bracket(instance, 1, cwd or watched, argv, shell_cd=shell_cd)
        after = tree(watched)
        for dry in (True, False):
            result = undo(check=False, dry=dry)
            assert result.returncode != 0 and code in result.stdout, (name, result.stdout, result.stderr)
            assert "applied=0" in result.stdout and tree(watched) == after, name
    print(f"refusal: {code}", flush=True)


def populated():
    (watched / "sub").mkdir()
    (watched / "sub/f").write_bytes(b"old nested bytes\n")


def unreadable():
    file(watched, "unreadable", b"bytes\n").chmod(0)


no_extra_fixture = lambda: None
remove = ["/bin/rm", "b"]
refused("entries", "checkpoint-entries", no_extra_fixture, remove,
        bounds="[folder_checkpoint]\nmax_entries = 0")
refused("bytes", "checkpoint-bytes", no_extra_fixture, remove,
        bounds="[folder_checkpoint]\nmax_bytes = 0")
refused("deadline", "checkpoint-deadline", no_extra_fixture, remove,
        bounds="[folder_checkpoint]\ndeadline_ms = 0")
refused("hardlink", "checkpoint-hard-link", lambda: os.link(watched / "b", watched / "alias"),
        ["/bin/rm", "alias", "b"])
refused("nested", "checkpoint-subdirectory", populated,
        ["/bin/sh", "-c", "printf new > sub/f && /bin/rm b"])
refused("fill", "checkpoint-subdirectory", lambda: (watched / "sub").mkdir(),
        ["/bin/sh", "-c", "printf new > sub/f && /bin/rm b"])
refused("child-cwd", "checkpoint-subdirectory", populated, ["/bin/rm", "f"], cwd=watched / "sub")
refused("shell-cwd", "checkpoint-cwd", no_extra_fixture, remove, shell_cd=outside)
refused("clone", "checkpoint-clone", unreadable, remove)
refused("symlink", "checkpoint-entry-kind", lambda: (watched / "link").symlink_to("b"),
        ["/bin/rm", "link", "b"])

reset(watched)
file(watched, "a", b"source\n")
file(watched, "b", b"old bytes\n")
with daemon("fsevents", helper=True) as instance:
    before = tree(watched)
    _, wait_error = bracket(instance, 1, watched, ["/bin/mv", "a", "b"])
    assert not wait_error, wait_error
    metrics = json.loads(cli("metrics", "--format", "json", "--ctl-sock", ctl).stdout)
    assert metrics["helper_link_state"] == "Connected", metrics
    assert "fsevents" in metrics["kernel_tier"], metrics
    assert scope in undo().stdout
    assert tree(watched) == before
print("exact undo with the FSEvents helper attached", flush=True)

reset(watched)
file(watched, "a", b"source\n")
file(watched, "b", b"old bytes\n")
with daemon("drift") as instance:
    bracket(instance, 1, watched, ["/bin/mv", "a", "b"])
    run("/bin/chmod", "600", watched / "b")
    after = tree(watched)
    result = undo(check=False)
    assert result.returncode != 0 and "metadata changed since checkpoint close" in result.stdout, result.stdout
    assert "applied=0" in result.stdout and tree(watched) == after
print("refusal: metadata drift leaves other entries untouched", flush=True)

image = scratch / "other-volume.dmg"
mount = scratch / "volume"
mount.mkdir()
run("/usr/bin/hdiutil", "create", "-size", "96m", "-fs", "APFS", "-volname", "M8a", image)
run("/usr/bin/hdiutil", "attach", "-nobrowse", "-owners", "off", "-mountpoint", mount, image)
try:
    assert mount.stat().st_dev != watched.stat().st_dev
    refused("volume", "checkpoint-volume", no_extra_fixture, remove, state=mount / "state")
finally:
    run("/usr/bin/hdiutil", "detach", "-force", mount)

for n in (2, 32, 256):
    reset(watched)
    for i in range(n):
        (watched / str(i)).write_bytes(b"x" * 4096)
    # Measure the tail even when a contended host exceeds the production
    # deadline. The refusal cases exercise deadline enforcement separately.
    with daemon(f"measure-{n}", bounds="[folder_checkpoint]\ndeadline_ms = 4000") as instance:
        samples = []
        for seq in range(1, 101):
            elapsed, wait_error = bracket(instance, seq, watched, ["/usr/bin/true"])
            if wait_error:
                raise AssertionError(wait_error + undo(check=False, dry=True).stdout)
            samples.append(elapsed)
    samples.sort()
    print(f"readiness entries={n} samples=100 median_ms={statistics.median(samples):.3f} "
          f"p99_ms={samples[98]:.3f}", flush=True)
PY
