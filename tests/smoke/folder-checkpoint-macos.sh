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
import mmap
import signal
import stat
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


daemon_processes = {}


@contextlib.contextmanager
def daemon(name, *, bounds="", state=None, helper=False, opt_in=True):
    state = state or scratch / f"state-{name}"
    config = scratch / f"{name}.toml"
    config.write_text(
        f"state_dir = {json.dumps(str(state))}\n"
        f"folder_checkpoint_dirs = {json.dumps([str(watched)] if opt_in else [])}\n{bounds}\n",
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
            daemon_processes[session] = process
            yield session, state
        except BaseException:
            print(log.read_text())
            for daemon_log in state.glob("log/daemon.jsonl*"):
                print(daemon_log.read_text()[-12000:])
            raise
        finally:
            process.terminate()
            process.wait(timeout=10)


def pre_hook(instance, seq=1, command="shell command", wait_ms=5000):
    return hook_send("pre-exec", "--session", instance[0], "--seq", str(seq), "--shell", "bash",
                     "--pid", str(os.getpid()), "--cwd", Path.cwd(), "--cmdline", command,
                     "--wait-ready-ms", str(wait_ms))


def ended(instance, seq):
    session, state = instance
    with contextlib.closing(sqlite3.connect(state / "index.sqlite")) as db:
        row = db.execute("SELECT ended_logical FROM commands WHERE session = ? AND seq = ?",
                         (uuid.UUID(session).bytes, seq)).fetchone()
    return row is not None and row[0] is not None


def post_hook(instance, seq=1):
    hook_send("post-exec", "--session", instance[0], "--seq", str(seq), "--exit-code", "0")
    wait_for(lambda: ended(instance, seq), "command did not close")


def bracket(instance, seq, cwd, argv, shell_cd=None):
    with contextlib.chdir(cwd):
        t0 = time.perf_counter_ns()
        pre = pre_hook(instance, seq, shlex.join(argv))
        elapsed = (time.perf_counter_ns() - t0) / 1e6
        run(*argv)
        if shell_cd is not None:
            os.chdir(shell_cd)
        post_hook(instance, seq)
        return elapsed, pre.stderr


def tree(root):
    snapshot = {}
    paths = {path: path.lstat() for path in sorted(root.rglob("*"))}
    for path, st in paths.items():
        readable = bool(st.st_mode & 0o400)
        contents = path.read_bytes() if stat.S_ISREG(st.st_mode) and readable else None
        symlink = os.readlink(path) if stat.S_ISLNK(st.st_mode) else None
        links = tuple(other.relative_to(root) for other, other_stat in paths.items()
                      if stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == (other_stat.st_dev, other_stat.st_ino))
        acl = run("/bin/ls", "-lde", path).stdout.splitlines()[1:]
        xattrs = {}
        if readable:
            for key in run("/usr/bin/xattr", "-s", path).stdout.splitlines():
                if key == "com.apple.provenance":
                    continue
                xattrs[key] = run("/usr/bin/xattr", "-psx", key, path).stdout
        snapshot[path.relative_to(root)] = (
            contents, st.st_mode, st.st_uid, st.st_gid, st.st_flags, st.st_mtime_ns, xattrs, symlink, links, acl,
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


def undo(check=True, dry=False, steps=1):
    return cli("undo", str(steps), "--ctl-sock", ctl, *(["--dry-run"] if dry else []), check=check)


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

def assert_gap(code, root=watched, steps=1):
    after = tree(root)
    for dry in (True, False):
        output = undo(check=False, dry=dry, steps=steps)
        assert output.returncode != 0 and code in output.stdout, output.stdout
        assert "applied=0" in output.stdout and tree(root) == after, output.stdout


def late_ready(name, deadline, code):
    reset(watched)
    (watched / "a").write_bytes(b"old")
    (watched / "b").write_bytes(b"old")
    with daemon(name, bounds=f"[folder_checkpoint]\ndeadline_ms = {deadline}") as instance:
        with contextlib.chdir(watched):
            process = daemon_processes[instance[0]]
            process.send_signal(signal.SIGSTOP)
            try:
                pre_hook(instance, wait_ms=5)
                run("/bin/rm", "a")
            finally:
                process.send_signal(signal.SIGCONT)
            run("/bin/rm", "b")
            post_hook(instance)
        assert_gap(code)


# Leave time to finish a late capture, but no opportunity for a receipt.
late_ready("late-no-receipt", 4000, "hook did not confirm")
# A queued pre-exec has exhausted this budget before its handler runs.
late_ready("late-queue-deadline", 100, "checkpoint-deadline")

reset(watched)
(watched / "a").write_bytes(b"old")
(watched / "b").write_bytes(b"old")
with daemon("mmap-bytes") as instance, contextlib.chdir(watched), open("a", "r+b") as handle:
    pre_hook(instance)
    with mmap.mmap(handle.fileno(), 3) as mapping:
        first = Path("a").stat()
        mapping[:] = b"new"
        last = Path("a").stat()
        assert (first.st_ctime_ns, first.st_mtime_ns, first.st_size) == (
            last.st_ctime_ns, last.st_mtime_ns, last.st_size,
        )
        run("/bin/rm", "b")
        post_hook(instance)
        undo()
        assert Path("a").read_bytes() == b"old" and Path("b").read_bytes() == b"old"


def readonly_fork():
    (watched / "b/..namedfork/rsrc").write_bytes(b"fork")
    (watched / "b").chmod(0o444)


def readonly_directory():
    path = watched / "dir"
    path.mkdir()
    run("/usr/bin/xattr", "-w", "org.shit.checkpoint.smoke", "original", path)
    path.chmod(0o555)


refused("readonly-file", "checkpoint-readonly-xattr", readonly_fork, ["/bin/rm", "-f", "b"])
refused("readonly-dir", "checkpoint-readonly-xattr", readonly_directory, ["/bin/rmdir", "dir"])

for kind in ("directory", "file", "resource-fork"):
    reset(watched)
    target = watched / "target"
    if kind == "directory":
        target.mkdir(mode=0o555)
    else:
        target.write_bytes(b"old")
        target.chmod(0o444)
    (watched / "b").write_bytes(b"old")
    with daemon(f"readonly-added-{kind}") as instance, contextlib.chdir(watched):
        pre_hook(instance)
        run("/bin/chmod", "u+w", target)
        if kind == "resource-fork":
            (target / "..namedfork/rsrc").write_bytes(b"added")
        else:
            run("/usr/bin/xattr", "-w", "org.shit.checkpoint.added", "new", target)
        run("/bin/rm", "b")
        post_hook(instance)
        assert_gap("checkpoint-readonly-xattr")

refused("added-acl", "checkpoint-acl", lambda: file(watched, "a", b"earlier"),
        ["/bin/sh", "-c", '/bin/chmod +a "everyone deny delete" a && /bin/rm b'])
run("/bin/chmod", "-N", watched / "a")
refused("added-directory-acl", "checkpoint-acl", lambda: (watched / "dir").mkdir(),
        ["/bin/chmod", "+a", "everyone allow read", "dir"])
run("/bin/chmod", "-N", watched / "dir")
refused("starting-acl", "checkpoint-acl",
        lambda: run("/bin/chmod", "+a", "everyone allow read", watched / "b"), remove)

for name in ("altered-image", "replaced-image"):
    reset(watched)
    (watched / "a").write_bytes(b"old")
    with daemon(name) as instance, contextlib.chdir(watched):
        pre_hook(instance)
        (clone,) = (instance[1] / "folder-checkpoints").glob("*/a")
        if name == "altered-image":
            clone.write_bytes(b"alt")
        else:
            clone.unlink()
            clone.symlink_to(outside / "missing")
        run("/bin/rm", "a")
        post_hook(instance)
        assert_gap("checkpoint-clone")

os.environ["SHIT_STRICT_CAPTURE"] = "1"
try:
    (outside / "b").write_bytes(b"old")
    with daemon("strict-unopted") as instance:
        bracket(instance, 1, outside, remove)
        assert_gap("no capture helper", outside)
finally:
    os.environ["SHIT_STRICT_CAPTURE"] = "0"


def compressed():
    (watched / "compressible").write_bytes(b"old" * 20000)
    run("/usr/bin/ditto", "--hfsCompression", watched / "compressible", watched / "compressed")
    assert (watched / "compressed").stat().st_flags & 0x20


refused("compressed", "checkpoint-compressed", compressed, ["/bin/rm", "compressed", "b"])

for flag in ("uchg", "uappnd"):
    reset(watched)
    locked = watched / "locked"
    locked.write_bytes(b"old")
    run("/usr/bin/chflags", flag, locked)
    try:
        with daemon(f"staging-{flag}") as instance:
            for seq in range(1, 3):
                bracket(instance, seq, watched, ["/usr/bin/true"])
                assert_gap("immutable or append-only")
                assert not list((instance[1] / "folder-checkpoints").glob("*/**"))
    finally:
        run("/usr/bin/chflags", "0", locked)

for closure in ("post-exec", "session-close"):
    reset(watched)
    (watched / "a").write_bytes(b"old")
    (watched / "b").write_bytes(b"old")
    with contextlib.chdir(watched):
        with daemon(f"before-{closure}") as interrupted:
            bracket(interrupted, 1, watched, ["/bin/rm", "b"])
            os.chdir(watched)
            pre_hook(interrupted, seq=2)
            run("/bin/rm", "a")
        with daemon(f"after-{closure}", state=interrupted[1], opt_in=False):
            if closure == "post-exec":
                post_hook(interrupted, seq=2)
            else:
                hook_send("session-close", "--session", interrupted[0])
                wait_for(lambda: ended(interrupted, 2), "interrupted session was not closed")
            assert_gap("checkpoint-interrupted")

def assert_refused_session_close(instance):
    hook_send("session-close", "--session", instance[0])
    wait_for(lambda: ended(instance, 2), "refused command did not close with its session")
    assert_gap("checkpoint-subdirectory")
    assert_gap("checkpoint-subdirectory", steps=2)


reset(watched)
for name in ("a", "b", "c"):
    (watched / name).write_bytes(b"old")
with daemon("session-close-order") as instance, contextlib.chdir(watched):
    bracket(instance, 1, watched, ["/bin/rm", "a"])
    Path("dir").mkdir()
    Path("dir/child").write_bytes(b"old")
    assert "checkpoint-subdirectory" in pre_hook(instance, 2).stderr
    run("/bin/rm", "b", "dir/child")
    run("/bin/rmdir", "dir")
    bracket(instance, 3, watched, ["/bin/rm", "c"])
    hook_send("session-close", "--session", instance[0])
    wait_for(lambda: ended(instance, 2), "interrupted command did not close")
    assert_gap("checkpoint-subdirectory", steps=2)
    assert_gap("checkpoint-subdirectory", steps=3)
    undo()
    assert list(watched.iterdir()) == [watched / "c"]
    assert Path("c").read_bytes() == b"old"

for restart in (False, True):
    reset(watched)
    (watched / "a").write_bytes(b"old")
    (watched / "b").write_bytes(b"old")
    with daemon(f"refused-session-{restart}") as instance, contextlib.chdir(watched):
        bracket(instance, 1, watched, ["/bin/rm", "a"])
        run("/bin/mkdir", "dir")
        Path("dir/child").write_bytes(b"old")
        assert "checkpoint-subdirectory" in pre_hook(instance, 2).stderr
        run("/bin/rm", "b")
        if not restart:
            assert_refused_session_close(instance)
    if restart:
        with daemon("refused-session-reopened", state=instance[1], opt_in=False):
            assert_refused_session_close(instance)

for fail_refusal in (False, True):
    reset(watched)
    (watched / "a").write_bytes(b"old")
    (watched / "b").write_bytes(b"old")
    with daemon(f"marker-insert-failed-{fail_refusal}") as instance, contextlib.chdir(watched):
        bracket(instance, 1, watched, ["/bin/rm", "a"])
        with sqlite3.connect(instance[1] / "index.sqlite") as db:
            rejects = "'FolderCheckpointPending', 'FolderCheckpointRefused'" if fail_refusal else "'FolderCheckpointPending'"
            db.execute(f"""CREATE TRIGGER reject_checkpoint BEFORE INSERT ON events
                        WHEN new.discriminant IN ({rejects})
                        BEGIN SELECT RAISE(ABORT, 'scratch checkpoint write failure'); END""")
            assert "could not record pending checkpoint" in pre_hook(instance, 2).stderr
            run("/bin/rm", "b")
            if fail_refusal:
                hook_send("post-exec", "--session", instance[0], "--seq", "2", "--exit-code", "0")
                hook_send("session-close", "--session", instance[0])
                wait_for(lambda: db.execute(
                    "SELECT closed_logical FROM sessions WHERE id = ?",
                    (uuid.UUID(instance[0]).bytes,),
                ).fetchone()[0] is not None, "session did not close")
                assert not ended(instance, 2)
                assert_gap("checkpoint-journal: no durable folder checkpoint evidence at close")
                assert_gap("checkpoint-journal: no durable folder checkpoint evidence at close", steps=2)
            else:
                db.execute("DROP TRIGGER reject_checkpoint")
                post_hook(instance, 2)
                assert_gap("checkpoint-journal: could not record pending checkpoint")
    if fail_refusal:
        with daemon("marker-insert-failed-reopened", state=instance[1], opt_in=False):
            assert not ended(instance, 2)
            assert_gap("checkpoint-journal: no durable folder checkpoint evidence at close")
            with sqlite3.connect(instance[1] / "index.sqlite") as db:
                db.execute("DROP TRIGGER reject_checkpoint")
            post_hook(instance, 2)
            assert_gap("checkpoint-journal: no durable folder checkpoint evidence at close")


def assert_gc_preserves_gap(instance, reason):
    assert_gap(reason, steps=2)
    cli("gc", "--size-cap", "1", "--ctl-sock", ctl)
    forget = cli("forget", f"{instance[0]}:2", "--yes", "--ctl-sock", ctl, check=False)
    assert forget.returncode != 0 and "needed to refuse undo of older history" in forget.stderr, forget
    assert_gap(reason)
    assert_gap(reason, steps=2)
    with sqlite3.connect(instance[1] / "index.sqlite") as db:
        assert db.execute("SELECT seq FROM commands ORDER BY seq").fetchall() == [(1,), (2,)]
        db.execute("DELETE FROM pins")
    cli("gc", "--size-cap", "1", "--ctl-sock", ctl)
    with sqlite3.connect(instance[1] / "index.sqlite") as db:
        assert db.execute("SELECT seq FROM commands").fetchall() == []
    assert not (watched / "a").exists()


for blocked in ("unresolved", "unresolved-reopened", "refused"):
    reset(watched)
    (watched / "a").write_bytes(b"old a")
    with daemon(f"checkpoint-gc-{blocked}") as instance, contextlib.chdir(watched):
        bracket(instance, 1, watched, ["/bin/rm", "a"])
        cli("pin", f"{instance[0]}:1", "--ctl-sock", ctl)
        Path("a").write_bytes(b"new a")
        if blocked == "refused":
            Path("dir").mkdir()
            Path("dir/child").write_bytes(b"old")
            bracket(instance, 2, watched, ["/bin/rm", "a"])
            reason = "checkpoint-subdirectory"
            assert_gc_preserves_gap(instance, reason)
        else:
            reason = "checkpoint-journal: no durable folder checkpoint evidence at close"
            with sqlite3.connect(instance[1] / "index.sqlite") as db:
                db.execute("""CREATE TRIGGER reject_checkpoint BEFORE INSERT ON events
                              WHEN new.discriminant IN ('FolderCheckpointPending', 'FolderCheckpointRefused')
                              BEGIN SELECT RAISE(ABORT, 'scratch checkpoint write failure'); END""")
                assert "could not record pending checkpoint" in pre_hook(instance, 2).stderr
                run("/bin/rm", "a")
                hook_send("post-exec", "--session", instance[0], "--seq", "2", "--exit-code", "0")
                hook_send("session-close", "--session", instance[0])
                wait_for(lambda: db.execute("SELECT closed_logical FROM sessions").fetchone()[0]
                         is not None, "session did not close")
                assert not ended(instance, 2)
                db.execute("DROP TRIGGER reject_checkpoint")
            show = cli("show", f"{instance[0]}:2", "--ctl-sock", ctl)
            assert reason in show.stdout, show.stdout
            if blocked == "unresolved":
                assert_gc_preserves_gap(instance, reason)
    if blocked == "unresolved-reopened":
        with daemon("checkpoint-gc-reopen", state=instance[1], opt_in=False):
            assert_gc_preserves_gap(instance, reason)

reset(watched)
(watched / "a").write_bytes(b"old")
with daemon("metadata-continuity") as instance:
    bracket(instance, 1, watched, ["/bin/sh", "-c", "printf mid > a"])
    run("/bin/chmod", "600", watched / "a")
    bracket(instance, 2, watched, ["/bin/sh", "-c", "printf end > a"])
    assert_gap("metadata continuity between commands", steps=2)

reset(watched)
(watched / "a").write_bytes(b"old")
with daemon("verified-continuity") as instance:
    bracket(instance, 1, watched, ["/bin/sh", "-c", "printf mid > a"])
    bracket(instance, 2, watched, ["/bin/sh", "-c", "printf end > a"])
    undo(steps=2)
    assert (watched / "a").read_bytes() == b"old"

reset(watched)
(watched / "a").write_bytes(b"old")
(watched / "a/..namedfork/rsrc").write_bytes(b"g" * 131072)
with daemon("show-resource-fork") as instance:
    before = tree(watched)
    bracket(instance, 1, watched, ["/bin/rm", "a"])
    show = cli("show", f"{instance[0]}:1", "--ctl-sock", ctl).stdout
    assert "Changes by other processes in the folder during the command are included." in show
    for dry in (True, False):
        assert "Changes by other processes in the folder during the command are included." in undo(dry=dry).stdout
    assert tree(watched) == before
print("checkpoint review regressions passed", flush=True)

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
