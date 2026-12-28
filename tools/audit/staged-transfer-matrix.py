#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run a bounded staged-file transfer matrix against a Linux build at a time."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import re
import stat
import subprocess
import sys
import time
import uuid


@dataclass(frozen=True)
class Case:
    files: int
    depth: int
    spread: bool
    existing: str
    destination: str
    alias: str
    removal: str
    remake: str
    request: int
    preexisting_stage: bool = False
    kqueue_shape: str = ""

    @property
    def recorded(self):
        return max(self.request, {"next": 2, "later": 3}.get(self.removal, 1))


def cases():
    choices = itertools.product(
        (1, 2, 3), (1, 2, 3), (False, True), ("all", "none", "mixed"),
        ("same", "other"), ("none", "inside", "outside"),
        ("same", "next", "later", "never", "outside"),
        ("none", "directory", "distinct", "file"), (1, 2, 3),
    )
    population = [
        Case(*values) for values in choices
        if (values[0] > 1 or (not values[2] and values[3] != "mixed"))
        and (values[6] not in ("never", "outside") or values[7] == "none")
    ]
    # Include the reviewer's examples independent of the sampled combinations.
    seeds = [
        Case(files, depth, False, "all", "other", alias, removal, remake, request)
        for files, depth, alias, removal, remake, request in (
            (1, 1, "none", "same", "none", 1),
            (1, 1, "none", "next", "none", 2),
            (1, 1, "outside", "next", "none", 2),
            (2, 1, "none", "next", "none", 2),
            (1, 2, "none", "next", "none", 2),
            (1, 1, "none", "next", "directory", 2),
            (1, 1, "none", "next", "distinct", 2),
            (1, 1, "none", "outside", "none", 1),
        )
    ]
    random.Random(30309).shuffle(population)
    sampled = list(dict.fromkeys(seeds + population))[:168]
    omitted_removal = (8, 26, 59, 84, 132)
    return sampled + [replace(sampled[ordinal - 1], preexisting_stage=True)
                      for ordinal in omitted_removal]


def kqueue_cases():
    return [Case(files, 1, False, existing, "other", "none", "never", "none", 1,
                 kqueue_shape=shape)
            for files, existing, shape in ((1, "none", "survives"), (3, "none", "survives"),
                                           (1, "none", "unlink-recreate"), (1, "none", "rename-replace"),
                                           (1, "all", "transfer"), (1, "all", "transfer-after-write"))]


def snapshot(root, stage_metadata=False):
    linked = {}
    result = {}
    for path in sorted(root.rglob("*")):
        name = str(path.relative_to(root))
        meta = path.lstat()
        row = {"mode": meta.st_mode, "uid": meta.st_uid, "gid": meta.st_gid}
        if stat.S_ISREG(meta.st_mode):
            row["mtime"] = meta.st_mtime_ns
            row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            linked.setdefault((meta.st_dev, meta.st_ino), []).append(name)
        elif stat.S_ISLNK(meta.st_mode):
            row["target"] = os.readlink(path)
        elif stage_metadata and (name == "g/tmp" or name.startswith("g/tmp/")):
            row["mtime"] = meta.st_mtime_ns
            row["xattrs"] = {name: os.getxattr(path, name).hex() for name in os.listxattr(path)}
        result[name] = row
    for aliases in linked.values():
        if len(aliases) > 1:
            for name in aliases:
                result[name]["links"] = aliases
    return result


def stage_paths(case):
    dirs = [Path("g/tmp")]
    for name in ("a", "b")[: case.depth - 1]:
        dirs.append(dirs[-1] / name)
    return dirs


def destination(case, index):
    parent = "g" if case.destination == "same" else "out"
    return Path(parent) / f"dest-{index}"


def seed(case):
    Path("g").mkdir()
    Path("out").mkdir()
    if case.preexisting_stage:
        dirs = stage_paths(case)
        for directory in dirs:
            directory.mkdir()
        for directory in dirs:
            os.chown(directory, -1, os.getegid())
            directory.chmod(0o2700)
            assert directory.stat().st_mode & stat.S_ISGID
            os.setxattr(directory, "user.r11a_fixture", b"preexisting staging directory")
            os.utime(directory, ns=(1_619_999_000_000_012_345,) * 2)
    for index in range(case.files):
        if case.existing == "all" or (case.existing == "mixed" and index % 2 == 0):
            path = destination(case, index)
            path.write_text(f"original {index}\n")
            path.chmod(0o640 + index)
            os.utime(path, ns=(1_700_000_000_000_000_000,) * 2)


def mutate(case, seq):
    if case.kqueue_shape:
        for index in range(case.files):
            dest = destination(case, index)
            transfer = case.kqueue_shape.startswith("transfer")
            path = dest.with_suffix(".stage") if transfer else dest
            if case.kqueue_shape == "transfer-after-write":
                dest.write_text("modified before transfer\n")
            with path.open("x") as handle:
                handle.write("initial bytes\n")
            # Let the directory diff register the new file before a write
            # generates a kqueue snapshot for the already born entry.
            time.sleep(0.08)
            with path.open("a") as handle:
                handle.write("more bytes\n")
            time.sleep(0.08)
            if case.kqueue_shape == "unlink-recreate":
                path.unlink()
                path.write_text("replacement bytes\n")
            elif case.kqueue_shape == "rename-replace":
                path.rename(path.with_suffix(".moved"))
                path.write_text("replacement bytes\n")
            elif transfer:
                os.replace(path, dest)
        return None
    dirs = stage_paths(case)
    if seq == 1:
        if not case.preexisting_stage:
            for directory in dirs:
                directory.mkdir()
        for index in range(case.files):
            parent_index = max(0, case.depth - index - 1) if case.spread else case.depth - 1
            source = dirs[parent_index] / f"file-{index}"
            with source.open("x") as handle:
                handle.write(f"staged {index}\n")
            if index == 0 and case.alias != "none":
                alias_parent = dirs[0] if case.alias == "inside" else Path("g")
                os.link(source, alias_parent / "alias")
            os.replace(source, destination(case, index))

    removing_at = {"same": 1, "next": 2, "later": 3, "outside": 0}.get(case.removal)
    if seq != removing_at:
        if seq > 1:
            with Path(f"unrelated-{seq}").open("x") as handle:
                handle.write(f"unrelated command {seq}\n")
        return None

    if case.alias == "inside":
        (dirs[0] / "alias").unlink()
    old = dirs[0].stat().st_ino
    held = os.open(dirs[0], os.O_RDONLY) if case.remake == "distinct" else None
    try:
        for directory in reversed(dirs):
            directory.rmdir()
        if case.remake in ("directory", "distinct"):
            dirs[0].mkdir(mode=0o711)
            return "same-inode" if dirs[0].stat().st_ino == old else "different-inode"
        if case.remake == "file":
            with dirs[0].open("x") as handle:
                handle.write("later file\n")
    finally:
        if held is not None:
            os.close(held)
    return None


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + "\n")


def worker(case, mode, output, build):
    binary = Path(os.environ["SHIT_SMOKE_BIN_DIR"]) / "shit"
    socket = os.environ["SHIT_HOOK_SOCK"]
    tree = Path(os.environ["SHIT_SMOKE_TMP"]) / "tree"
    tree.mkdir()
    os.chdir(tree)
    seed(case)
    pid = str(os.getpid())
    session = str(uuid.uuid4())
    hook = [str(binary), "hook-send"]

    def send(*args):
        subprocess.run([*hook, *args, "--session", session, "--sock", socket], check=True)

    send("session-open", "--pid", pid, "--shell", "bash", "--tty", "/dev/null")
    checkpoints = [snapshot(tree)]
    remake = None
    for seq in range(1, case.recorded + 1):
        send("pre-exec", "--pid", pid, "--seq", str(seq), "--cwd", str(tree),
             "--shell", "bash", "--cmdline", f"staged transfer family {seq}")
        env = dict(os.environ, _SHIT_SESSION=session, _SHIT_SEQ=str(seq),
                   LD_PRELOAD=str(binary.parent / "libshit_preload_shim.so"))
        run = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--mutate", json.dumps(asdict(case)), str(seq)],
            env=env, check=True, capture_output=True, text=True,
        )
        remake = run.stdout.strip() or remake
        send("post-exec", "--seq", str(seq), "--exit-code", "0")
        with (output / f"events-{seq}.json").open("w") as journal:
            subprocess.run([str(binary), "show", f"{session}:{seq}", "--events-limit", "500",
                            "--json"], stdout=journal, check=True)
        checkpoints.append(snapshot(tree))
    send("session-close")

    if case.removal == "outside":
        if case.preexisting_stage:
            save(output / "before-unselected-removal.json", snapshot(tree, stage_metadata=True))
        mutate(case, 0)
        removed = str(stage_paths(case)[0])
        for state in checkpoints:
            for name in list(state):
                if name == removed or name.startswith(removed + "/"):
                    del state[name]
    post = snapshot(tree)
    target = case.recorded - case.request
    expected = checkpoints[target]
    args = [str(binary), "undo", str(case.request), "--raw"]
    if mode == "partial":
        args.append("--allow-partial")

    def undo(flag, log):
        run = subprocess.run([*args, flag], capture_output=True, text=True)
        combined = run.stdout + run.stderr
        (output / log).write_text(combined)
        match = re.search(r"applied=(\d+)", combined)
        return run.returncode, int(match[1]) if match else 0

    dry_exit, dry_applied = undo("--dry-run", "dry.log")
    dry_unchanged = snapshot(tree) == post
    real_exit, applied = undo("--yes", "real.log")
    after = snapshot(tree)
    prefix = None
    if after == expected and dry_unchanged and real_exit == 0 and dry_exit == 0:
        outcome = "exact"
    elif after == post and dry_unchanged and real_exit == 1 and applied == 0:
        outcome = "refused-unchanged"
    else:
        outcome = "other"
        if mode == "partial" and real_exit == 1 and applied and dry_unchanged:
            prefix = next((case.recorded - i for i in range(target + 1, case.recorded)
                           if after == checkpoints[i]), None)
    for name, value in (
        ("before.json", expected), ("post.json", post), ("after.json", after),
        ("checkpoints.json", checkpoints),
    ):
        save(output / name, value)
    fields = asdict(case)
    if not case.kqueue_shape:
        fields.pop("kqueue_shape")
    save(output / "result.json", dict(
        fields, build=build, mode=mode, dry_exit=dry_exit, real_exit=real_exit,
        applied=applied, dry_applied=dry_applied, dry_unchanged=dry_unchanged,
        outcome=outcome, newer_commands_restored=prefix, observed_remake=remake,
    ))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--mutate":
        print(mutate(Case(**json.loads(sys.argv[2])), int(sys.argv[3])) or "")
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        worker(Case(**json.loads(sys.argv[2])), sys.argv[3], Path(sys.argv[4]), sys.argv[5])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True)
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--mode", choices=("ordinary", "partial"), action="append")
    parser.add_argument("--case", type=int, action="append", help="select a one-based case")
    parser.add_argument("--kqueue", action="store_true", help="run the FreeBSD post-write cases")
    options = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, SHIT_REPO_ROOT=str(root),
               SHIT_SMOKE_BIN_DIR=str(options.bin.resolve()),
               SHIT_HELPER_BIN=str(options.bin.resolve() / "shit-helper"),
               SHIT_SMOKE_RUST_LOG="warn,shit_helper=info")
    env.pop("SHIT_FORCE_TIER", None)
    env.pop("LD_PRELOAD", None)

    def run(job):
        index, case, mode = job
        directory = output / f"{index:03d}-{mode}"
        directory.mkdir(exist_ok=True)
        result = directory / "result.json"
        if not result.exists():
            shell = """
                set -euo pipefail
                source "$SHIT_REPO_ROOT/tests/smoke/lib.sh"
                smoke_sweep_helpers() { :; }
                smoke_start_shitd
                export SHIT_HOOK_SOCK SHIT_SMOKE_TMP
                "$@"
            """
            with (directory / "fixture.log").open("w") as log:
                process = subprocess.run(
                    ["bash", "-c", shell, "matrix", sys.executable, str(Path(__file__).resolve()),
                     "--worker", json.dumps(asdict(case)), mode, str(directory), options.build],
                    env=env, stdout=log, stderr=subprocess.STDOUT, timeout=90,
                )
            if process.returncode != 0 or not result.exists():
                return dict(asdict(case), case=index, build=options.build, mode=mode,
                            outcome="harness-error", harness_exit=process.returncode)
        return dict(json.loads(result.read_text()), case=index)

    jobs = [(index, case, mode)
            for index, case in enumerate(kqueue_cases() if options.kqueue else cases(), 1)
            if not options.case or index in options.case
            for mode in (options.mode or ["ordinary"])]
    with ThreadPoolExecutor(max_workers=options.jobs) as pool, (output / "results.jsonl").open("w") as log:
        for record in pool.map(run, jobs):
            line = json.dumps(record, sort_keys=True)
            print(line, file=log, flush=True)
            print(line, flush=True)


if __name__ == "__main__":
    main()
