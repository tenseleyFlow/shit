# SPDX-License-Identifier: AGPL-3.0-or-later
"""Compare stock binaries and PATH substitutions with an actual shim receiver."""
import collections
import os
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

cache = Path(os.environ["M"])
shim = Path(os.environ["CARGO_TARGET_DIR"]) / "release/libshit_preload_shim.dylib"
assert shim.is_file() and os.getuid() != 0
rounds = int(sys.argv[1]) if sys.argv[1:] else 200
args = {
    "rm": ["b"], "mv": ["a", "b"], "cp": ["a", "b"],
    "sed": ["-i", "", "s/old/new/", "b"], "ln": ["-f", "a", "b"],
    "chmod": ["600", "b"], "touch": ["b"], "install": ["a", "b"], "tar": ["xf", "t.tar"],
}
system = {k: shutil.which(k, path="/bin:/usr/bin") for k in args}


def measure(cmd, env, kind):
    for name in ("a", "b"):
        Path(name).unlink(missing_ok=True)
    Path("a").write_bytes(b"new\n")
    b = Path("b")
    b.write_bytes(b"old\n")
    b.chmod(0o644)
    os.utime(b, (100, 100))
    start = time.perf_counter_ns()
    proc = sp.run(cmd, env=env, input=b"b\n", stderr=sp.PIPE, timeout=10)
    if kind == "gui" and not proc.returncode:
        # Launch Services may outlive its client. Wait for the atomic save.
        while b.read_bytes() != b"new\n":
            if time.perf_counter_ns() - start > 10_000_000_000:
                raise TimeoutError("no atomic save")
            time.sleep(.001)
    us = (time.perf_counter_ns() - start) / 1000
    with socket.socket(socket.AF_UNIX) as sock:
        sock.connect(str(root / "shit-shim.sock"))
        sock.sendall(bytes(4))
        hit, calls = sock.makefile().readline().rstrip("\n").split(" ", 1)
    if proc.returncode:
        return us, proc.returncode, hit, proc.stderr.decode().strip()[:110]
    if kind == "rm":
        assert not b.exists()
    elif kind == "chmod":
        assert (b.stat().st_mode & 0o777) == 0o600
    elif kind == "touch":
        assert b.stat().st_mtime > 100
    else:
        assert b.read_bytes() == b"new\n"
    return us, 0, hit, calls or "-"


def run():
    os.chdir(root / "gui")
    Path("b").write_bytes(b"new\n")
    sp.run(["/usr/bin/tar", "cf", "t.tar", "b"], check=True)
    plain = dict(os.environ, PATH="/bin:/usr/bin")
    active = dict(plain, XDG_RUNTIME_DIR=str(root), DYLD_INSERT_LIBRARIES=str(shim),
                  SHIT_PRELOAD_ACTIVE="1", SHIT_INSTALL_PREFIXES=str(root))
    shadow = dict(active, PATH=str(root / "tools") + ":" + plain["PATH"])
    for tool in args:
        src = cache / "sed" if tool == "sed" else Path("/opt/homebrew/bin/g" + tool)
        assert src.is_file()
        (root / "tools" / tool).symlink_to(src)
    if sys.argv[2:] == ["gui"]:
        cmd = ["/usr/bin/open", "-n", "-g", str(root / "M7Save.app")]
        paired("gui", "gui", cmd, plain, cmd, shadow)
        return
    for tool in args:
        local = root / tool
        shutil.copyfile(system[tool], local)
        local.chmod(0o755)
        sp.run(["codesign", "-f", "-s", "-", local], check=True, stderr=sp.PIPE)
        sp.run(["codesign", "--verify", local], check=True)
        for mode, env in (("alone", plain), ("shim", active)):
            us, rc, hit, calls = measure([local, *args[tool]], env, tool)
            print("signed", tool, mode, rc, hit, calls or "-", flush=True)
        if tool == "rm":
            # Conservative compatibility check, never launch a known-bad copy again.
            samples = []
            for _ in range(rounds):
                t = time.perf_counter_ns()
                slices = sp.check_output(["lipo", "-archs", local]).split()
                assert b"arm64e" in slices and b"arm64" not in slices
                samples.append((time.perf_counter_ns() - t) / 1000)
            samples.sort()
            print("signed rm rejected", rounds, samples[(rounds-1)//2], samples[(rounds*99-1)//100])
    for k in args:
        stock = [system[k], *args[k]]
        for label, cmd, env in (("stock", stock, active), ("shadow", [k, *args[k]], shadow)):
            paired(k, label, stock, plain, cmd, env)
    for k, cmd in {
        "script": ["/bin/sh", "-c", "rm b"],
        "reset": ["/bin/sh", "-c", "PATH=/bin:/usr/bin; rm b"],
        "xargs": ["/usr/bin/xargs", "rm"],
        "find": ["/usr/bin/find", "b", "-exec", "rm", "{}", ";"],
        "go": [str(cache / "rewrite")],
        "gui": ["/usr/bin/open", "-n", "-g", str(root / "M7Save.app")],
    }.items():
        paired(k if k in ("go", "gui") else "rm", k, cmd, plain, cmd, shadow)


def paired(kind, label, base, plain, cmd, env):
    samples = []
    calls = collections.Counter()
    hits = 0
    for i in range(rounds):
        pair = [(base, plain), (cmd, env)]
        times = {}
        for j in (i % 2, 1 - i % 2):
            us, rc, hit, events = measure(*pair[j], kind)
            assert rc == 0, (cmd, rc, events)
            if j:
                hits += int(hit)
                calls[events] += 1
            else:
                assert hit == "0" and events == "-"
            times[j] = us
        samples.append(times[1] - times[0])
    samples.sort()
    print(label, kind, hits, rounds, round(samples[(rounds-1)//2], 1),
          round(samples[(rounds*99-1)//100], 1), dict(calls), flush=True)


with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
    root = Path(tmp)
    for d in ("gui", "tools"):
        (root / d).mkdir()
    shutil.copytree(cache / "M7Save.app", root / "M7Save.app")
    with sp.Popen([cache / "receiver"], cwd=root, stdout=sp.PIPE) as listener:
        try:
            assert listener.stdout.readline() == b"ready\n"
            run()
        finally:
            listener.terminate()
