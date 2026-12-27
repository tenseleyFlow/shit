# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pre-exec clone of every flat, single-link regular file in a scratch directory."""
import ctypes
import os
import shutil
import stat
import subprocess as sp
import tempfile
import time
from pathlib import Path

lib = ctypes.CDLL(None, use_errno=True)
cache = Path(os.environ["M"])
cases = {
    "rm": ["/bin/rm", "b"], "mv": ["/bin/mv", "a", "b"], "cp": ["/bin/cp", "a", "b"],
    "sed": ["/usr/bin/sed", "-i", "", "s/old/new/", "b"],
    "go": [str(cache / "rewrite")], "gui": ["/usr/bin/open", "-n", "-g", "-W", "../M7Save.app"],
}


def stage():
    start = time.perf_counter_ns()
    os.mkdir("../before")
    with os.scandir(".") as files:
        for index, entry in enumerate(files):
            st = entry.stat(follow_symlinks=False)
            if index >= 1024 or st.st_nlink != 1 or not stat.S_ISREG(st.st_mode):
                raise ValueError("uncovered entry")
            if lib.clonefile(os.fsencode(entry.name), os.fsencode("../before/" + entry.name), 1):
                raise OSError(ctypes.get_errno(), entry.name)
    return (time.perf_counter_ns() - start) / 1000


with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
    root = Path(tmp)
    shutil.copytree(cache / "M7Save.app", root / "M7Save.app")
    (root / "gui").mkdir()
    os.chdir(root / "gui")
    a, b = Path("a"), Path("b")
    for n in (2, 32, 256):
        for i in range(n - 2):
            Path(str(i)).write_bytes(b"x" * 4096)
        samples = []
        for i in range(200):
            a.write_bytes(b"new\n")
            b.write_bytes(b"old\n")
            samples.append(stage())
            if n == 2:
                for case, cmd in cases.items():
                    # Each command starts from the same two-file fixture.
                    if case != "rm":
                        a.write_bytes(b"new\n")
                        b.write_bytes(b"old\n")
                        stage()
                    sp.run(cmd, check=True)
                    assert (not b.exists()) if case == "rm" else b.read_bytes() == b"new\n"
                    assert Path("../before/b").read_bytes() == b"old\n"
                    shutil.rmtree("../before")
            else:
                b.write_bytes(b"new\n")
                assert Path("../before/b").read_bytes() == b"old\n"
                shutil.rmtree("../before")
        samples.sort()
        print(n, "files, 200 rounds, stage us", samples[99], samples[197], flush=True)
    Path("link").symlink_to("b")
    try:
        stage()
    except ValueError:
        print("symlink rejected")
    else:
        raise AssertionError("accepted symlink")
