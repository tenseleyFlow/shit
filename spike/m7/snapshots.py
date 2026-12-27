# SPDX-License-Identifier: AGPL-3.0-or-later
"""Only for the disposable, isolated M7 VM. Run as admin, not root."""
import os
import plistlib
import re
import subprocess as sp
import sys
import time
from pathlib import Path

data = "/System/Volumes/Data"
root = Path.cwd()
mnt = root / "mnt"
if root != Path("/private/tmp/m7") or os.getuid() == 0 or sys.argv[1:] != ["isolated-guest"]:
    sys.exit("expected /private/tmp/m7 on the isolated M7 guest")
mnt.mkdir(exist_ok=True)
cases = {
    "rm": ["/bin/rm", "b"], "mv": ["/bin/mv", "a", "b"], "cp": ["/bin/cp", "a", "b"],
    "sed": ["/usr/bin/sed", "-i", "", "s/old/new/", "b"],
    "go": [str(root / "rewrite")], "gui": ["open", "-n", "-g", "-W", str(root / "M7Save.app")],
}


def snapshots():
    out = sp.check_output(["diskutil", "apfs", "listSnapshots", data, "-plist"])
    return {s["SnapshotName"]: s for s in plistlib.loads(out)["Snapshots"]}


def timed(*args):
    start = time.monotonic_ns()
    out = sp.check_output(["sudo", "-n", *args], stderr=sp.STDOUT)
    return (time.monotonic_ns() - start) // 1000, out


print("round,create_us,identify_us,mount_us,read_six_us,umount_us,delete_us,verified", flush=True)
for i in range(200):
    old = ("old%d\n" % i).encode()
    for case in cases:
        p = root / case
        p.mkdir(exist_ok=True)
        (p / "b").write_bytes(old)
        (p / "a").write_bytes(b"new\n")
    before = snapshots()
    start = time.monotonic()
    create, out = timed("tmutil", "localsnapshot")
    stamp = re.search(rb"Created local snapshot with date: (\d{4}-\d\d-\d\d-\d{6})", out)
    if not stamp:
        sys.exit(out)
    name = "com.apple.TimeMachine." + stamp[1].decode() + ".local"
    if name in before:
        sys.exit("reused snapshot")
    t = time.monotonic_ns()
    snap = snapshots()[name]
    identify = (time.monotonic_ns() - t) // 1000
    uuid = snap["SnapshotUUID"]
    try:
        for case, cmd in cases.items():
            p = root / case
            sp.run(cmd, cwd=p, check=True)
            b = p / "b"
            if case == "rm":
                assert not b.exists()
            else:
                assert b.read_bytes() == (old.replace(b"old", b"new") if case == "sed" else b"new\n")
        # One more overwrite. The snapshot still contains oldN, never "new".
        (root / "cp/b").write_bytes(b"third\n")
        mount, _ = timed("mount_apfs", "-o", "rdonly,nobrowse,nosuid,nodev,noexec",
                         "-s", name, data, str(mnt))
        try:
            t = time.monotonic_ns()
            for case in cases:
                assert (mnt / root.relative_to("/") / case / "b").read_bytes() == old
            read = (time.monotonic_ns() - t) // 1000
        finally:
            unmount, _ = timed("umount", str(mnt))
    finally:
        delete, _ = timed("diskutil", "apfs", "deleteSnapshot", data, "-uuid", uuid)
    assert name not in snapshots()
    print(i, create, identify, mount, read, unmount, delete, len(cases), sep=",", flush=True)
    time.sleep(max(0, 1.05 - (time.monotonic() - start)))
