#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Owner only for --owner. Never install this as a privileged helper.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
exec /usr/bin/python3 -I -u - "$@" <<'PY'
import ctypes
import errno
import os
import plistlib
import re
import signal
import subprocess as sp
import sys
import tempfile
import time
import uuid
from pathlib import Path

if sys.argv[1:] not in (["--api"], ["--owner"]):
    sys.exit("usage: host-check.sh --api  OR  sudo host-check.sh --owner")
owner = sys.argv[1] == "--owner"
if owner and os.getuid() != 0:
    sys.exit("--owner needs root")
data = "/System/Volumes/Data"
lib = ctypes.CDLL(None, use_errno=True)
fd = os.open(data, os.O_RDONLY | os.O_DIRECTORY)
print("uid", os.getuid())
for cmd in (["sw_vers"], ["csrutil", "status"], ["fdesetup", "status"], ["df", "-h", "/"]):
    sp.run(cmd)


def plist(*args):
    opts = ["info", "-plist", args[1]] if args[0] == "info" else [*args, "-plist"]
    return plistlib.loads(sp.check_output(["diskutil", *opts]))


def snapshots():
    return {s["SnapshotName"]: s["SnapshotUUID"]
            for s in plist("apfs", "listSnapshots", data)["Snapshots"]}


def single_data_volume():
    # tmutil is system-wide. Refuse if another writable source might participate.
    dev = plist("info", data)["DeviceIdentifier"]
    for c in plist("apfs", "list")["Containers"]:
        for v in c["Volumes"]:
            other = v["DeviceIdentifier"]
            if other == dev or v["Roles"] in (["Preboot"], ["Recovery"], ["VM"], ["Update"],
                                             ["Hardware"], ["xART"], ["System"]):
                continue
            info = plist("info", other)
            if info.get("MountPoint") and info.get("Writable", True):
                sys.exit("additional writable APFS volume, skipping tmutil: " + other)
    if os.stat("/private/tmp").st_dev != os.stat(data).st_dev:
        sys.exit("scratch path outside Data")


def probe():
    name = "local.m7." + str(uuid.uuid4())
    times = []
    for _ in range(1 if owner else 200):
        t = time.perf_counter_ns()
        rc = lib.fs_snapshot_create(fd, name.encode(), 0)
        times.append((time.perf_counter_ns() - t) / 1000)
        if rc == 0:
            print("created via fs_snapshot_create", name)
            return name
        err = ctypes.get_errno()
        if err != errno.EPERM:
            raise OSError(err, "fs_snapshot_create")
    times.sort()
    print("fs_snapshot_create EPERM", len(times), "us", times[(len(times)-1)//2],
          times[(99*len(times)-1)//100])
    return None


def check():
    if owner:
        single_data_volume()
    scratch = Path(tempfile.mkdtemp(prefix="m7.", dir="/private/tmp"))
    mnt = scratch / "mnt"
    marker = scratch / "marker"
    mounted = False
    name = ident = None
    try:
        mnt.mkdir()
        token = uuid.uuid4().bytes
        marker.write_bytes(token)
        before = snapshots() if owner else {}
        name = probe()
        if not owner:
            return
        if not name:
            print("requesting one tmutil localsnapshot")
            t = time.monotonic()
            result = sp.run(["tmutil", "localsnapshot"], stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
            print(result.stdout, "seconds", time.monotonic() - t)
            match = re.search(r"Created local snapshot with date: (\d{4}-\d\d-\d\d-\d{6})", result.stdout)
            if not match or result.returncode:
                sys.exit("no confirmed creation, inspect diskutil apfs listSnapshots " + data)
            candidate = "com.apple.TimeMachine." + match[1] + ".local"
            if candidate in before:
                sys.exit("pre-existing name, refusing cleanup")
            name = candidate
        ident = snapshots()[name]
        print("Data snapshot", name, ident)
        marker.write_bytes(b"changed")
        if lib.fs_snapshot_mount(fd, bytes(mnt), name.encode(), 0x10001c) == 0:
            mounted = True
            print("mounted via fs_snapshot_mount")
        else:
            print("fs_snapshot_mount errno", ctypes.get_errno(), "trying mount_apfs -s")
            sp.run(["mount_apfs", "-o", "rdonly,nobrowse,noexec,nosuid,nodev",
                    "-s", name, data, str(mnt)], check=True)
            mounted = True
        if (mnt / marker.relative_to("/")).read_bytes() != token:
            sys.exit("wrong bytes")
        print("verified pre-change bytes on Data")
    finally:
        if mounted:
            print("unmount", mnt)
            sp.run(["umount", str(mnt)], check=True)
        if name:
            if not owner:
                if lib.fs_snapshot_delete(fd, name.encode(), 0):
                    raise OSError(ctypes.get_errno(), "failed cleanup: " + name)
                print("deleted direct probe", name)
            elif ident and snapshots().get(name) == ident:
                print("deleting only Data UUID", ident)
                sp.run(["diskutil", "apfs", "deleteSnapshot", data, "-uuid", ident], check=True)
                if ident in snapshots().values():
                    sys.exit("snapshot remains: " + ident)
            else:
                sys.exit("missing or ambiguous identity, inspect Data snapshot " + name)
        marker.unlink(missing_ok=True)
        mnt.rmdir()
        scratch.rmdir()
        print("removed scratch", scratch)


# Finish the short create/cleanup transaction even on terminal interruption.
for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
    signal.signal(sig, signal.SIG_IGN)
check()
PY
