#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import re
import subprocess
import sys


HERE = Path(__file__).resolve().parent
PROFILES = (
    "create", "write", "append", "truncate-fd", "truncate-path", "unlink",
    "rename", "rename-over", "exchange", "mkdir", "rmdir", "hardlink",
    "symlink", "symlink-bytes", "chmod", "chown", "utimes", "xattr-set",
    "xattr-remove", "acl", "mmap", "mkfifo", "tmpfile", "copy-file-range",
    "child-write", "removed-cwd", "mixed", "large-tree",
)
CONFIGS = tuple(itertools.product(("hook", "preload", "static"), ("off", "on")))
OUTCOMES = ("exact", "dir-mtime", "refused", "wrong")


def fixtures(profile):
    if profile == "large-tree":
        return ((233, 16),)
    if profile == "mixed":
        return ((19, 16), (41, 16))
    return ((19, 1), (41, 1))


# Issue #299 covers these cases from the mixed fixture. An entry must
# also bound the changed fields, by path and comparison, to observations.
VARIABLE_CASES = frozenset(
    f"ebpf-lsm/mixed/{config}/{strict}/{seed}"
    for config, strict, seed in (
        ("preload", "off", 19), ("preload", "off", 41),
        ("preload", "on", 19), ("preload", "on", 41),
        ("static", "off", 41), ("static", "on", 19), ("static", "on", 41),
    )
)
COMPARISONS = ("before_to_after", "post_to_after")
NODE_KEYS = {"type": "kind", "link-group": "links"}


def digest(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


# Fingerprints use pre-command fixture identities for ownership and device
# roles. They retain mtime differences and anonymous tmpfile names as classes
# because clock values and allocated inode numbers vary across runs. The same
# name normalization applies inside hard-link groups. Other observed values
# remain comparable, including mode, content, and xattr and ACL digests.
@dataclass(frozen=True)
class FixtureIdentities:
    owner: int
    primary_group: int
    second_group: int | None
    devices: frozenset[int]

    @classmethod
    def from_case(cls, case_dir):
        before = json.loads((case_dir / "before.json").read_text())
        root = before["2e"]
        lines = (case_dir / "mutations.jsonl").read_text().splitlines()
        second_group = next((
            int(arg.removeprefix("gid="))
            for entry in map(json.loads, lines) if entry["operation"] == "chown"
            for arg in entry["args"] if arg.startswith("gid=")
        ), None)
        devices = frozenset(node["rdev"] for node in before.values() if node.get("rdev") is not None)
        return cls(root["uid"], root["gid"], second_group, devices)


def normalized_path(path):
    if re.fullmatch(rb"#[0-9]+ \(deleted\)", bytes.fromhex(path)):
        return "tmpfile-inode-name"
    return path


def observed_values(node, fields, fixture):
    if node is None:
        return None
    values = {}
    for field in fields:
        key = NODE_KEYS.get(field, field)
        value = node.get(key)
        if key == "mtime":
            continue
        if key in ("xattrs", "acl"):
            value = digest(value)
        elif key == "uid":
            value = "fixture-owner" if value == fixture.owner else "other-user"
        elif key == "gid":
            if value == fixture.primary_group:
                value = "fixture-group"
            elif fixture.second_group is not None and value == fixture.second_group:
                value = "fixture-second-group"
            else:
                value = "other-group"
        elif key == "rdev" and value is not None:
            value = "fixture-device" if value in fixture.devices else "other-device"
        elif key == "links":
            value = sorted(map(normalized_path, value))
        elif key == "unreadable":
            value = sorted(value or [])
        values[key] = value
    return values


def observation(report, after, fixture):
    # Both comparisons matter: identical remaining damage can hide a
    # different partial undo. Retain observed values when a node exists.
    result = {"undo_status": report["undo_status"]}
    for comparison in COMPARISONS:
        changes = []
        for change in report[comparison]:
            path, fields = change["path"], change["fields"]
            node = after.get(path)
            keys = sorted(node) if fields == ["added"] else fields
            changes.append({
                "path": normalized_path(path),
                "fields": fields,
                "values": observed_values(node, keys, fixture),
            })
        result[comparison] = sorted(changes, key=lambda change: (
            change["path"], json.dumps(change, sort_keys=True),
        ))
    return result


def valid_bounds(bounds):
    return isinstance(bounds, dict) and set(bounds) == set(COMPARISONS) and all(
        isinstance(paths, dict) and all(
            (path == "tmpfile-inode-name" or re.fullmatch(r"(?:[0-9a-f]{2})+", path))
            and isinstance(fields, list) and fields
            and all(isinstance(field, str) and field for field in fields)
            for path, fields in paths.items()
        )
        for paths in bounds.values()
    )


def load_known(path):
    known = {}
    for issue, cases in json.loads(path.read_text()).items():
        if not issue.isdecimal() or int(issue) <= 0 or not isinstance(cases, dict) or not cases:
            raise ValueError(f"invalid known failure issue {issue!r}")
        for case, rule in cases.items():
            if case in known:
                raise ValueError(f"duplicate known failure for {case!r}")
            if isinstance(rule, dict):
                if issue != "299" or case not in VARIABLE_CASES or not valid_bounds(rule):
                    raise ValueError(f"invalid variable fingerprint bounds for {case!r}")
            elif not isinstance(rule, list) or not rule or not all(
                isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint)
                for fingerprint in rule
            ):
                raise ValueError(f"invalid known failure fingerprints for {case!r}")
            known[case] = (int(issue), rule)
    return known


def gate_result(case, report, after, known, fixture):
    outcome = report["outcome"]
    issue, rule = known.get(case, (None, None))
    if outcome != "wrong":
        if issue is not None:
            return {"issue": issue}, f"expected wrong for #{issue}, observed {outcome}"
        return {}, None

    observed = observation(report, after, fixture)
    fingerprint = digest(observed)
    entry = {"signature": fingerprint, "observed": observed, "issue": issue}
    if isinstance(rule, dict):
        for comparison in COMPARISONS:
            for change in observed[comparison]:
                path = change["path"]
                extra = set(change["fields"]) - set(rule[comparison].get(path, ()))
                if extra:
                    return entry, f"unexpected changes for #{issue} at {path}: {', '.join(sorted(extra))}"
        return entry, None
    if issue is not None and fingerprint in rule:
        return entry, None
    return entry, f"unrecognized wrong result {fingerprint}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tier", required=True, choices=["ebpf-lsm", "fanotify-perm"])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", action="append", choices=PROFILES)
    parser.add_argument("--known-failures", type=Path, default=HERE / "known-failures.json")
    parser.add_argument("--report-only", action="store_true", help="report gate changes without failing")
    args = parser.parse_args()
    known = load_known(args.known_failures)
    selected = set(args.profile or PROFILES)
    args.output.mkdir()
    unexpected = 0
    changed = 0
    errors = 0
    variable_cases = 0

    with (args.output / "results.jsonl").open("w") as results, (args.output / "table.md").open("w") as table:
        def emit(line):
            print(line, flush=True)
            print(line, file=table, flush=True)

        emit("| Operation | Config | Strict | Exact | Dir-mtime | Refused | Wrong |")
        emit("| --- | --- | --- | ---: | ---: | ---: | ---: |")
        for profile in PROFILES:
            if profile not in selected:
                continue
            for config, strict in CONFIGS:
                outcomes = Counter()
                for seed, ops in fixtures(profile):
                    case_id = f"{args.tier}/{profile}/{config}/{strict}/{seed}"
                    variable_cases += isinstance(known.get(case_id, (None, None))[1], dict)
                    case_dir = args.output / f"{profile}-{config}-{strict}-{seed}"
                    result = subprocess.run([
                        HERE / "run.sh", args.tier, config, strict, str(seed),
                        profile, str(ops), case_dir,
                    ], stdout=subprocess.PIPE, text=True)
                    if result.returncode:
                        print(f"{case_id}: harness failed ({result.returncode})", file=sys.stderr)
                        errors += 1
                        continue
                    report = json.loads((case_dir / "report.json").read_text())
                    outcome = report["outcome"]
                    outcomes[outcome] += 1
                    entry = {"case": case_id, "outcome": outcome, "artifacts": case_dir.name}
                    after, fixture = {}, None
                    if outcome == "wrong":
                        after = json.loads((case_dir / "after.json").read_text())
                        fixture = FixtureIdentities.from_case(case_dir)
                    metadata, problem = gate_result(case_id, report, after, known, fixture)
                    entry.update(metadata)
                    if problem:
                        if outcome == "wrong":
                            unexpected += 1
                        else:
                            changed += 1
                        print(f"{case_id}: {problem}", file=sys.stderr)
                    print(json.dumps(entry), file=results, flush=True)
                scores = " | ".join(str(outcomes[outcome]) for outcome in OUTCOMES)
                emit(f"| {profile} | {config} | {strict} | {scores} |")
        emit("")
        emit(f"The gate allows variation in recorded fields for {variable_cases} cases expected to be Wrong.")

    print(
        f"{args.tier}: {unexpected} new wrong result(s), {changed} changed outcome(s), "
        f"{errors} harness error(s)", file=sys.stderr,
    )
    return 1 if errors or ((unexpected or changed) and not args.report_only) else 0


if __name__ == "__main__":
    sys.exit(main())
