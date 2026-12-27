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
TIERS = ("ebpf-lsm", "fanotify-perm")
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


CASE_IDS = frozenset({
    f"{tier}/{profile}/{config}/{strict}/{seed}"
    for tier in TIERS for profile in PROFILES
    for config, strict in CONFIGS for seed, _ in fixtures(profile)
})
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


@dataclass(frozen=True)
class OutcomeResult:
    issue: int
    note: str


def load_known(path):
    known = {}
    for issue, cases in json.loads(path.read_text()).items():
        if not issue.isdecimal() or int(issue) <= 0 or not isinstance(cases, dict) or not cases:
            raise ValueError(f"invalid known failure issue {issue!r}")
        for case, rule in cases.items():
            if isinstance(rule, dict) and "outcome" in rule:
                note = rule.get("note")
                if (
                    set(rule) != {"outcome", "note"}
                    or rule["outcome"] != "wrong"
                    or case not in CASE_IDS
                    or not isinstance(note, str)
                    or not note.strip()
                    or len(note.splitlines()) != 1
                ):
                    raise ValueError(f"invalid outcome-only failure for {case!r}")
                if case in known:
                    raise ValueError(f"duplicate known failure for {case!r}")
                known[case] = OutcomeResult(int(issue), note.strip())
                continue

            metadata = {"issue": int(issue)}
            fingerprints = rule
            if isinstance(rule, dict):
                if (
                    set(rule) != {"fingerprints", "note"}
                    or not isinstance(rule["note"], str)
                    or not rule["note"].strip()
                ):
                    raise ValueError(f"invalid exact fingerprint note for {case!r}")
                metadata["note"] = rule["note"]
                fingerprints = rule["fingerprints"]
            if not isinstance(fingerprints, list) or not fingerprints or not all(
                isinstance(fingerprint, str) and re.fullmatch(r"[0-9a-f]{64}", fingerprint)
                for fingerprint in fingerprints
            ):
                raise ValueError(f"invalid known failure fingerprints for {case!r}")
            exact = known.setdefault(case, {})
            if isinstance(exact, OutcomeResult):
                raise ValueError(f"duplicate known failure for {case!r}")
            for fingerprint in fingerprints:
                if fingerprint in exact:
                    raise ValueError(f"duplicate fingerprint for {case!r}")
                exact[fingerprint] = metadata
    return known


def gate_result(case, report, after, known, fixture):
    outcome = report["outcome"]
    rule = known.get(case)
    if outcome != "wrong":
        if rule is None:
            return {}, None
        issues = {rule.issue} if isinstance(rule, OutcomeResult) else {
            result["issue"] for result in rule.values()
        }
        refs = ", ".join(f"#{issue}" for issue in sorted(issues))
        metadata = {"issue": min(issues)} if len(issues) == 1 else {"issues": sorted(issues)}
        return metadata, f"expected wrong for {refs}, observed {outcome}"

    observed = observation(report, after, fixture)
    fingerprint = digest(observed)
    entry = {"signature": fingerprint, "observed": observed, "issue": None}
    if isinstance(rule, OutcomeResult):
        entry.update(issue=rule.issue, note=rule.note)
        return entry, None
    if rule is not None and fingerprint in rule:
        entry.update(rule[fingerprint])
        return entry, None
    return entry, f"unrecognized wrong result {fingerprint}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tier", required=True, choices=TIERS)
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
    outcome_cases = 0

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
                    outcome_cases += isinstance(known.get(case_id), OutcomeResult)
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
        emit(f"The gate checks only the Wrong outcome class for {outcome_cases} cases.")

    print(
        f"{args.tier}: {unexpected} new wrong result(s), {changed} changed outcome(s), "
        f"{errors} harness error(s)", file=sys.stderr,
    )
    return 1 if errors or ((unexpected or changed) and not args.report_only) else 0


if __name__ == "__main__":
    sys.exit(main())
