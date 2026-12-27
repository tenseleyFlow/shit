#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

import argparse
from collections import Counter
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
MODES = tuple(itertools.product(("dynamic", "static"), ("off", "on")))
OUTCOMES = ("exact", "dir-mtime", "refused", "wrong")


def fixtures(profile):
    if profile == "large-tree":
        return ((233, 16),)
    if profile == "mixed":
        return ((19, 16), (41, 16))
    return ((19, 1), (41, 1))


def signature(report):
    # Include the failed-undo delta as well as the remaining damage. This
    # prevents a known silent miss from waiving a new partial application.
    def changes(field):
        changes = []
        for entry in report[field]:
            path = entry["path"]
            # Undo can restore an anonymous tmpfile under its /proc fd name.
            # The numeric portion is an inode number allocated by the filesystem.
            if re.fullmatch(rb"#[0-9]+ \(deleted\)", bytes.fromhex(path)):
                path = "tmpfile-inode-name"
            changes.append(f'{path}={"+".join(entry["fields"])}')
        return ",".join(sorted(changes))

    status = "failed" if report["undo_status"] else "successful"
    return f'{status}:{changes("before_to_after")}:{changes("post_to_after")}'


def load_known(path):
    known = {}
    variable = {}
    for issue, cases in json.loads(path.read_text()).items():
        if not issue.isdecimal() or int(issue) <= 0 or not isinstance(cases, dict) or not cases:
            raise ValueError(f"invalid known failure issue {issue!r}")
        for case, fingerprints in cases.items():
            if not isinstance(fingerprints, list) or not fingerprints or not all(
                isinstance(fingerprint, str) and fingerprint for fingerprint in fingerprints
            ):
                raise ValueError(f"invalid known failure fingerprints for {case!r}")
            if "*" in fingerprints:
                if fingerprints != ["*"] or case in variable:
                    raise ValueError(f"invalid variable fingerprint for {case!r}")
                variable[case] = int(issue)
                continue
            for fingerprint in fingerprints:
                key = (case, fingerprint)
                if key in known:
                    raise ValueError(f"duplicate known failure {key!r}")
                known[key] = int(issue)
    for case, _ in known:
        if case in variable:
            raise ValueError(f"both exact and variable fingerprints for {case!r}")
    return known, variable


def gate_result(case, report, known, variable):
    outcome = report["outcome"]
    issue = variable.get(case)
    if outcome == "wrong":
        fingerprint = signature(report)
        if issue is None:
            issue = known.get((case, fingerprint))
        entry = {"signature": fingerprint, "issue": issue}
        problem = f"new wrong result {fingerprint}" if issue is None else None
        return entry, problem
    if issue is not None:
        return {"issue": issue}, f"expected wrong for #{issue}, observed {outcome}"
    return {}, None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tier", required=True, choices=["ebpf-lsm", "fanotify-perm"])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", action="append", choices=PROFILES)
    parser.add_argument("--known-failures", type=Path, default=HERE / "known-failures.json")
    parser.add_argument("--report-only", action="store_true", help="report gate changes without failing")
    args = parser.parse_args()
    known, variable = load_known(args.known_failures)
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

        emit("| Operation | Link mode | Strict | Exact | Dir-mtime | Refused | Wrong |")
        emit("| --- | --- | --- | ---: | ---: | ---: | ---: |")
        for profile in PROFILES:
            if profile not in selected:
                continue
            for link, strict in MODES:
                outcomes = Counter()
                for seed, ops in fixtures(profile):
                    case_id = f"{args.tier}/{profile}/{link}/{strict}/{seed}"
                    variable_cases += case_id in variable
                    case_dir = args.output / f"{profile}-{link}-{strict}-{seed}"
                    result = subprocess.run([
                        HERE / "run.sh", args.tier, link, strict, str(seed),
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
                    metadata, problem = gate_result(case_id, report, known, variable)
                    entry.update(metadata)
                    if problem:
                        if outcome == "wrong":
                            unexpected += 1
                        else:
                            changed += 1
                        print(f"{case_id}: {problem}", file=sys.stderr)
                    print(json.dumps(entry), file=results, flush=True)
                scores = " | ".join(str(outcomes[outcome]) for outcome in OUTCOMES)
                emit(f"| {profile} | {link} | {strict} | {scores} |")
        emit("")
        emit(f"The gate checks the outcome alone for {variable_cases} cases expected to be Wrong.")

    print(
        f"{args.tier}: {unexpected} new wrong result(s), {changed} changed outcome(s), "
        f"{errors} harness error(s)", file=sys.stderr,
    )
    return 1 if errors or ((unexpected or changed) and not args.report_only) else 0


if __name__ == "__main__":
    sys.exit(main())
