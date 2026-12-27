#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time


HERE = Path(__file__).resolve().parent
# "degraded" runs a helper without capabilities, so only the preload library
# captures. It is not part of the gate.
TIERS = ("ebpf-lsm", "fanotify-perm", "degraded")
GATED_TIERS = TIERS[:2]
PROFILES = (
    "create", "write", "append", "truncate-fd", "truncate-path", "unlink",
    "rename", "rename-over", "exchange", "mkdir", "rmdir", "hardlink",
    "symlink", "symlink-bytes", "chmod", "chown", "utimes", "xattr-set",
    "xattr-remove", "acl", "mmap", "mkfifo", "tmpfile", "copy-file-range",
    "child-write", "removed-cwd", "mixed", "large-tree",
)
CONFIGS = tuple(itertools.product(("hook", "preload", "static"), ("off", "on")))
OUTCOMES = ("exact", "dir-mtime", "refused", "wrong")
WRONG_KINDS = ("silent", "partial", "unchanged")


def fixtures(profile):
    if profile == "large-tree":
        return ((233, 16),)
    if profile == "mixed":
        return ((19, 16), (41, 16))
    return ((19, 1), (41, 1))


REVIEW_SEQUENCES = {
    # name: number of captured commands
    "nested": 1, "nested-newer": 2, "implicit": 1, "implicit-split": 2,
    "pip-shape": 1, "carried-move": 1, "carried-replace": 1,
    "directory-atomic-split": 2, "r3-alias": 1, "r3-case": 1,
    "r3-case-image": 1, "r3-case-deep-image": 1, "r3-nested": 1,
    "r3-nested-image": 1, "r3-back": 1, "r3-back-image": 1,
    "r3-image-split": 2, "r3-image-split-after": 3, "r3-reuse": 1,
    "r3-reuse-split": 2, "tempdir-transfer": 1, "tempdir-transfer-split": 2,
}
SEEDED_SEQUENCES = {
    # name: operations
    "dir-churn": 6, "uncaptured-step": 3, "repeat-path": 6, "access": 3, "names": 4,
}
SEEDED_FORMS = ((1, False), (3, False), (3, True))


@dataclass(frozen=True)
class Case:
    tier: str
    profile: str
    config: str
    strict: str
    seed: int
    ops: int
    commands: int = 1
    undo_last: bool = False

    @property
    def label(self):
        label = self.profile
        if self.commands > 1 and self.profile not in REVIEW_SEQUENCES:
            label += f".{self.commands}"
        return label + (".last" if self.undo_last else "")

    @property
    def id(self):
        return f"{self.tier}/{self.label}/{self.config}/{self.strict}/{self.seed}"

    def argv(self, output):
        options = ["--commands", str(self.commands)] if self.commands > 1 else []
        options += ["--undo-last"] if self.undo_last else []
        return [
            HERE / "run.sh", *options, self.tier, self.config, self.strict, str(self.seed),
            self.profile, str(self.ops), output,
        ]


def operation_cases(tier):
    """One command of independent operations, the original fixed set."""
    return [
        Case(tier, profile, config, strict, seed, ops)
        for profile in PROFILES for config, strict in CONFIGS for seed, ops in fixtures(profile)
    ]


def sequence_cases(tier):
    """Dependent steps: the review sequences and the seeded variations."""
    cases = []
    for config in ("hook", "preload", "static"):
        for name, commands in REVIEW_SEQUENCES.items():
            cases.append(Case(tier, name, config, "off", 0, 1, commands))
            if commands > 1:
                cases.append(Case(tier, name, config, "off", 0, 1, commands, undo_last=True))
        for name, ops in SEEDED_SEQUENCES.items():
            for (commands, undo_last), seed in itertools.product(SEEDED_FORMS, (19, 41)):
                cases.append(Case(tier, name, config, "off", seed, ops, commands, undo_last))
    return cases


def load_runs(path):
    """Reads {case: {"runs": ..., "once": ...}}, as stability.py --write writes it:
    the saved runs of trunk, and how many had a result that no other run had."""
    cases = json.loads(path.read_text())
    for case, entry in cases.items():
        known = case.split("/")[0] in TIERS and set(entry) == {"runs", "once"}
        if not known or not 0 <= entry["once"] <= entry["runs"] > 0:
            raise ValueError(f"invalid run counts of {case!r}")
    return cases


# The chance that a run of the CI set, which has one run of each case, may have
# of a result known-failures.json does not list.
CI_LIMIT = 0.02


def unstable_cases(runs):
    """Cases above the limit. A single run says nothing about the next one."""
    return frozenset(case for case, n in runs.items() if n["runs"] > 1 and n["once"] / n["runs"] > CI_LIMIT)


# The CI set leaves these out; the full set and the comparison of two builds
# keep them.
UNSTABLE = unstable_cases(load_runs(HERE / "trunk-runs.json"))


def in_ci_shape(case):
    """The operations, and the sequences that fit the self-hosted runner."""
    if case.profile in PROFILES:
        return True
    if case.profile in REVIEW_SEQUENCES:
        return case.config == "hook"
    if case.seed != 19:
        return False
    return case.config == "hook" or (case.config == "preload" and case.profile == "uncaptured-step")


SUITES = {
    "operations": operation_cases,
    "review": lambda tier: [c for c in sequence_cases(tier) if c.profile in REVIEW_SEQUENCES],
    "sequences": sequence_cases,
    "ci": lambda tier: suite_cases("ci", tier, UNSTABLE),
    "compare": lambda tier: suite_cases("compare", tier, UNSTABLE),
    "all": lambda tier: operation_cases(tier) + sequence_cases(tier),
}


def suite_cases(suite, tier, unstable):
    """The suite as these unstable cases make it. Only two depend on them."""
    if suite == "ci":
        return [c for c in SUITES["all"](tier) if in_ci_shape(c) and c.id not in unstable]
    if suite == "compare":
        return [c for c in operation_cases(tier) if c.id in unstable] + sequence_cases(tier)
    return SUITES[suite](tier)


CASE_IDS = frozenset(case.id for tier in TIERS for case in SUITES["all"](tier))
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


@dataclass(frozen=True)
class VaryingResult:
    """A case whose outcome differs between runs of one build: what was
    observed, with the kind and the fingerprint of every wrong result."""
    issue: int
    outcomes: frozenset[str]
    fingerprints: frozenset[str]
    note: str


def are_fingerprints(values):
    return isinstance(values, list) and bool(values) and all(
        isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) for value in values
    )


def one_line(note):
    return isinstance(note, str) and bool(note.strip()) and len(note.splitlines()) == 1


def load_known(path):
    known = {}
    for issue, cases in json.loads(path.read_text()).items():
        if not issue.isdecimal() or int(issue) <= 0 or not isinstance(cases, dict) or not cases:
            raise ValueError(f"invalid known failure issue {issue!r}")
        for case, rule in cases.items():
            if isinstance(rule, dict) and "outcomes" in rule:
                outcomes = rule["outcomes"]
                right = set(OUTCOMES) - {"wrong"}
                if (
                    set(rule) != {"outcomes", "fingerprints", "note"}
                    or not isinstance(outcomes, list)
                    or len(set(outcomes)) != len(outcomes)
                    or not set(outcomes) & right
                    or not set(outcomes) & set(WRONG_KINDS)
                    or not set(outcomes) <= right | set(WRONG_KINDS)
                    or not are_fingerprints(rule["fingerprints"])
                    or len(set(rule["fingerprints"])) != len(rule["fingerprints"])
                    or case not in CASE_IDS
                    or not one_line(rule["note"])
                ):
                    raise ValueError(f"invalid varying outcomes for {case!r}")
                if case in known:
                    raise ValueError(f"duplicate known failure for {case!r}")
                known[case] = VaryingResult(
                    int(issue), frozenset(outcomes), frozenset(rule["fingerprints"]), rule["note"].strip(),
                )
                continue

            if isinstance(rule, dict) and "outcome" in rule:
                note = rule.get("note")
                if (
                    set(rule) != {"outcome", "note"}
                    or rule["outcome"] != "wrong"
                    or case not in CASE_IDS
                    or not one_line(note)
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
            if not are_fingerprints(fingerprints):
                raise ValueError(f"invalid known failure fingerprints for {case!r}")
            exact = known.setdefault(case, {})
            if not isinstance(exact, dict):
                raise ValueError(f"duplicate known failure for {case!r}")
            for fingerprint in fingerprints:
                if fingerprint in exact:
                    raise ValueError(f"duplicate fingerprint for {case!r}")
                exact[fingerprint] = metadata
    return known


def gate_result(case, report, after, known, fixture):
    outcome = report["outcome"]
    rule = known.get(case)
    if isinstance(rule, VaryingResult):
        entry = {"issue": rule.issue, "note": rule.note}
        if outcome == "wrong":
            outcome = wrong_kind(report)
            observed = observation(report, after, fixture)
            entry.update(signature=digest(observed), observed=observed)
        if outcome not in rule.outcomes:
            return entry, f"expected {' or '.join(sorted(rule.outcomes))} for #{rule.issue}, observed {outcome}"
        if "signature" in entry and entry["signature"] not in rule.fingerprints:
            return {**entry, "issue": None}, f"unrecognized wrong result {entry['signature']}"
        return entry, None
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


def wrong_kind(report):
    """Splits what the gate calls wrong by what the user is told."""
    if report["undo_status"] == 0:
        return "silent"
    return "partial" if report["post_to_after"] else "unchanged"


def damage(report, before, after):
    """The entries undo left different from the original tree, without the
    directory mtimes that the gate counts in a class of their own."""
    result = []
    for change in report["before_to_after"]:
        path, fields = change["path"], change["fields"]
        node = after.get(path) or before.get(path)
        if node["kind"] == "directory":
            fields = [field for field in fields if field != "mtime"]
        if fields:
            result.append({"path": normalized_path(path), "fields": fields})
    return sorted(result, key=lambda change: (change["path"], change["fields"]))


def load_average():
    return round(os.getloadavg()[0], 2)


def build_identity(bin_dir):
    """What was tested, so that two result sets cannot be confused."""
    version = subprocess.run([bin_dir / "shit", "--version"], stdout=subprocess.PIPE, text=True, check=True)
    files = ("shit", "shitd", "shit-helper", "libshit_preload_shim.so")
    return {
        "version": version.stdout.split("\n"),
        "sha256": {name: hashlib.sha256((bin_dir / name).read_bytes()).hexdigest() for name in files},
    }


def default_bin_dir():
    target = Path(os.environ.get("CARGO_TARGET_DIR", HERE.parent.parent / "target"))
    return Path(os.environ.get("SHIT_DIFF_BIN_DIR", target / "release"))


class Batch:
    """Runs cases against one build and writes its result directory."""

    def __init__(self, output, tier, known, bin_dir=None, tools_dir=None):
        self.output, self.tier, self.known = output, tier, known
        self.bin_dir = (bin_dir or default_bin_dir()).resolve()
        self.env = dict(os.environ, SHIT_DIFF_BIN_DIR=str(self.bin_dir))
        if tools_dir:
            self.env["SHIT_DIFF_TOOLS_DIR"] = str(tools_dir.resolve())
        output.mkdir()
        self.results = (output / "results.jsonl").open("w")
        self.rows = []
        self.seconds = 0.0
        self.info = {
            "tier": tier, "kernel": platform.release(), "started": time.time(),
            "load": [load_average()], "build": build_identity(self.bin_dir),
        }

    def run(self, case, run):
        case_dir = self.output / f"{case.label}-{case.config}-{case.strict}-{case.seed}-r{run}"
        row = {"case": case.id, "run": run, "load": load_average(), "artifacts": case_dir.name}
        started = time.monotonic()
        result = subprocess.run(case.argv(case_dir), stdout=subprocess.PIPE, text=True, env=self.env)
        self.seconds += time.monotonic() - started
        if result.returncode:
            row["outcome"] = "error"
            row["problem"] = f"harness failed ({result.returncode})"
        else:
            report = json.loads((case_dir / "report.json").read_text())
            row["outcome"] = report["outcome"]
            if report["outcome"] == "unsupported":
                row["reason"] = report["reason"]
            else:
                self.judge(row, case, report, case_dir)
        self.rows.append(row)
        print(json.dumps(row), file=self.results, flush=True)
        problem = f": {row['problem']}" if "problem" in row else ""
        print(f"{case.id} run {run}: {row['outcome']}{problem}", file=sys.stderr, flush=True)
        return row

    def judge(self, row, case, report, case_dir):
        after, fixture = {}, None
        if report["outcome"] == "wrong":
            before, after = (json.loads((case_dir / name).read_text()) for name in ("before.json", "after.json"))
            fixture = FixtureIdentities.from_case(case_dir)
            row["kind"] = wrong_kind(report)
            row["damage"] = damage(report, before, after)
        metadata, problem = gate_result(case.id, report, after, self.known, fixture)
        row.update(metadata)
        if problem:
            row["problem"] = problem

    def close(self):
        self.results.close()
        self.info.update(seconds=round(self.seconds, 1), runs=len(self.rows))
        self.info["load"].append(load_average())
        (self.output / "batch.json").write_text(json.dumps(self.info, indent=2) + "\n")


def table(rows):
    """One line per profile, config and strict setting, over all seeds and runs."""
    lines = [
        "| Operation | Config | Strict | Exact | Dir-mtime | Refused | Wrong | Wrong, exit 0 | Wrong, partly applied |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    groups, total, skipped = {}, Counter(), Counter()
    for row in rows:
        _, label, config, strict, _ = row["case"].split("/")
        if row["outcome"] not in OUTCOMES:
            skipped[row["outcome"]] += 1
            continue
        keys = [row["outcome"], *([row["kind"]] if "kind" in row else [])]
        groups.setdefault((label, config, strict), Counter()).update(keys)
        total.update(keys)
    columns = (*OUTCOMES, *WRONG_KINDS[:2])
    for key, counts in [*groups.items(), (("Total", "", ""), total)]:
        lines.append(f"| {' | '.join((*key, *(str(counts[column]) for column in columns)))} |")
    for outcome, count in sorted(skipped.items()):
        lines += ["", f"Not counted: {count} run(s) {outcome}."]
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tier", required=True, choices=TIERS)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--suite", choices=SUITES, default="ci")
    parser.add_argument("--profile", action="append", choices=(
        *PROFILES, *REVIEW_SEQUENCES, *SEEDED_SEQUENCES,
    ))
    parser.add_argument("--config", action="append", choices=("hook", "preload", "static"))
    parser.add_argument("--repeat", type=int, default=1, help="run every case this many times")
    parser.add_argument("--known-failures", type=Path, default=HERE / "known-failures.json")
    parser.add_argument("--report-only", action="store_true", help="report gate changes without failing")
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")
    known = load_known(args.known_failures)
    cases = [
        case for case in SUITES[args.suite](args.tier)
        if (not args.profile or case.profile in args.profile)
        and (not args.config or case.config in args.config)
    ]
    if not cases:
        parser.error("no case matches")
    batch = Batch(args.output, args.tier, known)
    try:
        # Repeats go round the whole set, so a busy minute on the host does
        # not land on all runs of one case.
        for run in range(1, args.repeat + 1):
            for case in cases:
                batch.run(case, run)
    finally:
        batch.close()
        lines = table(batch.rows)
        by_class = sum(isinstance(known.get(case.id), OutcomeResult) for case in cases)
        lines += [
            "", f"The gate checks only the outcome class for {by_class} cases.",
            f"{len(batch.rows)} runs in {batch.seconds:.0f} s, load average {batch.info['load']}.",
        ]
        (args.output / "table.md").write_text("\n".join(lines) + "\n")
        print("\n".join(lines))

    problems = [row for row in batch.rows if "problem" in row]
    errors = sum(row["outcome"] == "error" for row in problems)
    unexpected = sum(row["outcome"] == "wrong" for row in problems)
    changed = len(problems) - errors - unexpected
    print("\nGate:", file=sys.stderr)
    for row in problems:
        print(f"{row['case']} run {row['run']}: {row['problem']}", file=sys.stderr)
    print(
        f"{args.tier}: {unexpected} new wrong result(s), {changed} changed outcome(s), "
        f"{errors} harness error(s)", file=sys.stderr,
    )
    return 1 if errors or ((unexpected or changed) and not args.report_only) else 0


if __name__ == "__main__":
    sys.exit(main())
