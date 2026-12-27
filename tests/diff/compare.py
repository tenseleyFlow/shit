#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Compare two builds case by case and fail where the head is worse.

    compare.py BASE HEAD
        two result directories written by scoreboard.py
    compare.py --run --tier TIER --output DIR BASE HEAD
        two directories of binaries; runs both, alternating, then compares

The head fails when
  - a case that was exact (or differed only by directory mtimes) in every base
    run is not so in every head run,
  - at any distance from the original tree, more head runs than base runs are
    at least that far away. Runs that exit 0 are also counted on their own,
  - more runs fail without having changed the tree.
Distance counts missing entries first, then wrong entries, then wrong fields.

The only tolerance is for undos that exit non-zero after changing the tree, in
cases that known-failures.json lists as varying between runs of one build and
that had a wrong base run. It is --tolerance times the runs, rounded down. What
all cases use of it together may not exceed the same share of the partly
applied base runs.

--gate is for a decision about a change. It also requires two different builds
of the commits named, complete result sets of one tier, and open issues in the
allow file. It exits with status 2 when one of these does not hold.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys

from scoreboard import (
    CASE_IDS, HERE, OUTCOMES, SUITES, TIERS, WRONG_KINDS, Batch, VaryingResult, build_identity,
    load_known, one_line, wrong_kind,
)


RIGHT = ("exact", "dir-mtime")
SPECIAL = ("error", "unsupported")
REPEATS = 10
COUNTS = ("exact", "dir-mtime", "refused", "partial", "silent")


def load_allowed(path):
    """Reads {issue: {"note": ..., "refused": [case]}} into {case: issue}.

    The only change that can be accepted is a restore that became a clean
    refusal (D-50). A wrong tree gets fixed.
    """
    allowed = {}
    for issue, entry in json.loads(path.read_text()).items():
        if not issue.isdecimal() or int(issue) <= 0 or not isinstance(entry, dict):
            raise ValueError(f"invalid issue {issue!r}")
        if set(entry) != {"note", "refused"} or not one_line(entry["note"]):
            raise ValueError(f"#{issue} needs a one-line note and the refused cases, and nothing else")
        if not isinstance(entry["refused"], list) or not entry["refused"]:
            raise ValueError(f"no refused cases for #{issue}")
        for case in entry["refused"]:
            if case not in CASE_IDS:
                raise ValueError(f"unknown case {case!r} for #{issue}")
            if case in allowed:
                raise ValueError(f"duplicate entry for {case!r}")
            allowed[case] = int(issue)
    return allowed


def load_results(directory):
    rows = {}
    for line in (directory / "results.jsonl").read_text().splitlines():
        row = json.loads(line)
        rows.setdefault(row["case"], []).append(row)
    return rows


def outcome_class(row):
    """The gate's outcome, with wrong split by what undo reported."""
    if row["outcome"] != "wrong":
        if row["outcome"] not in (*OUTCOMES, *SPECIAL):
            raise ValueError(f"unknown outcome {row['outcome']!r} for {row['case']!r}")
        return row["outcome"]
    kind = row["kind"] if "kind" in row else wrong_kind(row["observed"])
    if kind not in WRONG_KINDS:
        raise ValueError(f"unknown kind {kind!r} for {row['case']!r}")
    return kind


def damaged_entries(row):
    """Path to wrong fields. Modification times of entries whose kind the row
    does not record are left out, as the gate tolerates those of directories."""
    if "damage" in row:
        changes = row["damage"]
    else:
        changes = [
            {**change, "fields": [name for name in change["fields"] if name != "mtime"]}
            for change in row["observed"]["before_to_after"]
        ]
    entries = {}
    for change in changes:
        if change["fields"]:
            entries.setdefault(change["path"], set()).update(change["fields"])
    return entries


def distance(entries):
    """Orders damaged trees: entries missing, entries wrong, fields wrong."""
    return (
        sum("missing" in fields for fields in entries.values()),
        len(entries),
        sum(map(len, entries.values())),
    )


def show_path(path):
    try:
        text = bytes.fromhex(path).decode()
    except ValueError:
        return path
    return text if text.isprintable() else path


def show_entries(entries, other):
    """Entries, or fields of them, that are wrong here and right in the other."""
    shown = []
    for path, fields in sorted(entries.items()):
        extra = fields - other.get(path, set())
        if extra:
            shown.append(f"`{show_path(path)}` ({', '.join(sorted(extra))})")
    return ", ".join(shown) or "none"


def row_distance(row):
    return distance(damaged_entries(row))


def distances(rows, *kinds):
    """How many runs of these kinds ended at each distance."""
    return Counter(row_distance(row) for row in rows if outcome_class(row) in kinds)


def at_least(counts, limit):
    return sum(count for found, count in counts.items() if found >= limit)


def excess(base, head):
    """The most head runs beyond the base's at or past any one distance."""
    return max((at_least(head, limit) - at_least(base, limit) for limit in {*base, *head}), default=0)


def show_distances(counts):
    shown = (f"{count} at {'/'.join(map(str, found))}" for found, count in sorted(counts.items(), reverse=True))
    return ", ".join(shown) or "none"


@dataclass
class WrongDifference:
    """A case wrong on both builds, with other damage or in other numbers."""
    base: list
    head: list

    @property
    def further(self):
        base, head = (distances(rows, "silent", "partial") for rows in (self.base, self.head))
        worse, better = excess(base, head) > 0, excess(head, base) > 0
        return "both" if worse and better else "head" if worse else "base" if better else "neither"

    def describe(self):
        base_entries, head_entries = (
            damaged_entries(max(rows, key=row_distance)) for rows in (self.base, self.head)
        )
        return (
            self.further, show_entries(head_entries, base_entries), show_entries(base_entries, head_entries),
            *(show_distances(distances(rows, *WRONG_KINDS)) for rows in (self.base, self.head)),
        )


def compare_wrong(base, head):
    """Runs with the same signature are the same result: the gate already
    leaves varying values out of it."""
    signatures = [Counter(row["signature"] for row in rows) for rows in (base, head)]
    return WrongDifference(base, head) if all(signatures) and signatures[0] != signatures[1] else None


@dataclass
class CaseResult:
    case: str
    base: Counter
    head: Counter
    problems: list = field(default_factory=list)
    accepted: str = ""
    wrong: WrongDifference | None = None
    tolerated: int = 0
    varies: bool = False

    @property
    def verdict(self):
        if self.problems:
            return "WORSE: " + "; ".join(self.problems)
        notes = ["accepted: " + self.accepted] if self.accepted else []
        if self.tolerated:
            notes.append(f"tolerated: {self.tolerated} more partly applied or further run(s)")
        return "; ".join(notes)


def share(tolerance, runs):
    return math.floor(tolerance * runs + 1e-9)


def wrong_runs(counts):
    return sum(counts[kind] for kind in WRONG_KINDS)


def compare_case(case, base_rows, head_rows, known, allowed, tolerance):
    base, head = (Counter(map(outcome_class, rows)) for rows in (base_rows, head_rows))
    result = CaseResult(case, base, head, varies=isinstance(known.get(case), VaryingResult))
    if len(base_rows) != len(head_rows):
        result.problems.append(f"{len(base_rows)} base and {len(head_rows)} head runs")
        return result
    if base["error"] or head["error"] or base["unsupported"] != head["unsupported"]:
        result.problems += [
            f"{special} in {base[special]} base and {head[special]} head runs"
            for special in SPECIAL if base[special] or head[special]
        ]
        return result
    base_rows, head_rows = (
        [row for row in rows if row["outcome"] != "unsupported"] for rows in (base_rows, head_rows)
    )
    runs = len(base_rows)

    lost = runs - sum(head[name] for name in RIGHT)
    if runs and sum(base[name] for name in RIGHT) == runs and lost:
        message = f"exact in every base run, not in {lost} head run(s)"
        if wrong_runs(head):
            result.problems.append(message)
        elif case in allowed:
            result.accepted = f"{message}, refused, #{allowed[case]}"
        else:
            result.problems.append(message + ", refused")

    silent = [distances(rows, "silent") for rows in (base_rows, head_rows)]
    changed = [distances(rows, "silent", "partial") for rows in (base_rows, head_rows)]
    if head["silent"] > base["silent"]:
        result.problems.append(f"exit 0 with a wrong tree in {base['silent']} base and {head['silent']} head runs")
    elif excess(*silent) > 0:
        result.problems.append(f"exit 0 further from the original tree in {excess(*silent)} more head run(s)")
    margin = share(tolerance, runs) if result.varies and wrong_runs(base) else 0
    beyond = excess(*changed)
    counts = [side["silent"] + side["partial"] for side in (base, head)]
    if beyond > margin:
        message = (
            f"wrong tree in {counts[0]} base and {counts[1]} head runs" if counts[1] - counts[0] == beyond
            else f"further from the original tree in {beyond} more head run(s)"
        )
        result.problems.append(message + (f" (tolerance {margin})" if margin else ""))
    elif beyond > 0:
        result.tolerated = beyond
    if wrong_runs(head) - wrong_runs(base) > max(counts[1] - counts[0], 0):
        result.problems.append(
            f"failed without changing the tree in {base['unchanged']} base and {head['unchanged']} head runs"
        )

    result.wrong = compare_wrong(*(
        [row for row in rows if row["outcome"] == "wrong"] for rows in (base_rows, head_rows)
    ))
    return result


def compare_total(results, tolerance):
    """Many cases that each stay inside their tolerance can still add up."""
    spent = sum(result.tolerated for result in results)
    partial = sum(result.base["partial"] for result in results if result.varies)
    budget = share(tolerance, partial)
    if spent <= budget:
        return []
    return [f"{spent} tolerated run(s) over all cases, {budget} allowed for {partial} partly applied base runs"]


def compare(base, head, known, allowed, tolerance):
    if not base and not head:
        raise ValueError("no results to compare")
    return [
        compare_case(case, base.get(case, []), head.get(case, []), known, allowed, tolerance)
        for case in dict.fromkeys([*base, *head])
    ]


def show_counts(counts):
    shown = "/".join(str(counts[name]) for name in COUNTS)
    other = [f"{counts[name]} {name}" for name in ("unchanged", "unsupported", "error") if counts[name]]
    return " + ".join([shown, *other])


def report(results, allowed, tolerance):
    total = compare_total(results, tolerance)
    changed = [r for r in results if r.base != r.head or r.verdict]
    base_total, head_total = (sum((getattr(r, side) for r in results), Counter()) for side in ("base", "head"))
    lines = [
        f"Counts are {' / '.join(COUNTS)}. Partial: non-zero exit after changing the tree. "
        "Silent: exit 0 with a wrong tree.", "",
        "| Case | Base | Head | Verdict |", "| --- | ---: | ---: | --- |",
        *(f"| `{r.case}` | {show_counts(r.base)} | {show_counts(r.head)} | {r.verdict} |" for r in changed),
        f"| All {len(results)} cases | {show_counts(base_total)} | {show_counts(head_total)} | |",
    ]
    inside = [r for r in results if r.wrong]
    if inside:
        lines += [
            "", "Wrong on both builds, with other damage or in other numbers. "
            "The entries are those of the worst run of each build. "
            "A distance is missing entries / wrong entries / wrong fields.", "",
            "| Case | Further from the original | Wrong only in head | Wrong only in base "
            "| Base runs by distance | Head runs by distance |",
            "| --- | --- | --- | --- | --- | --- |",
            *(f"| `{r.case}` | {' | '.join(r.wrong.describe())} |" for r in inside),
        ]
    unused = sorted(r.case for r in results if r.case in allowed and not r.accepted)
    if unused:
        lines += ["", "Allowed but not seen in this run: " + ", ".join(f"`{case}`" for case in unused)]
    worse = sum(bool(r.problems) for r in results)
    accepted = sum(bool(r.accepted) for r in results)
    lines += ["", *(f"WORSE over all cases: {problem}." for problem in total)]
    lines += [f"{worse} case(s) worse, {accepted} accepted. Tolerance for partly applied undos in cases "
              f"known to vary: {tolerance:.0%} of the runs, rounded down."]
    return lines


class GateError(Exception):
    """The results cannot support a decision."""


def commit(build):
    found = [line.split()[-1] for line in build["version"] if re.match(r"commit:\s+\S", line)]
    return found[0] if len(found) == 1 else "unknown"


def check_builds(builds, expected):
    """Two different builds, each of the commit that was asked for."""
    for name, build, wanted in zip(("base", "head"), builds, expected):
        if not re.fullmatch(r"[0-9a-f]{12,40}", wanted):
            raise GateError(f"--{name}-commit needs at least 12 hexadecimal digits")
        if not re.fullmatch(r"[0-9a-f]{40}", commit(build)):
            raise GateError(f"the {name} build records no commit")
        if not commit(build).startswith(wanted):
            raise GateError(f"the {name} build is of {commit(build)}, not {wanted}")
    if commit(builds[0]) == commit(builds[1]) or builds[0]["sha256"] == builds[1]["sha256"]:
        raise GateError("both sides are the same build")


def load_batch(directory):
    path = directory / "batch.json"
    return json.loads(path.read_text()) if path.exists() else None


def check_batches(directories, results, expected):
    infos = [load_batch(directory) for directory in directories]
    for directory, info, rows in zip(directories, infos, results):
        if info is None:
            raise GateError(f"{directory} has no batch.json")
        if info["runs"] != sum(map(len, rows.values())):
            raise GateError(f"{directory} is incomplete")
    if infos[0]["tier"] != infos[1]["tier"]:
        raise GateError("the two sides ran on different tiers")
    check_builds([info["build"] for info in infos], expected)


def check_issues(allowed):
    """An accepted refusal needs an issue that is still open."""
    repository = os.environ.get("GITHUB_REPOSITORY", "tenseleyFlow/shit")
    for issue in sorted(set(allowed.values())):
        result = subprocess.run(
            ["gh", "api", f"repos/{repository}/issues/{issue}", "--jq", "select(.pull_request == null) | .state"],
            stdout=subprocess.PIPE, text=True,
        )
        if result.returncode:
            raise GateError(f"cannot read issue #{issue}")
        if result.stdout.strip() != "open":
            raise GateError(f"#{issue} in the allow file is not an open issue")


def describe_builds(base, head):
    infos = [(name, load_batch(directory)) for name, directory in (("Base", base), ("Head", head))]
    lines = [
        f"{name}: {commit(info['build'])}, {info['tier']}, Linux {info['kernel']}, {info['runs']} runs in "
        f"{info['seconds']:.0f} s, load average {info['load'][0]} to {info['load'][-1]}."
        for name, info in infos if info
    ]
    if len(lines) == 2 and infos[0][1]["build"]["sha256"] == infos[1][1]["build"]["sha256"]:
        lines.append("Warning: both sides ran the same binaries.")
    return [*lines, ""] if lines else []


def describe_repeats(results):
    runs = [sum(result.base.values()) for result in results]
    few = sum(count < REPEATS for count in runs)
    if not few:
        return []
    return [f"Warning: {few} case(s) ran fewer than {REPEATS} times, the least {min(runs)}. "
            "Cases that vary can change verdict by chance.", ""]


def run_both(args, known):
    args.output.mkdir()
    batches = [
        Batch(args.output / name, args.tier, known, bin_dir, args.tools or args.base)
        for name, bin_dir in (("base", args.base), ("head", args.head))
    ]
    try:
        for run in range(1, args.repeat + 1):
            for case in SUITES[args.suite](args.tier):
                if args.config and case.config not in args.config:
                    continue
                if args.profile and case.profile not in args.profile:
                    continue
                for batch in batches:
                    batch.run(case, run)
    finally:
        for batch in batches:
            batch.close()
    return [batch.output for batch in batches]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("base", type=Path)
    parser.add_argument("head", type=Path)
    parser.add_argument("--allow", type=Path, help="accepted changes, keyed by issue number")
    parser.add_argument("--known-failures", type=Path, default=HERE / "known-failures.json")
    parser.add_argument("--tolerance", type=float, default=0.2, help="share of the runs, default 0.2")
    parser.add_argument("--gate", action="store_true", help="also check builds, result sets and issues")
    parser.add_argument("--base-commit", default="", help="commit the base must be, for --gate")
    parser.add_argument("--head-commit", default="", help="commit the head must be, for --gate")
    running = parser.add_argument_group("running two builds")
    running.add_argument("--run", action="store_true")
    running.add_argument("--tier", choices=TIERS)
    running.add_argument("--output", type=Path)
    running.add_argument("--suite", choices=SUITES, default="sequences")
    running.add_argument("--profile", action="append")
    running.add_argument("--config", action="append", choices=("hook", "preload", "static"))
    running.add_argument("--repeat", type=int, default=REPEATS)
    running.add_argument("--tools", type=Path, help="mutator and shit-tree for both builds, default BASE")
    args = parser.parse_args()
    if bool(args.base_commit or args.head_commit) != args.gate:
        parser.error("--gate needs --base-commit and --head-commit, and they need --gate")
    if args.run != bool(args.tier and args.output):
        parser.error("--run needs --tier and --output, and they need --run")
    if not 0 <= args.tolerance < 1 or args.repeat < 1:
        parser.error("--tolerance must be in [0, 1) and --repeat at least 1")
    known = load_known(args.known_failures)
    allowed = load_allowed(args.allow) if args.allow else {}
    expected = args.base_commit, args.head_commit
    if args.gate:
        check_issues(allowed)
        if args.run:
            check_builds([build_identity(path) for path in (args.base, args.head)], expected)
    directories = run_both(args, known) if args.run else (args.base, args.head)
    rows = [load_results(directory) for directory in directories]
    if args.gate:
        check_batches(directories, rows, expected)

    results = compare(*rows, known, allowed, args.tolerance)
    lines = describe_builds(*directories) + describe_repeats(results) + report(results, allowed, args.tolerance)
    print("\n".join(lines))
    if args.run:
        (args.output / "compare.md").write_text("\n".join(lines) + "\n")
    return 1 if any(result.problems for result in results) or compare_total(results, args.tolerance) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GateError as error:
        print(f"Gate: {error}", file=sys.stderr)
        sys.exit(2)
