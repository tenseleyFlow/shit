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
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import sys

from scoreboard import (
    CASE_IDS, HERE, OUTCOMES, SUITES, TIERS, WRONG_KINDS, Batch, VaryingResult, load_known, one_line,
    wrong_kind,
)


RIGHT = ("exact", "dir-mtime")
SPECIAL = ("error", "unsupported")
COUNTS = ("exact", "dir-mtime", "refused", "partial", "silent")
ALLOWED = ("refused", "further")


def load_allowed(path):
    """Reads {issue: {"note": ..., "refused": [case], "further": [case]}}.

    "refused" accepts exact becoming a refusal, "further" accepts a wrong
    result that moved away from the original tree.
    """
    allowed = {}
    for issue, entry in json.loads(path.read_text()).items():
        if not issue.isdecimal() or int(issue) <= 0 or not isinstance(entry, dict):
            raise ValueError(f"invalid issue {issue!r}")
        kinds = set(entry) - {"note"}
        if not kinds or not kinds <= set(ALLOWED) or not one_line(entry.get("note")):
            raise ValueError(f"invalid entry for #{issue}")
        for kind in kinds:
            if not isinstance(entry[kind], list) or not entry[kind]:
                raise ValueError(f"empty list {kind!r} for #{issue}")
            for case in entry[kind]:
                if case not in CASE_IDS:
                    raise ValueError(f"unknown case {case!r} for #{issue}")
                if (case, kind) in allowed:
                    raise ValueError(f"duplicate entry for {case!r}")
                allowed[case, kind] = int(issue)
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
    accepted: dict = field(default_factory=dict)
    wrong: WrongDifference | None = None
    tolerated: int = 0
    varies: bool = False

    @property
    def verdict(self):
        if self.problems:
            return "WORSE: " + "; ".join(self.problems)
        notes = ["accepted: " + "; ".join(self.accepted.values())] if self.accepted else []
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

    def accept(kind, message):
        issue = allowed.get((case, kind))
        if issue is None:
            result.problems.append(message)
        else:
            result.accepted[kind] = f"{message}, #{issue}"

    lost = runs - sum(head[name] for name in RIGHT)
    if runs and sum(base[name] for name in RIGHT) == runs and lost:
        message = f"exact in every base run, not in {lost} head run(s)"
        if wrong_runs(head):
            result.problems.append(message)
        else:
            accept("refused", message + ", refused")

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
            "", "Wrong on both builds, with other damage or in other numbers. The entries are those of the worst run of each build. "
            "A distance is missing entries / wrong entries / wrong fields.", "",
            "| Case | Further from the original | Wrong only in head | Wrong only in base "
            "| Base runs by distance | Head runs by distance |",
            "| --- | --- | --- | --- | --- | --- |",
            *(f"| `{r.case}` | {' | '.join(r.wrong.describe())} |" for r in inside),
        ]
    used = {(r.case, kind) for r in results for kind in r.accepted}
    cases = {r.case for r in results}
    unused = sorted(case for case, kind in allowed if case in cases and (case, kind) not in used)
    if unused:
        lines += ["", "Allowed but not seen in this run: " + ", ".join(f"`{case}`" for case in unused)]
    worse = sum(bool(r.problems) for r in results)
    accepted = sum(bool(r.accepted) and not r.problems for r in results)
    lines += ["", *(f"WORSE over all cases: {problem}." for problem in total)]
    lines += [f"{worse} case(s) worse, {accepted} accepted. Tolerance for partly applied undos in cases "
              f"known to vary: {tolerance:.0%} of the runs, rounded down."]
    return lines


def describe_builds(base, head):
    lines, hashes = [], []
    for name, directory in (("Base", base), ("Head", head)):
        path = directory / "batch.json"
        if not path.exists():
            continue
        info = json.loads(path.read_text())
        commit = next((line.split()[-1] for line in info["build"]["version"] if line.startswith("commit")), "?")
        hashes.append(info["build"]["sha256"])
        lines.append(
            f"{name}: {commit}, {info['tier']}, Linux {info['kernel']}, {info['runs']} runs in "
            f"{info['seconds']:.0f} s, load average {info['load'][0]} to {info['load'][-1]}."
        )
    if len(hashes) == 2 and hashes[0] == hashes[1]:
        lines.append("Warning: both sides ran the same binaries.")
    return [*lines, ""] if lines else []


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
    running = parser.add_argument_group("running two builds")
    running.add_argument("--run", action="store_true")
    running.add_argument("--tier", choices=TIERS)
    running.add_argument("--output", type=Path)
    running.add_argument("--suite", choices=SUITES, default="sequences")
    running.add_argument("--profile", action="append")
    running.add_argument("--config", action="append", choices=("hook", "preload", "static"))
    running.add_argument("--repeat", type=int, default=10)
    running.add_argument("--tools", type=Path, help="mutator and shit-tree for both builds, default BASE")
    args = parser.parse_args()
    if args.run != bool(args.tier and args.output):
        parser.error("--run needs --tier and --output, and they need --run")
    if not 0 <= args.tolerance < 1 or args.repeat < 1:
        parser.error("--tolerance must be in [0, 1) and --repeat at least 1")
    known = load_known(args.known_failures)
    allowed = load_allowed(args.allow) if args.allow else {}
    base, head = run_both(args, known) if args.run else (args.base, args.head)

    results = compare(load_results(base), load_results(head), known, allowed, args.tolerance)
    lines = describe_builds(base, head) + report(results, allowed, args.tolerance)
    print("\n".join(lines))
    if args.run:
        (args.output / "compare.md").write_text("\n".join(lines) + "\n")
    return 1 if any(result.problems for result in results) or compare_total(results, args.tolerance) else 0


if __name__ == "__main__":
    sys.exit(main())
