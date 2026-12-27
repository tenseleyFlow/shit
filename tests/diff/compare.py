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
  - a case has more wrong runs than on the base, or more that exit 0,
  - a case is wrong on both builds with different damage, and the head leaves
    the tree further from the original.
Cases that known-failures.json lists as varying between runs of one build may
exceed the base by --tolerance, a share of the runs. Everything else gets none.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import sys

from scoreboard import (
    CASE_IDS, HERE, SUITES, TIERS, Batch, OutcomeResult, VaryingResult, load_known, one_line,
)


RIGHT = ("exact", "dir-mtime")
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
        return row["outcome"]
    if "kind" in row:
        return row["kind"]
    observed = row["observed"]
    if observed["undo_status"] == 0:
        return "silent"
    return "partial" if observed["post_to_after"] else "unchanged"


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


@dataclass
class WrongDifference:
    """A case wrong on both builds where the head shows damage the base never did."""
    further: str
    base: dict
    head: dict
    base_partial: bool
    head_partial: bool
    runs: int

    def describe(self):
        report = {True: "non-zero, partly applied", False: "0 or tree unchanged"}
        return (
            show_entries(self.head, self.base), show_entries(self.base, self.head),
            f"{distance(self.base)[0]} / {distance(self.head)[0]}",
            f"{report[self.base_partial]} / {report[self.head_partial]}",
        )


def compare_wrong(base, head):
    """Compares the worst damage of each build. Runs with the same signature
    are the same result: the gate already leaves varying values out of it."""
    seen = {row["signature"] for row in base}
    new = [row for row in head if row["signature"] not in seen]
    if not new:
        return None
    base_row, head_row = (
        max(rows, key=lambda row: distance(damaged_entries(row))) for rows in (base, new)
    )
    base_entries, head_entries = damaged_entries(base_row), damaged_entries(head_row)
    limit, found = distance(base_entries), distance(head_entries)
    return WrongDifference(
        further="head" if found > limit else "base" if found < limit else "neither",
        base=base_entries, head=head_entries,
        base_partial=outcome_class(base_row) == "partial",
        head_partial=outcome_class(head_row) == "partial",
        runs=sum(distance(damaged_entries(row)) > limit for row in new),
    )


@dataclass
class CaseResult:
    case: str
    base: Counter
    head: Counter
    problems: list = field(default_factory=list)
    accepted: dict = field(default_factory=dict)
    wrong: WrongDifference | None = None

    @property
    def verdict(self):
        if self.problems:
            return "WORSE: " + "; ".join(self.problems)
        if self.accepted:
            return "accepted: " + "; ".join(self.accepted.values())
        return ""


def wrong_runs(counts):
    return counts["silent"] + counts["partial"] + counts["unchanged"]


def compare_case(case, base_rows, head_rows, known, allowed, tolerance):
    base, head = (Counter(map(outcome_class, rows)) for rows in (base_rows, head_rows))
    result = CaseResult(case, base, head)
    runs = len(base_rows)
    if runs != len(head_rows):
        result.problems.append(f"{runs} base and {len(head_rows)} head runs")
        return result
    for special in ("error", "unsupported"):
        if base[special] or head[special]:
            if special == "error" or base != head:
                result.problems.append(f"{special} in {base[special]} base and {head[special]} head runs")
            return result

    varies = isinstance(known.get(case), (OutcomeResult, VaryingResult))
    margin = math.ceil(tolerance * runs) if varies else 0

    def accept(kind, message):
        issue = allowed.get((case, kind))
        if issue is None:
            result.problems.append(message)
        else:
            result.accepted[kind] = f"{message}, #{issue}"

    lost = runs - sum(head[name] for name in RIGHT)
    if sum(base[name] for name in RIGHT) == runs and lost:
        message = f"exact in every base run, not in {lost} head run(s)"
        if wrong_runs(head):
            result.problems.append(message)
        else:
            accept("refused", message + ", refused")
    for name, count in (("wrong", wrong_runs), ("exit 0 with a wrong tree", lambda c: c["silent"])):
        before, after = count(base), count(head)
        if after > before + margin:
            allowance = f" (tolerance {margin})" if margin else ""
            result.problems.append(f"{name} in {before} base and {after} head runs{allowance}")

    base_wrong, head_wrong = (
        [row for row in rows if row["outcome"] == "wrong"] for rows in (base_rows, head_rows)
    )
    if base_wrong and head_wrong:
        result.wrong = compare_wrong(base_wrong, head_wrong)
        if result.wrong and result.wrong.runs > margin:
            accept("further", f"further from the original tree in {result.wrong.runs} head run(s)")
    return result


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
    changed = [r for r in results if r.base != r.head or r.problems or r.accepted]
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
            "", "Wrong on both builds with different damage. Each row compares the worst run of each build.", "",
            "| Case | Further from the original | Wrong only in head | Wrong only in base "
            "| Missing, base / head | Exit, base / head |",
            "| --- | --- | --- | --- | ---: | --- |",
            *(f"| `{r.case}` | {r.wrong.further} | {' | '.join(r.wrong.describe())} |" for r in inside),
        ]
    used = {(r.case, kind) for r in results for kind in r.accepted}
    cases = {r.case for r in results}
    unused = sorted(case for case, kind in allowed if case in cases and (case, kind) not in used)
    if unused:
        lines += ["", "Allowed but not seen in this run: " + ", ".join(f"`{case}`" for case in unused)]
    worse = sum(bool(r.problems) for r in results)
    accepted = sum(bool(r.accepted) and not r.problems for r in results)
    lines += ["", f"{worse} case(s) worse, {accepted} accepted. "
              f"Tolerance for cases known to vary: {tolerance:.0%} of the runs."]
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
    return 1 if any(result.problems for result in results) else 0


if __name__ == "__main__":
    sys.exit(main())
