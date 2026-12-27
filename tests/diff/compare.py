#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Compare two builds case by case and fail where the head is worse.

    compare.py BASE HEAD
        two result directories written by scoreboard.py
    compare.py --run --tier TIER --output DIR BASE HEAD
        two directories of binaries; runs both, alternating, then compares

A new kind of result fails at once:
  - a wrong result whose fingerprint no base run shows,
  - any other result of a case that was exact (or differed only by directory
    mtimes) in every base run. --allow can accept a clean refusal here.

Some cases go wrong in a share of the runs of any build. When the head has more
silent, more partly applied or more unchanged runs of a kind the base also
shows, the case is flagged and decided by repeats: 30 runs of each build, and
100 more if the head's count is still higher with p < 0.05 in Fisher's one-sided
exact test. It fails if that holds for the 100 runs too. Every stage stands on
its own runs. Only --run can repeat cases; --first continues from two finished
result directories.

Status: 0 not worse, 1 worse, 2 --gate or --first refuses the results,
3 not decided, as flagged cases need repeats.

--gate is for a decision about a change. It also requires two different builds
of the commits named, complete result sets of one tier, and open issues in the
allow file.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
from math import comb
import os
from pathlib import Path
import re
import subprocess
import sys

from scoreboard import (
    CASE_IDS, HERE, OUTCOMES, SUITES, TIERS, WRONG_KINDS, Batch, build_identity, load_known, one_line,
    wrong_kind,
)


RIGHT = ("exact", "dir-mtime")
SPECIAL = ("error", "unsupported")
STAGES = (10, 30, 100)
LEVEL = 0.05
WORSE, REFUSED, UNDECIDED = 1, 2, 3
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


def reaches_further(rows, others):
    """Whether more of these runs end at or past some distance."""
    counts, other = (distances(side, "silent", "partial") for side in (rows, others))
    def at_least(found, limit):
        return sum(count for value, count in found.items() if value >= limit)
    return any(at_least(counts, limit) > at_least(other, limit) for limit in counts)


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
        worse, better = reaches_further(self.head, self.base), reaches_further(self.base, self.head)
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


def fisher(base, head, runs):
    """One-sided p: the chance that at least this many of the bad runs fall on
    the head if both builds are equally likely to have them."""
    bad = base + head
    return sum(comb(runs, k) * comb(runs, bad - k) for k in range(head, min(runs, bad) + 1)) / comb(2 * runs, bad)


@dataclass
class Rate:
    """A result that both builds show, more often on the head."""
    name: str
    base: int
    head: int
    runs: int

    @property
    def p(self):
        return fisher(self.base, self.head, self.runs)

    def __str__(self):
        return f"{self.name} {self.base} and {self.head} of {self.runs}, p {self.p:.2g}"


@dataclass
class Stage:
    """What one stage says about one case."""
    base: Counter
    head: Counter
    problems: list = field(default_factory=list)
    accepted: str = ""
    tally: dict = field(default_factory=dict)
    wrong: WrongDifference | None = None
    kinds: frozenset = frozenset()

    @property
    def higher(self):
        return [rate for rate in self.tally.values() if rate.head > rate.base]


@dataclass
class CaseResult:
    case: str
    stages: list

    @property
    def problems(self):
        """Why the case fails, in the words of the stage that decided it."""
        last = self.stages[-1]
        if last.problems or len(self.stages) < len(STAGES):
            return last.problems
        return [f"more often on the head: {rate}" for rate in self.significant]

    @property
    def significant(self):
        return [rate for rate in self.stages[-1].higher if rate.p < LEVEL]

    @property
    def undecided(self):
        """The first stage flags any higher count, a later one needs p."""
        if self.stages[-1].problems or len(self.stages) == len(STAGES):
            return False
        return bool(self.stages[-1].higher if len(self.stages) == 1 else self.significant)

    @property
    def decided(self):
        return "open" if self.undecided else f"stage {len(self.stages)}"

    def flagged_rates(self):
        """Every count that was higher on the head in some stage, in all stages."""
        names = dict.fromkeys(rate.name for stage in self.stages for rate in stage.higher)
        for name in names:
            cells = []
            for stage in self.stages:
                rate = stage.tally.get(name)
                cells.append(f"{rate.base} and {rate.head} of {rate.runs}, p {rate.p:.2g}" if rate else "not seen")
            yield [name, *cells, *["not run"] * (len(STAGES) - len(cells))]

    @property
    def verdict(self):
        if self.problems:
            return "WORSE: " + "; ".join(self.problems)
        if self.undecided:
            return f"flagged: needs {STAGES[len(self.stages)]} runs of each build"
        if self.stages[0].accepted:
            return "accepted: " + self.stages[0].accepted
        return "not worse in repeats" if len(self.stages) > 1 else ""


def fingerprint_counts(rows):
    return Counter((outcome_class(row), row["signature"]) for row in rows if row["outcome"] == "wrong")


def tally(base, head, runs):
    """Counts by fingerprint, and by class over all fingerprints, as a loss can
    be spread over many of them."""
    pairs = {}
    for side, counts in enumerate((base, head)):
        for (kind, signature), count in counts.items():
            for name in (f"{kind} {signature[:12]}", f"{kind}, all"):
                pairs.setdefault(name, [0, 0])[side] += count
    return {name: Rate(name, *pair, runs) for name, pair in sorted(pairs.items())}


def judge_stage(case, base_rows, head_rows, allowed, earlier=()):
    base, head = (Counter(map(outcome_class, rows)) for rows in (base_rows, head_rows))
    stage = Stage(base, head)
    if len(base_rows) != len(head_rows):
        stage.problems.append(f"{len(base_rows)} base and {len(head_rows)} head runs")
        return stage
    if base["error"] or head["error"] or base["unsupported"] != head["unsupported"]:
        stage.problems += [
            f"{special} in {base[special]} base and {head[special]} head runs"
            for special in SPECIAL if base[special] or head[special]
        ]
        return stage
    base_rows, head_rows = (
        [row for row in rows if row["outcome"] != "unsupported"] for rows in (base_rows, head_rows)
    )
    runs = len(base_rows)
    before, after = map(fingerprint_counts, (base_rows, head_rows))
    stage.kinds = frozenset(after)

    # A flagged case had a wrong base run, so later stages cannot find that the
    # base always restores it.
    lost = runs - sum(head[name] for name in RIGHT)
    if not earlier and runs and sum(base[name] for name in RIGHT) == runs and lost:
        message = f"exact in every base run, not in {lost} head run(s)"
        if after:
            stage.problems.append(message)
        elif case in allowed:
            stage.accepted = f"{message}, refused, #{allowed[case]}"
        else:
            stage.problems.append(message + ", refused")
    seen = frozenset(before).union(*(result.kinds for result in earlier))
    stage.problems += [
        f"{kind} result {signature[:12]} in {after[kind, signature]} head run(s) and no base run"
        for kind, signature in sorted(stage.kinds - seen)
    ]
    stage.tally = tally(before, after, runs)
    stage.wrong = compare_wrong(*(
        [row for row in rows if row["outcome"] == "wrong"] for rows in (base_rows, head_rows)
    ))
    return stage


def compare(base, head, allowed):
    if not base and not head:
        raise ValueError("no results to compare")
    return [
        CaseResult(case, [judge_stage(case, base.get(case, []), head.get(case, []), allowed)])
        for case in dict.fromkeys([*base, *head])
    ]


def add_stage(results, base, head):
    """Judges the repeats of the cases that were not decided."""
    for result in results:
        if result.undecided:
            rows = [side.get(result.case, []) for side in (base, head)]
            result.stages.append(judge_stage(result.case, *rows, {}, result.stages))


def show_counts(counts):
    shown = "/".join(str(counts[name]) for name in COUNTS)
    other = [f"{counts[name]} {name}" for name in ("unchanged", "unsupported", "error") if counts[name]]
    return " + ".join([shown, *other])


def report(results, allowed):
    first = [r.stages[0] for r in results]
    changed = [r for r in results if r.stages[0].base != r.stages[0].head or r.verdict]
    base_total, head_total = (sum((getattr(stage, side) for stage in first), Counter()) for side in ("base", "head"))
    lines = [
        f"Counts are {' / '.join(COUNTS)}, of the stage that decided. Partial: non-zero exit after changing "
        "the tree. Silent: exit 0 with a wrong tree.", "",
        "| Case | Base | Head | Decided | Verdict |", "| --- | ---: | ---: | --- | --- |",
        *(f"| `{r.case}` | {show_counts(r.stages[-1].base)} | {show_counts(r.stages[-1].head)} "
          f"| {r.decided} | {r.verdict} |" for r in changed),
        f"| All {len(results)} cases, stage 1 | {show_counts(base_total)} | {show_counts(head_total)} | | |",
    ]
    rates = [(r.case, row) for r in results for row in r.flagged_rates()]
    if rates:
        sizes = " | ".join(f"Stage {number}" for number in range(1, len(STAGES) + 1))
        lines += [
            "", f"Results with a higher count on the head, base and head, with Fisher's one-sided p. Stage 1 flags "
            f"any higher count. A case goes on from stage 2, and fails in stage {len(STAGES)}, with p < {LEVEL}.", "",
            f"| Case | Result | {sizes} |", "| --- |" + " --- |" * (len(STAGES) + 1),
            *(f"| `{case}` | {' | '.join(row)} |" for case, row in rates),
        ]
    inside = [r for r in results if r.stages[0].wrong]
    if inside:
        lines += [
            "", "Wrong on both builds, with other damage or in other numbers, in stage 1. "
            "The entries are those of the worst run of each build. "
            "A distance is missing entries / wrong entries / wrong fields.", "",
            "| Case | Further from the original | Wrong only in head | Wrong only in base "
            "| Base runs by distance | Head runs by distance |",
            "| --- | --- | --- | --- | --- | --- |",
            *(f"| `{r.case}` | {' | '.join(r.stages[0].wrong.describe())} |" for r in inside),
        ]
    unused = sorted(r.case for r in results if r.case in allowed and not r.stages[0].accepted)
    if unused:
        lines += ["", "Allowed but not seen in this run: " + ", ".join(f"`{case}`" for case in unused)]
    undecided = [r.case for r in results if r.undecided]
    if undecided:
        lines += ["", "Flagged, needs repeats: " + ", ".join(f"`{case}`" for case in undecided)]
    worse = sum(bool(r.problems) for r in results)
    accepted = sum(bool(r.stages[0].accepted) for r in results)
    return [*lines, "", f"{worse} case(s) worse, {len(undecided)} not decided, {accepted} accepted."]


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


def describe_builds(stage, directories):
    infos = [(name, load_batch(directory)) for name, directory in zip(("base", "head"), directories)]
    lines = [
        f"Stage {stage}, {name}: {commit(info['build'])}, {info['tier']}, Linux {info['kernel']}, {info['runs']} runs in "
        f"{info['seconds']:.0f} s, load average {info['load'][0]} to {info['load'][-1]}."
        for name, info in infos if info
    ]
    if len(lines) == 2 and infos[0][1]["build"]["sha256"] == infos[1][1]["build"]["sha256"]:
        lines.append("Warning: both sides ran the same binaries.")
    return [*lines, ""] if lines else []


def describe_repeats(results):
    runs = [sum(result.stages[0].base.values()) for result in results]
    few = sum(count < STAGES[0] for count in runs)
    if not few:
        return []
    return [f"Warning: {few} case(s) ran fewer than {STAGES[0]} times, the least {min(runs)}. "
            "A result that is rare on both builds can look new.", ""]


def run_stage(args, known, stage, cases, repeat):
    """Alternates the two builds, and goes round all cases in every repeat."""
    output = args.output / f"stage-{stage}"
    output.mkdir(parents=True)
    batches = [
        Batch(output / name, args.tier, known, bin_dir, args.tools or args.base)
        for name, bin_dir in (("base", args.base), ("head", args.head))
    ]
    try:
        for run in range(1, repeat + 1):
            for case in cases:
                for batch in batches:
                    batch.run(case, run)
    finally:
        for batch in batches:
            batch.close()
    return [batch.output for batch in batches]


def check_first(directories, tier, bin_dirs):
    """Stages of other builds must not be mixed."""
    for directory, bin_dir in zip(directories, bin_dirs):
        info = load_batch(directory)
        if info is None or info["tier"] != tier or info["build"]["sha256"] != build_identity(bin_dir)["sha256"]:
            raise GateError(f"{directory} does not hold results of {bin_dir} on {tier}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("base", type=Path)
    parser.add_argument("head", type=Path)
    parser.add_argument("--allow", type=Path, help="accepted changes, keyed by issue number")
    parser.add_argument("--known-failures", type=Path, default=HERE / "known-failures.json")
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
    running.add_argument("--repeat", type=int, default=STAGES[0], help="runs of the first stage, default 10")
    running.add_argument("--first", type=Path, nargs=2, metavar=("BASE_RESULTS", "HEAD_RESULTS"),
                         help="use these results as the first stage")
    running.add_argument("--tools", type=Path, help="mutator and shit-tree for both builds, default BASE")
    args = parser.parse_args()
    if bool(args.base_commit or args.head_commit) != args.gate:
        parser.error("--gate needs --base-commit and --head-commit, and they need --gate")
    if args.run != bool(args.tier and args.output):
        parser.error("--run needs --tier and --output, and they need --run")
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")
    if args.first and not args.run:
        parser.error("--first needs --run")
    known = load_known(args.known_failures)
    allowed = load_allowed(args.allow) if args.allow else {}
    expected = args.base_commit, args.head_commit
    builds = args.base, args.head
    if args.gate:
        check_issues(allowed)
        if args.run:
            check_builds([build_identity(path) for path in builds], expected)

    def load(directories):
        rows = [load_results(directory) for directory in directories]
        if args.gate:
            check_batches(directories, rows, expected)
        return rows

    if args.first:
        check_first(args.first, args.tier, builds)
        directories = args.first
    elif args.run:
        cases = [
            case for case in SUITES[args.suite](args.tier)
            if (not args.config or case.config in args.config)
            and (not args.profile or case.profile in args.profile)
        ]
        directories = run_stage(args, known, 1, cases, args.repeat)
    else:
        directories = builds
    results = compare(*load(directories), allowed)
    header = describe_builds(1, directories)
    if args.run:
        by_id = {case.id: case for case in SUITES["all"](args.tier)}
        for stage, repeat in enumerate(STAGES[1:], 2):
            undecided = [by_id[result.case] for result in results if result.undecided]
            if undecided:
                directories = run_stage(args, known, stage, undecided, repeat)
                add_stage(results, *load(directories))
                header += describe_builds(stage, directories)

    text = "\n".join([*header, *describe_repeats(results), *report(results, allowed)])
    print(text)
    if args.run:
        args.output.mkdir(exist_ok=True)
        (args.output / "compare.md").write_text(text + "\n")
    if any(result.problems for result in results):
        return WORSE
    return UNDECIDED if any(result.undecided for result in results) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GateError as error:
        print(f"Gate: {error}", file=sys.stderr)
        sys.exit(REFUSED)
