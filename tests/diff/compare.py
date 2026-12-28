#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Compare two builds case by case and fail where the head is worse.

    compare.py BASE HEAD
        two result directories written by scoreboard.py
    compare.py --run --tier TIER --output DIR BASE HEAD
        two directories of binaries; runs both, alternating, then compares

What the base does is known from its runs in this comparison, of any stage, and
from two files of the base commit: --base-catalog, its known-failures.json, and
--base-runs, its trunk-runs.json. Never pass those of the head: a change
could then list its own results or take a case out of a suite. The head fails at once with
  - a class of wrong result (silent, partly applied, or failed without a change)
    that neither shows for the case,
  - a wrong result with an unknown fingerprint in a closed case: one with 100
    saved trunk runs or more, and a chance of a result not seen in them of 0.2%
    per run or less,
  - a refusal, in any stage, of a case that every base run so far restored.
    --allow can accept it.

Some cases go wrong in a share of the runs of any build. When the head has more
runs of a known result, or of a class, the case is flagged and decided by
repeats: 30 runs of each build, and 100 more if the head's count is still higher
with p < 0.05 in Fisher's one-sided exact test. It fails if that holds for the
100 runs too. Counts of different stages are not added up. Repeats that were
unsupported decide nothing, so the case stays undecided. Only --run can repeat
cases; --first continues from two finished result directories, which have to hold
the cases that --suite, --config and --profile select.

Any other case is open. An unknown fingerprint in it is flagged too, decided on
the count of its class, and listed until --read names it.

Status: 0 not worse, 1 worse, 2 the input is refused,
3 not decided, as flagged cases need repeats or results need to be read. With
--gate also 3 if a case was unsupported in the first stage: it was not compared.

--gate is for a decision about a change. It also requires two different builds
of the commits named, complete result sets of one tier, both files of the base
commit, and open issues in the allow and read files. For two finished
directories it needs --suite and --config, and they have to hold those cases.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
from math import comb
import os
from pathlib import Path
import re
import subprocess
import sys

from scoreboard import (
    CASE_IDS, OUTCOMES, SUITES, TIERS, WRONG_KINDS, Batch, VaryingResult, are_fingerprints, build_identity,
    load_known, load_runs, one_line, suite_cases, unstable_cases, wrong_kind,
)


RIGHT = ("exact", "dir-mtime")
SPECIAL = ("error", "unsupported")
STAGES = (10, 30, 100)
LEVEL = 0.05
# What the saved runs of trunk have to show before an unlisted result can fail:
# 0.2% per run is 2% over the ten head runs of stage 1.
CLOSED_RUNS, CLOSED_CHANCE = 100, 0.002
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


def load_read(path):
    """Reads {issue or decision: {"note": ..., "fingerprints": {case: [...]}}}
    into {(case, fingerprint): issue or decision}."""
    read = {}
    for reference, entry in json.loads(path.read_text()).items():
        if not re.fullmatch(r"(D-)?[1-9][0-9]*", reference) or not isinstance(entry, dict):
            raise ValueError(f"invalid issue or decision {reference!r}")
        if set(entry) != {"note", "fingerprints"} or not one_line(entry["note"]):
            raise ValueError(f"{reference} needs a one-line note and the fingerprints, and nothing else")
        if not isinstance(entry["fingerprints"], dict) or not entry["fingerprints"]:
            raise ValueError(f"no fingerprints for {reference}")
        for case, fingerprints in entry["fingerprints"].items():
            if case not in CASE_IDS or not are_fingerprints(fingerprints):
                raise ValueError(f"invalid fingerprints of {case!r} for {reference}")
            for fingerprint in fingerprints:
                if (case, fingerprint) in read:
                    raise ValueError(f"duplicate fingerprint of {case!r}")
                read[case, fingerprint] = reference
    return read


@dataclass(frozen=True)
class Record:
    """What is on file: about the base, and about accepted or read results."""
    rules: dict = field(default_factory=dict)
    runs: dict = field(default_factory=dict)
    allowed: dict = field(default_factory=dict)
    read: dict = field(default_factory=dict)

    def lists(self, case, fingerprint):
        rule = self.rules.get(case)
        listed = rule.fingerprints if isinstance(rule, VaryingResult) else rule if isinstance(rule, dict) else ()
        return fingerprint in listed

    def closed(self, case):
        """Whether the saved runs are enough to say that they show every result."""
        found = self.runs.get(case)
        return bool(found) and found["runs"] >= CLOSED_RUNS and found["once"] / found["runs"] <= CLOSED_CHANCE

    def classes(self, case):
        """Only some rules name the class; a fingerprint implies it."""
        rule = self.rules.get(case)
        return rule.outcomes & set(WRONG_KINDS) if isinstance(rule, VaryingResult) else frozenset()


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


def show_value(field, value):
    if field == "mode" and isinstance(value, int):
        return f"{value:04o}"
    text = value if isinstance(value, str) else json.dumps(value)
    return text if len(text) <= 24 else text[:12] + "…"


def flatten(observed):
    """One entry per path and field that is not as it was before the command."""
    entries = {("", "undo status"): str(observed["undo_status"])}
    for change in observed["before_to_after"]:
        for name in change["fields"]:
            entries[show_path(change["path"]), name] = "yes"
        for name, value in (change["values"] or {}).items():
            entries[show_path(change["path"]), name] = show_value(name, value)
    return entries


def differences(observed, other):
    mine, theirs = flatten(observed), flatten(other)
    return [
        f"{f'`{path}` ' if path else ''}{name}: {mine.get((path, name), 'no')}, not {theirs.get((path, name), 'no')}"
        for path, name in sorted({*mine, *theirs}) if mine.get((path, name)) != theirs.get((path, name))
    ]


def describe_nearest(observed, known, shown=6):
    """How a result differs from the most similar known one. The catalog has
    only fingerprints, so that has to be one that ran in this comparison."""
    if not known:
        return "no known result of this case in these runs"
    signature, found = min(
        ((name, differences(observed, other)) for name, other in sorted(known.items())), key=lambda pair: len(pair[1]),
    )
    more = f"; {len(found) - shown} more" if len(found) > shown else ""
    return f"from {signature[:12]}: {'; '.join(found[:shown]) or 'only what the undo itself changed'}{more}"


def fisher(base, head, runs):
    """One-sided p: the chance that at least this many of the bad runs fall on
    the head if both builds are equally likely to have them."""
    bad = base + head
    return sum(comb(runs, k) * comb(runs, bad - k) for k in range(head, min(runs, bad) + 1)) / comb(2 * runs, bad)


@dataclass
class Rate:
    """How often each build shows a result, or a class if it has no signature."""
    kind: str
    signature: str | None
    base: int
    head: int
    runs: int

    @property
    def name(self):
        return f"{self.kind} {self.signature[:12]}" if self.signature else f"{self.kind}, all"

    @property
    def p(self):
        return fisher(self.base, self.head, self.runs)

    def __str__(self):
        return f"{self.name} {self.base} and {self.head} of {self.runs}, p {self.p:#.4g}"


@dataclass
class Stage:
    """The runs of one stage for one case."""
    base: Counter
    head: Counter
    rates: dict = field(default_factory=dict)
    wrong: WrongDifference | None = None


class CaseResult:
    """Collects the stages of one case. A result is known once any stage or the
    record shows it for the base; how often it came up is judged per stage."""

    def __init__(self, case, record, base_rows, head_rows):
        self.case, self.record = case, record
        self.stages, self.failures, self.accepted = [], [], ""
        self.short = None  # supported runs of a repeat that had too few
        self.always_restored, self.refused = True, 0  # the base runs so far, and the head runs
        self.shown = set()  # by the base runs
        self.found = {}  # on the head: {(kind, signature): runs}
        self.observed = {}
        self.add(base_rows, head_rows)

    def add(self, base_rows, head_rows):
        base, head = (Counter(map(outcome_class, rows)) for rows in (base_rows, head_rows))
        stage = Stage(base, head)
        self.stages.append(stage)
        if len(base_rows) != len(head_rows):
            self.failures.append(f"{len(base_rows)} base and {len(head_rows)} head runs")
            return
        if base["error"] or head["error"] or base["unsupported"] != head["unsupported"]:
            self.failures += [
                f"{special} in {base[special]} base and {head[special]} head runs"
                for special in SPECIAL if base[special] or head[special]
            ]
            return
        runs = len(base_rows) - base["unsupported"]
        if len(self.stages) > 1 and runs < STAGES[len(self.stages) - 1]:
            self.short = runs
        wrong = [[row for row in rows if row["outcome"] == "wrong"] for rows in (base_rows, head_rows)]
        before, after = (Counter((outcome_class(row), row["signature"]) for row in rows) for rows in wrong)
        self.shown |= set(before)
        for key, count in after.items():
            self.found[key] = self.found.get(key, 0) + count
        self.observed.update((row["signature"], row["observed"]) for rows in wrong for row in rows)

        self.always_restored &= runs == sum(base[name] for name in RIGHT)
        self.refused += head["refused"]
        if head["refused"] and self.always_restored:
            message = f"restored in every base run, refused in {self.refused} head run(s)"
            if self.case in self.record.allowed:
                self.accepted = f"{message}, #{self.record.allowed[self.case]}"
            else:
                self.failures.append(message)
        classes = self.known_classes()
        for kind, signature in sorted(after):
            seen = f"{kind} result {signature[:12]} in {after[kind, signature]} head run(s)"
            if kind not in classes:
                self.failures.append(f"new class: {seen}, and no {kind} result is known for the base")
            elif not self.known(kind, signature) and self.record.closed(self.case):
                self.failures.append(f"new result: {seen}, not known for the base, and the case is closed")
        stage.rates = rates(before, after, runs)
        stage.wrong = compare_wrong(*wrong)

    def known(self, kind, signature):
        return (kind, signature) in self.shown or self.record.lists(self.case, signature)

    def known_classes(self):
        return self.record.classes(self.case) | {kind for kind, _ in self.shown} | {
            kind for kind, signature in self.found if self.record.lists(self.case, signature)
        }

    @property
    def unlisted(self):
        """Unknown results that repeats and a reader decide on."""
        if self.record.closed(self.case):
            return []
        return [key for key in sorted(self.found) if not self.known(*key) and key[0] in self.known_classes()]

    @property
    def unread(self):
        return [key for key in self.unlisted if (self.case, key[1]) not in self.record.read]

    def nearest(self, signature):
        shown = {other for _, other in self.shown}
        return describe_nearest(self.observed[signature], {
            other: observed for other, observed in self.observed.items()
            if other != signature and (other in shown or self.record.lists(self.case, other))
        })

    def higher(self, stage):
        """An unlisted result counts with its class only."""
        unlisted = self.unlisted
        return [
            rate for rate in stage.rates.values()
            if rate.head > rate.base and (rate.kind, rate.signature) not in unlisted
        ]

    @property
    def significant(self):
        return [rate for rate in self.higher(self.stages[-1]) if rate.p < LEVEL]

    @property
    def problems(self):
        if self.failures or len(self.stages) < len(STAGES):
            return self.failures
        return [f"more often on the head: {rate}" for rate in self.significant]

    @property
    def undecided(self):
        """The first stage flags any higher count, a later one needs p. Only
        supported repeats can clear a case."""
        if self.problems:
            return False
        if self.short is not None:
            return True
        if len(self.stages) == len(STAGES):
            return False
        return bool(self.significant if len(self.stages) > 1 else self.higher(self.stages[0]) or self.unlisted)

    @property
    def not_compared(self):
        """The first stage had runs that were unsupported on both sides."""
        return not self.failures and self.stages[0].base["unsupported"] > 0

    def show_unsupported(self):
        return f"{self.stages[0].base['unsupported']} of {sum(self.stages[0].base.values())}"

    @property
    def needs_repeats(self):
        return self.undecided and self.short is None

    @property
    def decided(self):
        waits = self.undecided or self.not_compared or self.unread
        return "not yet" if waits and not self.problems else f"stage {len(self.stages)}"

    def flagged_rates(self):
        """Every count that was higher on the head in some stage, in all stages."""
        for key in dict.fromkeys(key for stage in self.stages for key, rate in stage.rates.items()
                                 if rate.head > rate.base):
            cells = []
            for stage in self.stages:
                rate = stage.rates.get(key)
                cells.append(f"{rate.base} and {rate.head} of {rate.runs}, p {rate.p:#.4g}" if rate else "not seen")
            yield [Rate(*key, 0, 0, 0).name, *cells, *["not run"] * (len(STAGES) - len(cells))]

    @property
    def verdict(self):
        if self.problems:
            return "WORSE: " + "; ".join(self.problems)
        if self.short is not None:
            return f"flagged: only {self.short} of {STAGES[len(self.stages) - 1]} repeats were supported"
        if self.undecided:
            return f"flagged: needs {STAGES[len(self.stages)]} runs of each build"
        if self.unread:
            return f"{len(self.unread)} unlisted result(s) to read"
        if self.not_compared:
            return f"not compared: {self.show_unsupported()} runs unsupported on both sides"
        if self.accepted:
            return "accepted: " + self.accepted
        return "not worse in repeats" if len(self.stages) > 1 else ""


def rates(base, head, runs):
    """By fingerprint, and by class over all fingerprints, as a loss can be
    spread over many of them."""
    pairs = {}
    for side, counts in enumerate((base, head)):
        for (kind, signature), count in counts.items():
            for key in ((kind, signature), (kind, None)):
                pairs.setdefault(key, [0, 0])[side] += count
    return {key: Rate(*key, *pairs[key], runs) for key in sorted(pairs, key=lambda key: (key[0], key[1] or "~"))}


def compare(base, head, record):
    if not base and not head:
        raise ValueError("no results to compare")
    return [
        CaseResult(case, record, base.get(case, []), head.get(case, []))
        for case in dict.fromkeys([*base, *head])
    ]


def add_stage(results, base, head):
    """Adds the repeats of the cases that were not decided."""
    for result in results:
        if result.needs_repeats:
            result.add(base.get(result.case, []), head.get(result.case, []))


def show_runs(found):
    return f"{found['runs']}, {found['once']}" if found else "none"


def show_counts(counts):
    shown = "/".join(str(counts[name]) for name in COUNTS)
    other = [f"{counts[name]} {name}" for name in ("unchanged", "unsupported", "error") if counts[name]]
    return " + ".join([shown, *other])


def report(results, record):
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
    for title, found in (
        ("New results of the head, which fail.", [
            (r, key) for r in results for key in sorted(r.found) if not r.known(*key) and key not in r.unlisted
        ]),
        ("Unlisted results in open cases. Each needs a reader, who names it in the --read file.", [
            (r, key) for r in results for key in r.unlisted
        ]),
    ):
        if found:
            lines += [
                "", title, "", "| Case | Trunk runs, seen once | Fingerprint | Head runs "
                "| Difference from the nearest known result | Read |",
                "| --- | ---: | --- | ---: | --- | --- |",
                *(f"| `{r.case}` | {show_runs(record.runs.get(r.case))} | {kind} `{signature}` "
                  f"| {r.found[kind, signature]} | {r.nearest(signature)} "
                  f"| {record.read.get((r.case, signature), 'no') if (kind, signature) in r.unlisted else 'fails'} |"
                  for r, (kind, signature) in found),
            ]
    missed = [r for r in results if r.not_compared]
    if missed:
        lines += [
            "", f"Not compared: {len(missed)} case(s) with runs that were unsupported on both sides in stage 1. "
            "This is not a pass; with --gate the comparison stays undecided.", "",
            "| Case | Unsupported runs of each build |", "| --- | ---: |",
            *(f"| `{r.case}` | {r.show_unsupported()} |" for r in missed),
        ]
    unused = sorted(r.case for r in results if r.case in record.allowed and not r.accepted)
    if unused:
        lines += ["", "Allowed but not seen in this run: " + ", ".join(f"`{case}`" for case in unused)]
    undecided = [r.case for r in results if r.undecided]
    if undecided:
        lines += ["", "Flagged, needs repeats: " + ", ".join(f"`{case}`" for case in undecided)]
    worse = sum(bool(r.problems) for r in results)
    accepted = sum(bool(r.accepted) for r in results)
    unread = sum(len(r.unread) for r in results)
    return [*lines, "", f"{worse} case(s) worse, {len(undecided)} not decided, {unread} result(s) to read, "
            f"{accepted} accepted."]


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


def github(path, query):
    """None when it cannot be read."""
    repository = os.environ.get("GITHUB_REPOSITORY", "tenseleyFlow/shit")
    result = subprocess.run(
        ["gh", "api", f"repos/{repository}/{path}", "--jq", query], stdout=subprocess.PIPE, text=True,
    )
    return None if result.returncode else result.stdout.strip()


def check_issues(record):
    """An accepted or read result needs an issue that is still open."""
    issues = {*record.allowed.values(), *(int(name) for name in record.read.values() if name.isdecimal())}
    for issue in sorted(issues):
        state = github(f"issues/{issue}", "select(.pull_request == null) | .state")
        if state is None:
            raise GateError(f"cannot read issue #{issue}")
        if state != "open":
            raise GateError(f"#{issue} in the allow or read file is not an open issue")


def blob_id(path):
    """The name git gives this content, as `git rev-parse COMMIT:PATH` prints it."""
    data = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def check_base_files(files, build):
    """A change must not bring its own record of what the base does."""
    for name, path in files.items():
        expected = github(f"contents/tests/diff/{name}?ref={commit(build)}", ".sha")
        if not expected:
            raise GateError(f"cannot read {name} of {commit(build)}")
        if expected != blob_id(path):
            raise GateError(f"{path} is not the {name} of the base, {commit(build)}")


def describe_files(files):
    lines = [f"Base {name}: {path}, git blob {blob_id(path)}." for name, path in files.items() if path]
    if not files["known-failures.json"]:
        lines.append("No catalog of the base: only its runs here show what it does.")
    if not files["trunk-runs.json"]:
        lines.append("No run counts of the base: every case is open, so unlisted results go to a reader.")
    return [*lines, ""]


def describe_builds(stage, directories):
    infos = [(name, load_batch(directory)) for name, directory in zip(("base", "head"), directories)]
    lines = [
        f"Stage {stage}, {name}: {commit(info['build'])}, {info['tier']}, Linux {info['kernel']}, "
        f"{info['runs']} runs in {info['seconds']:.0f} s, load average {info['load'][0]} to {info['load'][-1]}."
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


def select(args, tier, record):
    """The cases that the options ask for. The counts of the base decide which
    ones a suite has, so that a change cannot take a case out of it."""
    suite = args.suite or "compare"
    chosen = suite_cases(suite, tier, unstable_cases(record.runs)) if args.base_runs else SUITES[suite](tier)
    return [
        case for case in chosen
        if (not args.config or case.config in args.config)
        and (not args.profile or case.profile in args.profile)
    ]


def check_coverage(directories, results, cases):
    """Finished results must be of the cases asked for, no more and no less."""
    wanted = {case.id for case in cases}
    for directory, rows in zip(directories, results):
        missing, extra = wanted - set(rows), set(rows) - wanted
        if missing or extra:
            raise GateError(
                f"{directory} does not hold the {len(wanted)} selected case(s): {len(missing)} missing, "
                f"{len(extra)} not selected, such as {min(missing or extra)}"
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("base", type=Path)
    parser.add_argument("head", type=Path)
    parser.add_argument("--allow", type=Path, help="accepted changes, keyed by issue number")
    parser.add_argument("--read", type=Path, help="unlisted results that were read, keyed by issue or decision")
    parser.add_argument("--base-catalog", type=Path, help="known-failures.json of the base commit")
    parser.add_argument("--base-runs", type=Path, help="trunk-runs.json of the base commit")
    parser.add_argument("--gate", action="store_true", help="also check builds, result sets, base files and issues")
    parser.add_argument("--base-commit", default="", help="commit the base must be, for --gate")
    parser.add_argument("--head-commit", default="", help="commit the head must be, for --gate")
    running = parser.add_argument_group("running two builds")
    running.add_argument("--run", action="store_true")
    running.add_argument("--tier", choices=TIERS)
    running.add_argument("--output", type=Path)
    running.add_argument("--suite", choices=SUITES, help="default compare")
    running.add_argument("--profile", action="append")
    running.add_argument("--config", action="append", choices=("hook", "preload", "static"))
    running.add_argument("--repeat", type=int, default=STAGES[0], help="runs of the first stage, default 10")
    running.add_argument("--first", type=Path, nargs=2, metavar=("BASE_RESULTS", "HEAD_RESULTS"),
                         help="use these results as the first stage")
    running.add_argument("--tools", type=Path, help="mutator and shit-tree for both builds, default BASE")
    args = parser.parse_args()
    if bool(args.base_commit or args.head_commit) != args.gate:
        parser.error("--gate needs --base-commit and --head-commit, and they need --gate")
    files = {"known-failures.json": args.base_catalog, "trunk-runs.json": args.base_runs}
    if args.gate and not all(files.values()):
        parser.error("--gate needs --base-catalog and --base-runs, from the base commit")
    if args.gate and not args.run and not (args.suite and args.config):
        parser.error("--gate needs --suite and --config to check finished directories against")
    if args.run != bool(args.tier and args.output):
        parser.error("--run needs --tier and --output, and they need --run")
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")
    if args.first and not args.run:
        parser.error("--first needs --run")
    record = Record(
        load_known(args.base_catalog) if args.base_catalog else {},
        load_runs(args.base_runs) if args.base_runs else {},
        load_allowed(args.allow) if args.allow else {},
        load_read(args.read) if args.read else {},
    )
    expected = args.base_commit, args.head_commit
    builds = args.base, args.head
    if args.gate:
        identities = [build_identity(path) for path in builds] if args.run else [
            (load_batch(path) or {}).get("build") for path in builds
        ]
        if not all(identities):
            raise GateError("a result directory has no batch.json")
        check_builds(identities, expected)
        check_base_files(files, identities[0])
        check_issues(record)

    def load(directories):
        rows = [load_results(directory) for directory in directories]
        if args.gate:
            check_batches(directories, rows, expected)
        return rows

    if args.first:
        check_first(args.first, args.tier, builds)
        directories = args.first
    elif args.run:
        directories = run_stage(args, record.rules, 1, select(args, args.tier, record), args.repeat)
    else:
        directories = builds
    rows = load(directories)
    if args.first or (not args.run and (args.suite or args.config or args.profile)):
        tier = args.tier or next((case.split("/")[0] for side in rows for case in side), TIERS[0])
        check_coverage(directories, rows, select(args, tier, record))
    results = compare(*rows, record)
    header = describe_files(files) + describe_builds(1, directories)
    if args.run:
        by_id = {case.id: case for case in SUITES["all"](args.tier)}
        for stage, repeat in enumerate(STAGES[1:], 2):
            repeated = [by_id[result.case] for result in results if result.needs_repeats]
            if repeated:
                directories = run_stage(args, record.rules, stage, repeated, repeat)
                add_stage(results, *load(directories))
                header += describe_builds(stage, directories)

    text = "\n".join([*header, *describe_repeats(results), *report(results, record)])
    print(text)
    if args.run:
        args.output.mkdir(exist_ok=True)
        (args.output / "compare.md").write_text(text + "\n")
    if any(result.problems for result in results):
        return WORSE
    waiting = any(r.undecided or r.unread or (args.gate and r.not_compared) for r in results)
    return UNDECIDED if waiting else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (GateError, ValueError) as error:
        print(f"Refused: {error}", file=sys.stderr)
        sys.exit(REFUSED)
