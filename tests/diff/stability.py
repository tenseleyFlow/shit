#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Estimate how often each case would give a result the catalog does not list.

    stability.py [--write trunk-runs.json] RESULTS...

RESULTS are directories written by scoreboard.py for one build. The estimate is
the share of a case's runs whose result was seen in no other run (Good-Turing):
a case that still showed something new in 2 of 31 runs will do so again in
about 6% of the next ones. Results that the gate does not tell apart count as
one. --write puts the counts of every gated case into trunk-runs.json. The CI
set leaves out the cases above 2%, and the comparison of two builds decides from
the counts whether an unlisted result fails or goes to a reader.
"""

import argparse
from collections import Counter
import json
from math import prod
from pathlib import Path
import sys

from scoreboard import (
    CI_LIMIT, GATED_TIERS, HERE, SUITES, UNSTABLE, OutcomeResult, VaryingResult, in_ci_shape, load_known,
    load_runs, unstable_cases, wrong_kind,
)


def gate_view(row, rule):
    """The result as far as the gate tells it from others."""
    if row["outcome"] == "wrong":
        kind = row["kind"] if "kind" in row else wrong_kind(row["observed"])
        return "wrong" if isinstance(rule, OutcomeResult) else (kind, row["signature"])
    return row["outcome"] if isinstance(rule, VaryingResult) else "not wrong"


def is_listed(view, rule):
    if isinstance(rule, OutcomeResult):
        return view == "wrong"
    if isinstance(rule, VaryingResult):
        kind, signature = view if isinstance(view, tuple) else (view, None)
        return kind in rule.outcomes and (signature is None or signature in rule.fingerprints)
    return view == "not wrong" if rule is None else isinstance(view, tuple) and view[1] in rule


class Estimate:
    def __init__(self, case, rows, rule):
        views = Counter(gate_view(row, rule) for row in rows)
        self.case = case
        self.runs = len(rows)
        self.results = len(views)
        self.once = sum(count == 1 for count in views.values())
        self.unlisted = sum(count for view, count in views.items() if not is_listed(view, rule))

    @property
    def chance(self):
        """A single run says nothing about the next one."""
        return self.once / self.runs if self.runs > 1 else None

    @property
    def unstable(self):
        return self.chance is not None and self.chance > CI_LIMIT


def estimates(directories, known):
    rows = {}
    for directory in directories:
        for line in (directory / "results.jsonl").read_text().splitlines():
            row = json.loads(line)
            if row["outcome"] not in ("error", "unsupported"):
                rows.setdefault(row["case"], []).append(row)
    return {case: Estimate(case, found, known.get(case)) for case, found in rows.items()}


def clean_run(found):
    """The chance that one CI run meets no result it does not know."""
    return prod(1 - (item.chance or 0) for item in found)


def report(found, listed=UNSTABLE, tiers=GATED_TIERS):
    lines, wrong_place = ["| Case | Runs | Results | Seen once | Estimate |", "| --- | ---: | ---: | ---: | ---: |"], []
    summary = []
    for tier in tiers:
        cases = SUITES["all"](tier)
        measured = [found[case.id] for case in cases if case.id in found]
        if not measured:
            continue
        for item in measured:
            if item.unstable or item.case in listed:
                lines.append(f"| `{item.case}` | {item.runs} | {item.results} | {item.once} | {item.chance or 0:.1%} |")
            if item.unstable and item.case not in listed:
                wrong_place.append(f"{item.case} is above {CI_LIMIT:.0%} by these results, but not by trunk-runs.json")
            if item.unlisted:
                wrong_place.append(f"{item.case} has {item.unlisted} run(s) that the catalog does not list")
        shaped = [found[case.id] for case in cases if case.id in found and in_ci_shape(case)]
        kept = [item for item in shaped if item.case not in listed]
        summary += [
            "", f"{tier}: {len(kept)} CI cases, {min((item.runs for item in kept), default=0)} runs or more of each. "
            f"Chance of a CI run without an unlisted result: {clean_run(kept):.0%}, "
            f"with the unstable cases {clean_run(shaped):.0%}.",
        ]
        missing = len(cases) - len(measured)
        if missing:
            summary.append(f"{missing} case(s) without a run.")
    return [*lines, *summary], wrong_place


def write_runs(path, found):
    lines = [
        f"  {json.dumps(item.case)}: {json.dumps({'runs': item.runs, 'once': item.once})}"
        for _, item in sorted(found.items()) if item.case.split("/")[0] in GATED_TIERS
    ]
    path.write_text("{\n" + ",\n".join(lines) + "\n}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("results", type=Path, nargs="+")
    parser.add_argument("--known-failures", type=Path, default=HERE / "known-failures.json")
    parser.add_argument("--write", type=Path, metavar="RUNS", help="put the counts of every gated case here")
    args = parser.parse_args()
    found = estimates(args.results, load_known(args.known_failures))
    if args.write:
        write_runs(args.write, found)
        lines, wrong_place = report(found, unstable_cases(load_runs(args.write)))
    else:
        lines, wrong_place = report(found)
    print("\n".join([*lines, "", *wrong_place]).rstrip())
    return 1 if wrong_place else 0


if __name__ == "__main__":
    sys.exit(main())
