#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later

"""List the cases that a change takes out of the CI set.

    ci_changes.py --tier TIER BASE_CHECKOUT

Prints Markdown for the job summary. The CI set follows from trunk-runs.json, so
new counts can move a case. That is allowed, but it has to be seen.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from scoreboard import HERE, SUITES, TIERS, load_runs


LIST = "import json, sys; from scoreboard import SUITES; print(json.dumps([c.id for c in SUITES['ci'](sys.argv[1])]))"


def base_set(directory, tier):
    """The set as the base's own code and counts make it; None if it has none."""
    result = subprocess.run(
        [sys.executable, "-c", LIST, tier], cwd=directory, stdout=subprocess.PIPE, text=True,
    )
    return None if result.returncode else json.loads(result.stdout)


def show_runs(runs, case):
    found = runs.get(case)
    return f"{found['once']} of {found['runs']}" if found else "none"


def describe(tier, directory):
    cases = [case.id for case in SUITES["ci"](tier)]
    lines = [f"### CI set, {tier}", ""]
    base = base_set(directory, tier) if (directory / "scoreboard.py").exists() else None
    if base is None:
        return [*lines, f"{len(cases)} cases. The base has no list of CI cases to compare with."]
    removed = [case for case in base if case not in set(cases)]
    lines.append(f"{len(cases)} cases, {len(base)} on the base: "
                 f"{len(removed)} removed, {len(set(cases) - set(base))} added.")
    if removed:
        files = [path / "trunk-runs.json" for path in (directory, HERE)]
        runs = [load_runs(file) if file.exists() else {} for file in files]
        lines += [
            "", "Removed. The counts are results seen once, of all saved trunk runs.", "",
            "| Case | Base | Head |", "| --- | ---: | ---: |",
            *(f"| `{case}` | {' | '.join(show_runs(side, case) for side in runs)} |" for case in removed),
        ]
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tier", required=True, choices=TIERS)
    parser.add_argument("base", type=Path, help="checkout of the base commit")
    args = parser.parse_args()
    print("\n".join(describe(args.tier, args.base / "tests/diff")))


if __name__ == "__main__":
    main()
