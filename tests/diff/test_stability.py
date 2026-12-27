# SPDX-License-Identifier: AGPL-3.0-or-later

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import stability
from scoreboard import SUITES, TIERS, UNSTABLE, OutcomeResult, VaryingResult
from stability import Estimate, clean_run


CASE = "ebpf-lsm/implicit/hook/off/0"
A, B, C = ("a" * 64, "b" * 64, "c" * 64)
RULE = VaryingResult(318, frozenset({"exact", "silent"}), frozenset({A, B}), "Varies.")


def wrong(signature, count=1, kind="silent", case=CASE):
    return [{"case": case, "outcome": "wrong", "kind": kind, "signature": signature}] * count


def right(count, outcome="exact", case=CASE):
    return [{"case": case, "outcome": outcome}] * count


class EstimateTest(unittest.TestCase):
    def test_the_estimate_is_the_share_of_runs_seen_once(self):
        found = Estimate(CASE, right(28) + wrong(A) + wrong(B) + wrong(C), RULE)
        self.assertEqual((found.runs, found.results, found.once, found.unlisted), (31, 4, 3, 1))
        self.assertAlmostEqual(found.chance, 3 / 31)
        self.assertTrue(found.unstable)

    def test_the_limit_is_two_percent(self):
        self.assertFalse(Estimate(CASE, right(49) + wrong(A), RULE).unstable)
        self.assertTrue(Estimate(CASE, right(48) + wrong(A), RULE).unstable)
        self.assertFalse(Estimate(CASE, right(8) + wrong(A, 2), RULE).unstable)

    def test_results_the_gate_does_not_tell_apart_count_as_one(self):
        # No rule: any result but a wrong one passes.
        self.assertEqual(Estimate(CASE, right(9) + right(1, "refused"), None).once, 0)
        # Outcome only: any wrong result passes.
        self.assertEqual(Estimate(CASE, wrong(A) + wrong(B), OutcomeResult(1, "Any.")).once, 0)
        # The same fingerprint cannot be silent and partial, but a kind counts.
        self.assertEqual(Estimate(CASE, right(9) + right(1, "refused"), RULE).once, 1)

    def test_one_run_gives_no_estimate(self):
        found = Estimate(CASE, wrong(A), {A: {}})
        self.assertIsNone(found.chance)
        self.assertFalse(found.unstable)

    def test_a_clean_run_needs_every_case_to_be_clean(self):
        found = [Estimate(CASE, right(9) + wrong(A), RULE), Estimate(CASE, right(4) + wrong(A), RULE)]
        self.assertAlmostEqual(clean_run(found), 0.9 * 0.8)


class ReportTest(unittest.TestCase):
    def run_tool(self, rows):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "results.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
            output = io.StringIO()
            with mock.patch.object(sys, "argv", ["stability.py", tmp]), contextlib.redirect_stdout(output):
                return stability.main(), output.getvalue()

    def test_an_unstable_case_may_not_stay_in_the_ci_set(self):
        stable, moved = "ebpf-lsm/create/hook/off/19", "ebpf-lsm/pip-shape/hook/off/0"
        self.assertEqual(self.run_tool(right(10, case=stable))[0], 0)
        status, output = self.run_tool(right(9, case=stable) + wrong(A, case=stable))
        self.assertEqual(status, 1)
        self.assertIn(f"{stable} is above 2% and in the CI set", output)
        self.assertIn(f"{stable} has 1 run(s) that the catalog does not list", output)
        _, output = self.run_tool(right(9, case=moved) + wrong(A, case=moved))
        self.assertNotIn("in the CI set", output)
        self.assertIn(f"| `{moved}` | 10 | 2 | 1 | 10.0% |", output)


class CiSetTest(unittest.TestCase):
    def test_moved_cases_stay_in_the_full_and_compare_sets(self):
        def ids(suite):
            return {case.id for tier in TIERS for case in SUITES[suite](tier)}
        self.assertTrue(UNSTABLE)
        self.assertEqual(UNSTABLE & ids("ci"), set())
        for suite in ("all", "sequences"):
            self.assertLessEqual(UNSTABLE, ids(suite))
        self.assertEqual(len(SUITES["ci"]("ebpf-lsm")), 377 - len(UNSTABLE))
        self.assertEqual(len(SUITES["ci"]("fanotify-perm")), 377)


if __name__ == "__main__":
    unittest.main()
