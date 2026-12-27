# SPDX-License-Identifier: AGPL-3.0-or-later

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

import compare
from compare import compare_case, damaged_entries, load_allowed, report
from scoreboard import OutcomeResult, VaryingResult, digest


CASE = "ebpf-lsm/implicit/hook/off/0"
RENAME_OVER = "ebpf-lsm/rename-over/preload/off/19"
VARYING = {CASE: VaryingResult(318, frozenset({"exact", "wrong"}), "Varies on hasu.")}


def path(name):
    return name.encode().hex()


def wrong(entries, status=0, post=(), case=CASE):
    """A result row as scoreboard.py writes it. Entries map a name to its wrong fields."""
    changes = [{"path": path(name), "fields": fields} for name, fields in entries.items()]
    observed = {
        "undo_status": status,
        "before_to_after": [{**change, "values": None} for change in changes],
        "post_to_after": [{"path": path(name), "fields": ["content"], "values": None} for name in post],
    }
    return {
        "case": case, "outcome": "wrong", "signature": digest(observed), "observed": observed,
        "kind": "silent" if status == 0 else "partial" if post else "unchanged", "damage": changes,
    }


def rows(outcome, count, case=CASE):
    return [{"case": case, "outcome": outcome}] * count


def judge(base, head, known=None, allowed=None, tolerance=0.2, case=CASE):
    return compare_case(case, base, head, known or {}, allowed or {}, tolerance)


class CompareTest(unittest.TestCase):
    def test_equal_counts_and_improvements_pass(self):
        silent = wrong({"f": ["missing"]})
        for base, head in (
            (rows("exact", 3), rows("exact", 3)),
            (rows("exact", 3), rows("dir-mtime", 3)),
            (rows("refused", 3), rows("exact", 3)),
            ([silent] * 3, rows("refused", 3)),
            ([silent] * 3, [silent] * 3),
            (rows("exact", 2) + [silent], rows("refused", 3)),
            (rows("unsupported", 3), rows("unsupported", 3)),
        ):
            with self.subTest(base=base[0], head=head[0]):
                result = judge(base, head)
                self.assertEqual(result.problems, [])
                self.assertEqual(result.verdict, "")

    def test_losing_an_always_exact_case_needs_the_allow_file(self):
        base, head = rows("dir-mtime", 10), rows("exact", 9) + rows("refused", 1)
        self.assertIn("not in 1 head run", judge(base, head).verdict)
        accepted = judge(base, head, allowed={(CASE, "refused"): 320})
        self.assertEqual(accepted.problems, [])
        self.assertIn("#320", accepted.verdict)

    def test_the_allow_file_does_not_cover_a_wrong_result(self):
        head = rows("refused", 9) + [wrong({"f": ["missing"]})]
        result = judge(rows("exact", 10), head, allowed={(CASE, "refused"): 320, (CASE, "further"): 320})
        self.assertIn("not in 10 head run", result.verdict)
        self.assertIn("wrong in 0 base and 1 head runs", result.verdict)

    def test_more_wrong_runs_fail_beyond_the_tolerance_of_varying_cases(self):
        silent = wrong({"f": ["missing"]})
        def counts(n):
            return [silent] * n + rows("exact", 10 - n)
        self.assertIn("wrong in 3 base and 4 head runs", judge(counts(3), counts(4)).verdict)
        self.assertEqual(judge(counts(3), counts(5), VARYING).problems, [])
        self.assertIn("tolerance 2", judge(counts(3), counts(6), VARYING).verdict)
        outcome_only = {CASE: OutcomeResult(299, "Varies.")}
        self.assertEqual(judge(counts(3), counts(5), outcome_only).problems, [])

    def test_a_partial_undo_turned_silent_is_worse_with_the_same_total(self):
        base = wrong({"f": ["content"]}, status=1, post=["g"])
        head = wrong({"f": ["content"]})
        self.assertIn("exit 0 with a wrong tree in 0 base and 2 head runs", judge([base] * 2, [head] * 2).verdict)
        self.assertEqual(judge([head] * 2, [base] * 2).problems, [])

    def test_errors_and_uneven_sets_fail(self):
        for base, head in (
            (rows("exact", 2), rows("exact", 1)),
            (rows("exact", 2), []),
            (rows("exact", 2), rows("exact", 1) + rows("error", 1)),
            (rows("exact", 1), rows("unsupported", 1)),
        ):
            with self.subTest(head=head):
                self.assertTrue(judge(base, head).problems)


class InsideWrongTest(unittest.TestCase):
    """The rename-over case of the #287 stack: wrong on both, worse on the head."""

    BASE = wrong({"node-19": ["content"]}, case=RENAME_OVER)
    HEAD = wrong(
        {"node-19": ["content"], "other-19": ["missing"]}, status=1, post=["other-19"], case=RENAME_OVER,
    )

    def test_two_result_sets_with_worse_damage_fail_until_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, row in (("base", self.BASE), ("head", self.HEAD)):
                (tmp / name).mkdir()
                (tmp / name / "results.jsonl").write_text(json.dumps(row) + "\n")
            (tmp / "known.json").write_text("{}")
            (tmp / "allow.json").write_text(json.dumps({
                "291": {"note": "Destination image missing.", "further": [RENAME_OVER]},
            }))

            def run(base, head, *options):
                argv = ["compare.py", str(tmp / base), str(tmp / head), "--known-failures", str(tmp / "known.json")]
                output = io.StringIO()
                with mock.patch.object(sys, "argv", [*argv, *options]), contextlib.redirect_stdout(output):
                    return compare.main(), output.getvalue()

            status, output = run("base", "head")
            self.assertEqual(status, 1)
            self.assertIn("further from the original tree in 1 head run", output)
            self.assertIn(
                "| head | `other-19` (missing) | none | 0 / 1 "
                "| 0 or tree unchanged / non-zero, partly applied |", output,
            )
            status, output = run("base", "head", "--allow", str(tmp / "allow.json"))
            self.assertEqual(status, 0)
            self.assertIn("#291", output)
            self.assertEqual(run("base", "base")[0], 0)

    def test_the_closer_head_passes_and_is_listed(self):
        # The base exits non-zero, so the head must not be silent about it.
        head = wrong({"node-19": ["content"]}, status=1, post=["x"], case=RENAME_OVER)
        result = judge([self.HEAD], [head], case=RENAME_OVER)
        self.assertEqual(result.problems, [])
        self.assertEqual(result.wrong.further, "base")
        self.assertIn(f"| `{RENAME_OVER}` | base | none | `other-19` (missing)", "\n".join(report([result], {}, 0.2)))

    def test_equally_far_is_listed_without_failing(self):
        result = judge([wrong({"a": ["content"]})], [wrong({"b": ["content"]})])
        self.assertEqual(result.problems, [])
        self.assertEqual(result.wrong.further, "neither")

    def test_a_missing_entry_outweighs_wrong_fields(self):
        base, head = wrong({"a": ["content", "mode"], "b": ["mode"]}), wrong({"a": ["missing"]})
        self.assertEqual(judge([base], [head]).wrong.further, "head")

    def test_results_the_base_also_produced_are_not_a_difference(self):
        near, far = wrong({"a": ["content"]}), wrong({"a": ["missing"]})
        self.assertIsNone(judge([near, far], [far, far]).wrong)

    def test_varying_cases_may_be_further_within_the_tolerance(self):
        near, far = wrong({"a": ["content"]}), wrong({"a": ["missing"]})
        self.assertEqual(judge([near] * 10, [near] * 8 + [far] * 2, VARYING).problems, [])
        self.assertTrue(judge([near] * 10, [near] * 7 + [far] * 3, VARYING).problems)

    def test_older_results_without_damage_ignore_mtime_only_changes(self):
        row = wrong({"d": ["mtime"], "f": ["content", "mtime"]})
        del row["damage"], row["kind"]
        self.assertEqual(damaged_entries(row), {path("f"): {"content"}})
        self.assertEqual(compare.outcome_class(row), "silent")


class AllowFileTest(unittest.TestCase):
    def load(self, content):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "allow.json"
            file.write_text(json.dumps(content))
            return load_allowed(file)

    def test_loads_both_kinds(self):
        self.assertEqual(
            self.load({"320": {"note": "No creation facts.", "refused": [CASE], "further": [RENAME_OVER]}}),
            {(CASE, "refused"): 320, (RENAME_OVER, "further"): 320},
        )

    def test_rejects_entries_without_an_issue_a_note_or_an_exact_case(self):
        for content in (
            {"": {"note": "x", "refused": [CASE]}},
            {"0": {"note": "x", "refused": [CASE]}},
            {"320": {"refused": [CASE]}},
            {"320": {"note": "x"}},
            {"320": {"note": "x", "refused": []}},
            {"320": {"note": "x", "wrong": [CASE]}},
            {"320": {"note": "x", "refused": ["ebpf-lsm/implicit/*"]}},
            {"320": {"note": "x", "refused": [CASE, CASE]}},
            {"320": {"note": "x", "refused": [CASE]}, "321": {"note": "x", "refused": [CASE]}},
        ):
            with self.subTest(content=content), self.assertRaises(ValueError):
                self.load(content)

    def test_the_repository_file_only_accepts_refusals_without_the_preload_library(self):
        allowed = load_allowed(compare.HERE / "accepted-changes.json")
        self.assertIn(("ebpf-lsm/carried-replace/hook/off/0", "refused"), allowed)
        for case, kind in allowed:
            self.assertEqual((case.split("/")[0], case.split("/")[2], kind), ("ebpf-lsm", "hook", "refused"))

    def test_reports_entries_that_were_not_needed(self):
        result = judge(rows("exact", 1), rows("exact", 1))
        self.assertIn("Allowed but not seen", "\n".join(report([result], {(CASE, "refused"): 320}, 0.2)))


if __name__ == "__main__":
    unittest.main()
