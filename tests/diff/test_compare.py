# SPDX-License-Identifier: AGPL-3.0-or-later

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import compare
from compare import compare_case, compare_total, damaged_entries, load_allowed, report
from scoreboard import VaryingResult, digest, load_known


CASE = "ebpf-lsm/implicit/hook/off/0"
RENAME_OVER = "ebpf-lsm/rename-over/preload/off/19"
VARYING = {CASE: VaryingResult(318, frozenset({"exact", "partial"}), frozenset(), "Varies on hasu.")}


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


SILENT = wrong({"f": ["content"]})
PARTIAL = wrong({"f": ["content"]}, status=1, post=["g"])
UNCHANGED = wrong({"f": ["content"]}, status=1)
SHIPPED = load_known(compare.HERE / "known-failures.json")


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
        accepted = judge(base, head, allowed={CASE: 320})
        self.assertEqual(accepted.problems, [])
        self.assertIn("#320", accepted.verdict)

    def test_the_allow_file_does_not_cover_a_wrong_result(self):
        head = rows("refused", 9) + [wrong({"f": ["missing"]})]
        result = judge(rows("exact", 10), head, allowed={CASE: 320})
        self.assertIn("not in 10 head run", result.verdict)
        self.assertIn("exit 0 with a wrong tree in 0 base and 1 head runs", result.verdict)

    def test_partly_applied_runs_have_a_tolerance_in_varying_cases_only(self):
        def counts(n, runs=10):
            return [PARTIAL] * n + rows("exact", runs - n)
        self.assertIn("wrong tree in 3 base and 4 head runs", judge(counts(3), counts(4)).verdict)
        self.assertEqual(judge(counts(3), counts(5), VARYING).problems, [])
        self.assertEqual(judge(counts(3), counts(5), VARYING).tolerated, 2)
        self.assertIn("(tolerance 2)", judge(counts(3), counts(6), VARYING).verdict)
        # Rounded down: 20% of nine runs is one run, of four runs none.
        self.assertTrue(judge(counts(3, 9), counts(5, 9), VARYING).problems)
        self.assertTrue(judge(counts(1, 4), counts(2, 4), VARYING).problems)

    def test_no_case_tolerates_more_silent_runs(self):
        for base, head in (
            (rows("exact", 5) + [PARTIAL] * 5, rows("exact", 2) + rows("refused", 6) + [SILENT] * 2),
            ([SILENT] * 3 + rows("exact", 7), [SILENT] * 4 + rows("exact", 6)),
            ([PARTIAL], [SILENT]),
            ([PARTIAL] * 10, [PARTIAL] * 8 + [SILENT] * 2),
        ):
            with self.subTest(base=base[-1]["outcome"], runs=len(base)):
                self.assertIn("exit 0 with a wrong tree", judge(base, head, VARYING).verdict)

    def test_new_damage_against_a_clean_or_refused_base_has_no_tolerance(self):
        for base in (rows("refused", 10), rows("dir-mtime", 10), rows("exact", 5) + rows("refused", 5)):
            with self.subTest(base=base[0]):
                self.assertIn("0 base and 1 head", judge(base, base[1:] + [PARTIAL], VARYING).verdict)

    def test_a_partial_undo_is_not_an_unchanged_failure(self):
        for known in ({}, VARYING):
            result = judge([UNCHANGED] * 10, [PARTIAL] * 10, known)
            self.assertIn("wrong tree in 0 base and 10 head runs", result.verdict)
        self.assertEqual(judge([PARTIAL] * 10, [UNCHANGED] * 10).problems, [])
        self.assertIn(
            "failed without changing the tree in 0 base and 1 head runs",
            judge(rows("refused", 2), rows("refused", 1) + [UNCHANGED]).verdict,
        )

    def test_the_tolerance_does_not_add_up_over_all_cases(self):
        cases = [case for case, rule in SHIPPED.items() if isinstance(rule, VaryingResult)]
        self.assertGreater(len(cases), 20)
        def results(extra, base_partial=1):
            return compare.compare({
                case: [{**PARTIAL, "case": case}] * base_partial + rows("exact", 10 - base_partial, case)
                for case in cases
            }, {
                case: [{**PARTIAL, "case": case}] * (base_partial + (index < extra))
                + rows("exact", 10 - base_partial - (index < extra), case)
                for index, case in enumerate(cases)
            }, SHIPPED, {}, 0.2)
        self.assertEqual([r.problems for r in results(len(cases)) if r.problems], [])
        self.assertIn(f"{len(cases)} tolerated", compare_total(results(len(cases)), 0.2)[0])
        self.assertEqual(compare_total(results(len(cases) // 5), 0.2), [])
        self.assertTrue(compare_total(results(len(cases) // 5 + 1), 0.2))
        self.assertIn("WORSE over all cases", "\n".join(report(results(len(cases)), {}, 0.2)))

    def test_unknown_outcomes_and_kinds_are_errors(self):
        for row in (rows("typo", 1)[0], {**SILENT, "kind": "typo"}):
            with self.subTest(row=row["outcome"]), self.assertRaises(ValueError):
                judge(rows("exact", 1), [row])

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

    def test_two_result_sets_with_worse_damage_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for name, row in (("base", self.BASE), ("head", self.HEAD)):
                (tmp / name).mkdir()
                (tmp / name / "results.jsonl").write_text(json.dumps(row) + "\n")
            (tmp / "known.json").write_text("{}")

            def run(base, head, *options):
                argv = ["compare.py", str(tmp / base), str(tmp / head), "--known-failures", str(tmp / "known.json")]
                output = io.StringIO()
                with mock.patch.object(sys, "argv", [*argv, *options]), contextlib.redirect_stdout(output):
                    return compare.main(), output.getvalue()

            status, output = run("base", "head")
            self.assertEqual(status, 1)
            self.assertIn("further from the original tree in 1 more head run", output)
            self.assertIn(
                "| head | `other-19` (missing) | none | 1 at 0/1/1 | 1 at 1/2/2 |", output,
            )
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

    def test_a_loss_the_base_showed_once_may_not_become_every_run(self):
        near, far = wrong({"a": ["content"]}), wrong({"a": ["missing"]})
        result = judge([near] * 9 + [far], [far] * 10, VARYING)
        self.assertIn("exit 0 further from the original tree in 9 more head run(s)", result.verdict)
        self.assertEqual(result.wrong.further, "head")
        self.assertEqual(judge([near] * 9 + [far], [near] * 9 + [far]).verdict, "")

    def test_the_base_is_not_further_when_the_worst_result_is_shared(self):
        near, far, other = (wrong({name: [field]}) for name, field in (
            ("a", "content"), ("a", "missing"), ("b", "content"),
        ))
        self.assertEqual(judge([near, far], [far, other]).wrong.further, "neither")
        self.assertEqual(judge([near, far], [other, near]).wrong.further, "base")
        self.assertIsNone(judge([near, far], [far, near]).wrong)

    def test_an_unsupported_run_does_not_hide_the_others(self):
        near, far = wrong({"a": ["content"]}), wrong({"a": ["missing"]})
        skip = rows("unsupported", 1)
        self.assertIn("further", judge(skip + [near] * 9, skip + [far] * 9).verdict)
        self.assertEqual(judge(skip + [near] * 9, skip + [near] * 9).problems, [])

    def test_partly_applied_runs_of_varying_cases_may_be_further_within_the_tolerance(self):
        near, far = (wrong({"a": [field]}, status=1, post=["g"]) for field in ("content", "missing"))
        self.assertEqual(judge([near] * 10, [near] * 8 + [far] * 2, VARYING).problems, [])
        self.assertTrue(judge([near] * 10, [near] * 7 + [far] * 3, VARYING).problems)
        self.assertTrue(judge([near] * 10, [near] * 9 + [far]).problems)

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

    def test_loads_refusals(self):
        self.assertEqual(self.load({"320": {"note": "No creation facts.", "refused": [CASE]}}), {CASE: 320})

    def test_a_wrong_tree_cannot_be_accepted(self):
        for entry in ({"further": [CASE]}, {"refused": [CASE], "further": [RENAME_OVER]}):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                self.load({"291": {"note": "Destination image missing.", **entry}})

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
        self.assertIn("ebpf-lsm/carried-replace/hook/off/0", allowed)
        for case in allowed:
            self.assertEqual((case.split("/")[0], case.split("/")[2]), ("ebpf-lsm", "hook"))

    def test_reports_entries_that_were_not_needed(self):
        result = judge(rows("exact", 1), rows("exact", 1))
        self.assertIn("Allowed but not seen", "\n".join(report([result], {CASE: 320}, 0.2)))


BASE_COMMIT, HEAD_COMMIT = "a" * 40, "b" * 40


class GateTest(unittest.TestCase):
    """Runs the program on result directories, as a reviewer would."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / "allow.json").write_text(json.dumps({"320": {"note": "No creation facts.", "refused": [CASE]}}))
        # Stands in for gh; the state of the issue comes from the environment.
        gh = self.tmp / "gh"
        gh.write_text('#!/bin/sh\necho "$2" >> "$0.log"\n[ -n "$STATE" ] && echo "$STATE"\n')
        gh.chmod(0o755)

    def batch(self, name, data, commit, binary=None, tier="ebpf-lsm", **info):
        directory = self.tmp / name
        directory.mkdir()
        (directory / "results.jsonl").write_text("".join(json.dumps(row) + "\n" for row in data))
        (directory / "batch.json").write_text(json.dumps({
            "tier": tier, "kernel": "7.2.4", "load": [1, 1], "seconds": 1, "runs": len(data),
            "build": {"version": ["shit 0.1.0", f"commit: {commit}"], "sha256": {"shit": binary or commit}}, **info,
        }))
        return directory

    def run_gate(self, base, head, *options, state="open", gate=True):
        gate = ["--gate", "--base-commit", BASE_COMMIT, "--head-commit", HEAD_COMMIT] if gate else []
        env = {**os.environ, "PATH": f"{self.tmp}:{os.environ['PATH']}", "STATE": state}
        return subprocess.run(
            [sys.executable, compare.HERE / "compare.py", base, head, *gate, *options],
            env=env, capture_output=True, text=True,
        )

    def test_accepts_two_builds_of_the_commits_asked_for(self):
        base = self.batch("base", rows("exact", 10), BASE_COMMIT)
        head = self.batch("head", rows("refused", 10), HEAD_COMMIT)
        self.assertEqual(self.run_gate(base, head).returncode, 1)
        result = self.run_gate(base, head, "--allow", self.tmp / "allow.json")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertIn("issues/320", (self.tmp / "gh.log").read_text())
        self.assertNotIn("Warning", result.stdout)

    def test_requires_open_issues(self):
        base = self.batch("base", rows("exact", 10), BASE_COMMIT)
        head = self.batch("head", rows("refused", 10), HEAD_COMMIT)
        for state, message in (("closed", "not an open issue"), ("", "cannot read issue")):
            result = self.run_gate(base, head, "--allow", self.tmp / "allow.json", state=state)
            self.assertEqual(result.returncode, 2)
            self.assertIn(message, result.stderr)

    def test_rejects_results_that_do_not_show_two_distinct_builds(self):
        data = rows("exact", 10)
        base = self.batch("base", data, BASE_COMMIT)
        for name, head, message in (
            ("same directory", base, "not bbbb"),
            ("same commit", self.batch("commit", data, BASE_COMMIT, "other"), "not bbbb"),
            ("same binaries", self.batch("binaries", data, HEAD_COMMIT, BASE_COMMIT), "the same build"),
            ("another commit", self.batch("another", data, "c" * 40), f"is of {'c' * 40}"),
            ("no commit", self.batch("none", data, "unknown"), "records no commit"),
            ("another tier", self.batch("tier", data, HEAD_COMMIT, tier="fanotify-perm"), "different tiers"),
            ("missing rows", self.batch("rows", data, HEAD_COMMIT, runs=11), "is incomplete"),
        ):
            with self.subTest(name):
                result = self.run_gate(base, head)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(message, result.stderr)
        with self.assertRaisesRegex(compare.GateError, "the same build"):
            build = json.loads((base / "batch.json").read_text())["build"]
            compare.check_builds([build, build], [BASE_COMMIT, BASE_COMMIT])

    def test_warns_below_ten_repeats(self):
        base = self.batch("base", rows("exact", 3), BASE_COMMIT)
        head = self.batch("head", rows("exact", 3), HEAD_COMMIT)
        for gate in (True, False):
            self.assertIn("ran fewer than 10 times, the least 3", self.run_gate(base, head, gate=gate).stdout)


if __name__ == "__main__":
    unittest.main()
