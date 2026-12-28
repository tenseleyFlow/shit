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
import scoreboard
from compare import CaseResult, Record, blob_id, damaged_entries, fisher, load_allowed, load_read, report
from scoreboard import HERE, VaryingResult, digest


CASE = "ebpf-lsm/implicit/hook/off/0"
RENAME_OVER = "ebpf-lsm/rename-over/preload/off/19"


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
OTHER = wrong({"g": ["missing"]})


def rows(outcome, count, case=CASE):
    return [{"case": case, "outcome": outcome}] * count


def judge(base, head, allowed=None, case=CASE, runs=100, **record):
    """A case with this many saved runs on trunk, all with the same result."""
    counts = {case: {"runs": runs, "once": 0}} if runs else {}
    return CaseResult(case, Record(allowed=allowed or {}, runs=counts, **record), base, head)


def varying(*found, case=CASE):
    """A catalog that lists these results for a case that also gets restored."""
    return {case: VaryingResult(
        318, frozenset({"exact", *(row["kind"] for row in found)}),
        frozenset(row["signature"] for row in found), "Varies.",
    )}


def mix(row, count, runs=10):
    """Some runs with this result, the others exact."""
    return [row] * count + rows("exact", runs - count, row["case"])


class CompareTest(unittest.TestCase):
    def test_equal_counts_and_improvements_pass(self):
        silent = wrong({"f": ["missing"]})
        for base, head in (
            (rows("exact", 3), rows("exact", 3)),
            (rows("exact", 3), rows("dir-mtime", 3)),
            (rows("refused", 3), rows("exact", 3)),
            ([silent] * 3, rows("refused", 3)),
            ([silent] * 3, [silent] * 2 + rows("refused", 1)),
            ([silent] * 3, [silent] * 3),
            (rows("exact", 2) + [silent], rows("refused", 3)),
        ):
            with self.subTest(base=base[0], head=head[0]):
                result = judge(base, head)
                self.assertEqual(result.problems, [])
                self.assertEqual(result.verdict, "")

    def test_losing_an_always_exact_case_needs_the_allow_file(self):
        base, head = rows("dir-mtime", 10), rows("exact", 9) + rows("refused", 1)
        self.assertIn("refused in 1 head run", judge(base, head).verdict)
        accepted = judge(base, head, {CASE: 320})
        self.assertEqual(accepted.problems, [])
        self.assertIn("#320", accepted.verdict)

    def test_the_allow_file_does_not_cover_a_wrong_result(self):
        head = rows("refused", 9) + [wrong({"f": ["missing"]})]
        result = judge(rows("exact", 10), head, {CASE: 320})
        self.assertIn("new class: silent result", result.verdict)
        listed = judge(rows("exact", 10), head, {CASE: 320}, rules=varying(SILENT))
        self.assertIn("new result", listed.verdict)

    def test_a_kind_that_no_base_run_shows_fails_at_once(self):
        for base, head in (
            (mix(PARTIAL, 5), mix(SILENT, 1)),
            (mix(SILENT, 9), [SILENT] * 9 + [OTHER]),
            ([OTHER] * 10, [OTHER] * 9 + [SILENT]),
            ([PARTIAL] * 10, [UNCHANGED] * 10),
            ([UNCHANGED] * 10, [PARTIAL] * 10),
            (rows("refused", 10), rows("refused", 9) + [PARTIAL]),
            (rows("exact", 5) + rows("refused", 5), rows("exact", 9) + [UNCHANGED]),
        ):
            with self.subTest(base=base[0], head=head[-1]):
                result = judge(base, head)
                self.assertIn("known for the base", result.verdict)
                self.assertFalse(result.undecided)

    def test_a_higher_count_of_a_known_kind_is_flagged_not_failed(self):
        for row in (SILENT, PARTIAL, UNCHANGED):
            with self.subTest(kind=row["kind"]):
                result = judge(mix(row, 1), [row] * 10)
                self.assertEqual(result.problems, [])
                self.assertTrue(result.undecided)
                self.assertEqual(result.decided, "not yet")
                self.assertIn("needs 30 runs", result.verdict)
                self.assertFalse(judge([row] * 10, mix(row, 1)).undecided)

    def test_a_loss_spread_over_many_fingerprints_is_flagged_as_a_class(self):
        many = [wrong({f"f{index}": ["content"]}) for index in range(6)]
        result = judge(many + rows("exact", 24), many * 5)
        result.add(many + rows("exact", 24), many * 4 + rows("exact", 6))
        self.assertEqual([rate.name for rate in result.significant], ["silent, all"])

    def test_unknown_outcomes_and_kinds_are_errors(self):
        for row in (rows("typo", 1)[0], {**SILENT, "kind": "typo"}):
            with self.subTest(row=row["outcome"]), self.assertRaises(ValueError):
                judge(rows("exact", 1), [row])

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

            def run(base, head, *options):
                argv = ["compare.py", str(tmp / base), str(tmp / head)]
                output = io.StringIO()
                with mock.patch.object(sys, "argv", [*argv, *options]), contextlib.redirect_stdout(output):
                    return compare.main(), output.getvalue()

            status, output = run("base", "head")
            self.assertEqual(status, 1)
            self.assertIn("in 1 head run(s), and no partial result is known for the base", output)
            self.assertIn(
                "| head | `other-19` (missing) | none | 1 at 0/1/1 | 1 at 1/2/2 |", output,
            )
            self.assertEqual(run("base", "base")[0], 0)

    def test_a_new_kind_fails_even_when_it_is_closer(self):
        head = wrong({"node-19": ["content"]}, status=1, post=["x"], case=RENAME_OVER)
        result = judge([self.HEAD], [head], case=RENAME_OVER)
        self.assertIn("new result: partial", result.verdict)
        self.assertEqual(result.stages[0].wrong.further, "base")
        self.assertIn(f"| `{RENAME_OVER}` | base | none | `other-19` (missing)", "\n".join(report([result], Record())))

    def test_a_missing_entry_outweighs_wrong_fields(self):
        base, head = wrong({"a": ["content", "mode"], "b": ["mode"]}), wrong({"a": ["missing"]})
        self.assertEqual(judge([base], [head]).stages[0].wrong.further, "head")

    def test_a_loss_the_base_showed_once_is_flagged_when_it_becomes_every_run(self):
        near, far = wrong({"a": ["content"]}), wrong({"a": ["missing"]})
        result = judge([near] * 9 + [far], [far] * 10)
        self.assertTrue(result.undecided)
        self.assertEqual([(rate.base, rate.head) for rate in result.higher(result.stages[0])], [(1, 10)])
        self.assertEqual(result.stages[0].wrong.further, "head")
        self.assertEqual(judge([near] * 9 + [far], [near] * 9 + [far]).verdict, "")

    def test_the_base_is_not_further_when_the_worst_result_is_shared(self):
        near, far, other = (wrong({name: [field]}) for name, field in (
            ("a", "content"), ("a", "missing"), ("b", "content"),
        ))
        self.assertEqual(judge([near, far], [far, other]).stages[0].wrong.further, "neither")
        self.assertEqual(judge([near, far], [other, near]).stages[0].wrong.further, "base")
        self.assertIsNone(judge([near, far], [far, near]).stages[0].wrong)

    def test_an_unsupported_run_does_not_hide_the_others(self):
        near, far = wrong({"a": ["content"]}), wrong({"a": ["missing"]})
        skip = rows("unsupported", 1)
        self.assertIn("not known for the base", judge(skip + [near] * 9, skip + [far] * 9).verdict)
        same = judge(skip + [near] * 9, skip + [near] * 9)
        self.assertEqual((same.problems, same.verdict), ([], "not compared: 1 of 10 runs unsupported on both sides"))
        flagged = judge(skip + mix(near, 1, 9), skip + mix(near, 2, 9))
        self.assertEqual({rate.runs for rate in flagged.higher(flagged.stages[0])}, {9})

    def test_older_results_without_damage_ignore_mtime_only_changes(self):
        row = wrong({"d": ["mtime"], "f": ["content", "mtime"]})
        del row["damage"], row["kind"]
        self.assertEqual(damaged_entries(row), {path("f"): {"content"}})
        self.assertEqual(compare.outcome_class(row), "silent")


class FisherTest(unittest.TestCase):
    def test_known_values(self):
        for base, head, runs, p in (
            (1, 3, 4, 17 / 70),  # the lady tasting tea
            (0, 5, 10, 252 / 15504),
            (0, 10, 10, 1 / 184756),
            (0, 2, 10, 45 / 190),
            (5, 0, 10, 1),
            (0, 0, 10, 1),
            (10, 10, 10, 1),
        ):
            with self.subTest(base=base, head=head):
                self.assertAlmostEqual(fisher(base, head, runs), p, places=12)

    def test_sides_of_the_level_at_30_and_100_runs(self):
        for base, head, runs, below in ((0, 4, 30, False), (0, 5, 30, True), (0, 5, 100, True), (0, 4, 100, False)):
            with self.subTest(head=head, runs=runs):
                self.assertEqual(fisher(base, head, runs) < compare.LEVEL, below)


class StagesTest(unittest.TestCase):
    """The whole program with stand-ins for the two builds."""

    QUIET = "ebpf-lsm/nested/hook/off/0"

    def compare(self, base, head, *options):
        """Each build is one list of bad rows per stage; other runs are exact."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.runs = runs = []
        builds = {"base": base, "head": head}

        class FakeBatch:
            def __init__(self, output, tier, known, bin_dir, tools_dir):
                output.mkdir()
                self.output, self.rows = output, []
                self.stage = int(output.parent.name.removeprefix("stage-"))

            def run(self, case, run):
                runs.append((self.stage, self.output.name, case.id))
                bad = builds[self.output.name][self.stage - 1] if case.id == CASE else []
                self.rows.append(bad[run - 1] if run <= len(bad) else {"case": case.id, "outcome": "exact"})

            def close(self):
                lines = "".join(json.dumps(row) + "\n" for row in self.rows)
                (self.output / "results.jsonl").write_text(lines)

        closed = self.tmp / "trunk-runs.json"
        closed.write_text(json.dumps({CASE: {"runs": 100, "once": 0}}))
        argv = ["compare.py", "--run", "--tier", "ebpf-lsm", "--output", str(self.tmp / "out"), "--config", "hook",
                "--base-runs", str(closed), "--profile", "implicit", "--profile", "nested",
                *map(str, options), str(self.tmp), str(self.tmp)]
        output = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(compare, "Batch", FakeBatch), \
                contextlib.redirect_stdout(output):
            status = compare.main()
        self.assertEqual((self.tmp / "out/compare.md").read_text(), output.getvalue())
        return status, output.getvalue()

    def count(self, stage, side, case=CASE):
        return self.runs.count((stage, side, case))

    def test_a_difference_that_goes_away_passes_after_30_runs(self):
        status, output = self.compare([[SILENT], [SILENT] * 5], [[SILENT] * 3, [SILENT] * 6])
        self.assertEqual(status, 0)
        self.assertEqual([self.count(stage, "head") for stage in (1, 2, 3)], [10, 30, 0])
        self.assertEqual([self.count(stage, "head", self.QUIET) for stage in (1, 2, 3)], [10, 0, 0])
        self.assertIn("| 25/0/0/0/5 |", output)
        self.assertIn("| stage 2 | not worse in repeats |", output)
        self.assertIn("| silent, all | 1 and 3 of 10, p 0.2910 | 5 and 6 of 30, p 0.5000 | not run |", output)
        # The two builds take turns.
        self.assertEqual([side for stage, side, _ in self.runs if stage == 2], ["base", "head"] * 30)

    def test_a_difference_that_stays_fails_after_100_runs(self):
        base = [[SILENT], [SILENT] * 5, [SILENT] * 20]
        status, output = self.compare(base, [[SILENT] * 3, [SILENT] * 15, [SILENT] * 45])
        self.assertEqual(status, 1)
        self.assertEqual([self.count(3, side) for side in ("base", "head")], [100, 100])
        self.assertIn("| stage 3 | WORSE: more often on the head: silent", output)
        self.assertIn("20 and 45 of 100, p 0.0001295", output)
        # Stages are not pooled: 100 runs without a difference clear the case.
        status, output = self.compare(base, [[SILENT] * 3, [SILENT] * 15, [SILENT] * 22])
        self.assertEqual(status, 0)
        self.assertIn("| stage 3 | not worse in repeats |", output)

    def test_a_new_kind_in_a_later_stage_fails_there(self):
        status, output = self.compare([[SILENT], [SILENT] * 5], [[SILENT] * 2, [SILENT] * 3 + [OTHER]])
        self.assertEqual(status, 1)
        self.assertEqual(self.count(3, "head"), 0)
        self.assertRegex(output, r"stage 2 \| WORSE: new result: silent result \w+ in 1 head run\(s\), not known")

    def test_what_the_base_showed_in_an_earlier_stage_stays_known(self):
        status, output = self.compare([[SILENT, OTHER], [SILENT] * 5], [[SILENT] * 2, [SILENT] * 3 + [OTHER]])
        self.assertEqual(status, 0)
        self.assertRegex(output, r"1 and 0 of 10, p 1.000 \| 0 and 1 of 30, p 0.5000 \|")
        # The base shows nothing at all in stage 2; the counts of stage 2 decide.
        self.assertEqual(self.compare([[SILENT], []], [[SILENT] * 2, [SILENT] * 4])[0], 0)
        self.assertEqual(self.compare([[SILENT], [], []], [[SILENT] * 2, [SILENT] * 5, [SILENT] * 5])[0], 1)

    def test_a_new_kind_in_the_first_stage_needs_no_repeats(self):
        status, _ = self.compare([[SILENT]], [[SILENT] * 2 + [OTHER]])
        self.assertEqual((status, self.count(2, "head")), (1, 0))

    def test_finished_results_of_a_flagged_case_are_not_a_pass(self):
        self.compare([[SILENT], [SILENT] * 5], [[SILENT] * 2, [SILENT] * 5])
        first = self.tmp / "out/stage-1"
        result = subprocess.run(
            [sys.executable, HERE / "compare.py", first / "base", first / "head"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 3)
        self.assertIn(f"Flagged, needs repeats: `{CASE}`", result.stdout)
        self.assertIn("0 case(s) worse, 1 not decided", result.stdout)

    BUILDS = [{"sha256": {"shit": "1"}}, {"sha256": {"shit": "2"}}]

    def finished_stage(self, base, head):
        """The options that continue from these results."""
        self.compare([base, []], [head, []])
        first = self.tmp / "out/stage-1"
        for side, build in zip(("base", "head"), self.BUILDS):
            (first / side / "batch.json").write_text(json.dumps({
                "tier": "ebpf-lsm", "kernel": "7.2.4", "load": [1, 1], "seconds": 1, "runs": 20,
                "build": {"version": ["commit: x"], **build},
            }))
        return "--first", first / "base", first / "head"

    def test_p_values_near_the_limit_can_be_told_apart(self):
        base = [[SILENT], [SILENT] * 5]
        for counts, p, status in (((19, 30), "0.04979", 1), ((28, 40), "0.05013", 0)):
            with self.subTest(p=p):
                found, output = self.compare(
                    [*base, [SILENT] * counts[0]], [[SILENT] * 3, [SILENT] * 15, [SILENT] * counts[1]],
                )
                self.assertEqual(found, status)
                cell = f"{counts[0]} and {counts[1]} of 100, p {p}"
                self.assertIn(f"| {cell} |", output)
                self.assertEqual(f"silent, all {cell}" in output, status == 1)  # in the verdict

    def test_unsupported_repeats_do_not_clear_a_flagged_case(self):
        unsupported = rows("unsupported", 30)
        for base, head, verdict in (
            (unsupported, unsupported, "only 0 of 30 repeats were supported"),
            (unsupported[:1], unsupported[:1], "only 29 of 30 repeats were supported"),
        ):
            with self.subTest(verdict=verdict):
                status, output = self.compare([[SILENT], base], [[SILENT] * 3, head])
                self.assertEqual(status, 3)
                self.assertIn(verdict, output)
                self.assertIn(f"Flagged, needs repeats: `{CASE}`", output)
                self.assertEqual(self.count(3, "base"), 0)
        # The same in the last stage, unless the supported runs already show a loss.
        base = [[SILENT], [SILENT] * 5]
        for last, status in (([SILENT] * 20, 3), ([SILENT] * 60, 1)):
            head = [[SILENT] * 3, [SILENT] * 15, unsupported + last]
            self.assertEqual(self.compare([*base, unsupported + [SILENT] * 20], head)[0], status)

    def test_finished_results_must_hold_the_cases_asked_for(self):
        options = self.finished_stage([], [])
        for more in (("--profile", "pip-shape"), ("--suite", "operations")):
            with self.subTest(more=more), mock.patch.object(compare, "build_identity", side_effect=self.BUILDS), \
                    self.assertRaisesRegex(compare.GateError, "does not hold the .* selected case"):
                self.compare([], [], *options, *more)
        # Without --run the options select too, and a mismatch is no verdict.
        for selection, status in (
            (("--profile", "implicit", "--profile", "nested"), 0),
            (("--suite", "review"), 2), (("--profile", "nested"), 2),
        ):
            with self.subTest(selection=selection):
                result = subprocess.run(
                    [sys.executable, HERE / "compare.py", *options[1:], "--config", "hook", *selection],
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, status, result.stderr)

    def test_repeats_can_continue_from_finished_results(self):
        options = self.finished_stage([SILENT], [SILENT] * 2)
        builds = self.BUILDS
        with mock.patch.object(compare, "build_identity", side_effect=builds):
            status, _ = self.compare([None, [SILENT] * 5], [None, [SILENT] * 5], *options)
        self.assertEqual((status, self.count(1, "base"), self.count(2, "base")), (0, 0, 30))
        with mock.patch.object(compare, "build_identity", side_effect=builds[::-1]), \
                self.assertRaisesRegex(compare.GateError, "does not hold results of"):
            self.compare([], [], *options)


class BaseRecordTest(unittest.TestCase):
    """What is known about the base beyond its runs in the comparison."""

    def test_what_makes_a_case_closed(self):
        for runs, once, closed in (
            (100, 0, True), (99, 0, False), (20, 0, False), (500, 1, True), (499, 1, False), (391, 5, False),
            (1000, 2, True), (1000, 3, False),
        ):
            with self.subTest(runs=runs, once=once):
                self.assertEqual(Record(runs={CASE: {"runs": runs, "once": once}}).closed(CASE), closed)
        self.assertFalse(Record().closed(CASE))  # No runs on file.

    def test_a_listed_result_is_known_and_its_count_decides(self):
        for base in (rows("exact", 10), mix(PARTIAL, 5)):
            with self.subTest(base=base[0]["outcome"]):
                result = judge(base, mix(SILENT, 2), rules=varying(SILENT))
                self.assertEqual(result.problems, [])
                self.assertTrue(result.undecided)
        # A plain list of fingerprints does as well as a rule with outcomes.
        self.assertEqual(judge(rows("exact", 10), mix(SILENT, 2), rules={CASE: {SILENT["signature"]: {}}}).problems, [])
        # The entry of another case does not count.
        self.assertTrue(judge(rows("exact", 10), mix(SILENT, 2), rules=varying(SILENT, case=RENAME_OVER)).problems)

    def test_a_new_class_fails_at_once_in_open_and_closed_cases(self):
        for known, new in ((PARTIAL, SILENT), (SILENT, PARTIAL), (SILENT, UNCHANGED)):
            for rules, runs in (({}, 0), (varying(known), 20), (varying(known), 100)):
                with self.subTest(new=new["kind"], runs=runs):
                    result = judge(mix(known, 5), mix(new, 1), rules=rules, runs=runs)
                    self.assertIn(f"new class: {new['kind']} result", result.verdict)
                    self.assertFalse(result.undecided)
                    self.assertEqual(result.unlisted, [])

    def test_an_unknown_result_in_a_closed_case_fails_at_once(self):
        result = judge(mix(SILENT, 5), mix(OTHER, 1), rules=varying(SILENT))
        self.assertIn("new result: silent", result.verdict)
        self.assertIn("the case is closed", result.verdict)
        self.assertFalse(result.undecided)

    def test_an_unknown_result_in_an_open_case_goes_to_repeats_and_a_reader(self):
        record = {"rules": varying(SILENT), "runs": 20}
        # Flagged even when the class is not more frequent on the head.
        result = judge(mix(SILENT, 5), mix(OTHER, 1), **record)
        self.assertEqual((result.problems, result.undecided), ([], True))
        result.add(mix(SILENT, 5, 30), mix(OTHER, 1, 30))
        self.assertEqual((result.problems, result.undecided, result.decided), ([], False, "not yet"))
        self.assertEqual(result.unread, [("silent", OTHER["signature"])])
        self.assertIn("1 unlisted result(s) to read", result.verdict)
        text = "\n".join(report([result], result.record))
        self.assertIn("Unlisted results in open cases", text)
        self.assertIn(f"| 20, 0 | silent `{OTHER['signature']}` | 2 | from {SILENT['signature'][:12]}: ", text)
        self.assertIn("`f` content: no, not yes; `g` missing: yes, not no | no |", text)

    def test_the_class_rate_decides_on_unlisted_results(self):
        many = [wrong({f"f{index}": ["content"]}) for index in range(20)]
        record = {"rules": varying(SILENT), "runs": 20}
        result = judge(mix(SILENT, 5), many[:10], **record)
        result.add(mix(SILENT, 5, 30), many + rows("exact", 10))
        self.assertTrue(result.undecided)
        result.add(mix(SILENT, 20, 100), many * 3 + rows("exact", 40))
        self.assertEqual([rate.name for rate in result.significant], ["silent, all"])
        self.assertIn("more often on the head: silent, all 20 and 60 of 100", result.verdict)

    def test_a_read_result_no_longer_holds_the_comparison(self):
        read = {(CASE, OTHER["signature"]): "D-57"}
        record = {"rules": varying(SILENT), "read": read}
        result = judge(mix(SILENT, 5), mix(OTHER, 1), **record, runs=20)
        self.assertTrue(result.undecided)  # The repeats are still needed.
        result.add(mix(SILENT, 5, 30), mix(OTHER, 1, 30))
        self.assertEqual((result.undecided, result.unread), (False, []))
        self.assertIn("| D-57 |", "\n".join(report([result], result.record)))
        # It clears neither a closed case nor a new class.
        self.assertTrue(judge(mix(SILENT, 5), mix(OTHER, 1), **record).problems)
        self.assertTrue(judge(mix(PARTIAL, 5), mix(OTHER, 1), read=read, runs=20).problems)

    def test_the_difference_names_paths_and_modes(self):
        def left(mode):
            row = wrong({"d": ["added"]})
            row["observed"]["before_to_after"][0]["values"] = {"mode": mode, "kind": "directory"}
            return {**row, "signature": digest(row["observed"])}
        result = judge([left(0o777)] * 10, [left(0o700)] * 10)
        self.assertIn("`d` mode: 0700, not 0777 | fails |", "\n".join(report([result], result.record)))

    def test_loads_read_results(self):
        def load(content):
            with tempfile.TemporaryDirectory() as tmp:
                file = Path(tmp) / "read.json"
                file.write_text(json.dumps(content))
                return load_read(file)
        entry = {"note": "Read.", "fingerprints": {CASE: ["a" * 64]}}
        self.assertEqual(load({"D-57": entry}), {(CASE, "a" * 64): "D-57"})
        self.assertEqual(load({"331": entry}), {(CASE, "a" * 64): "331"})
        for content in (
            {"later": entry}, {"331": {**entry, "note": ""}}, {"331": {"note": "Read."}}, {"331": entry, "D-1": entry},
            {"331": {**entry, "fingerprints": {CASE: ["a"]}}}, {"331": {**entry, "fingerprints": {"x": ["a" * 64]}}},
        ):
            with self.subTest(content=content), self.assertRaises(ValueError):
                load(content)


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

    def test_a_refusal_first_seen_in_repeats_fails_there(self):
        # One silent result that the catalog lists sends the case to repeats.
        def flagged(base, **options):
            return judge(base, mix(SILENT, 1), rules=varying(SILENT), **options)
        for earlier, runs in (([], 30), ([(rows("exact", 30), mix(SILENT, 6, 30))], 100)):
            with self.subTest(runs=runs):
                for options in ({}, {"allowed": {CASE: 320}}):
                    result = flagged(rows("exact", 10), **options)
                    for stage in earlier:
                        result.add(*stage)
                    self.assertTrue(result.undecided)
                    result.add(rows("exact", runs), rows("refused", runs))
                    message = f"restored in every base run, refused in {runs} head run(s)"
                    if options:
                        self.assertEqual((result.problems, result.verdict), ([], f"accepted: {message}, #320"))
                    else:
                        self.assertEqual(result.problems, [message])
        # A single base run of any stage that was not a restore lifts the rule.
        for first, repeats in ((rows("exact", 10), mix(SILENT, 1, 30)), (
            rows("exact", 9) + rows("refused", 1), rows("exact", 30),
        )):
            result = flagged(first)
            result.add(repeats, rows("refused", 30))
            self.assertEqual(result.problems, [])

    def test_the_repository_file_only_accepts_refusals_without_the_preload_library(self):
        allowed = load_allowed(HERE / "accepted-changes.json")
        self.assertIn("ebpf-lsm/carried-replace/hook/off/0", allowed)
        for case in allowed:
            self.assertEqual((case.split("/")[0], case.split("/")[2]), ("ebpf-lsm", "hook"))

    def test_reports_entries_that_were_not_needed(self):
        result = judge(rows("exact", 1), rows("exact", 1))
        self.assertIn("Allowed but not seen", "\n".join(report([result], Record(allowed={CASE: 320}))))


BASE_COMMIT, HEAD_COMMIT = "a" * 40, "b" * 40


class GateTest(unittest.TestCase):
    """Runs the program on result directories, as a reviewer would."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / "allow.json").write_text(json.dumps({"320": {"note": "No creation facts.", "refused": [CASE]}}))
        # Stands in for gh: git blobs of the base from files, issue states from the environment.
        gh = self.tmp / "gh"
        gh.write_text(
            '#!/bin/sh\necho "$2" >> "$0.log"\n'
            'case "$2" in\n'
            f'*contents/tests/diff/*ref={BASE_COMMIT}) n=${{2##*/}}; cat "$(dirname "$0")/base-blobs/${{n%%\\?*}}";;\n'
            '*contents*) exit 1;;\n'
            '*) [ -n "$STATE" ] && echo "$STATE";;\nesac\n'
        )
        gh.chmod(0o755)
        (self.tmp / "base-blobs").mkdir()
        self.files = {}
        for name in ("known-failures.json", "trunk-runs.json"):
            self.files[name] = self.tmp / f"base-{name}"
            self.files[name].write_text("{}\n")
            (self.tmp / "base-blobs" / name).write_text(blob_id(self.files[name]) + "\n")

    def batch(self, name, data, commit, binary=None, tier="ebpf-lsm", **info):
        directory = self.tmp / name
        directory.mkdir()
        (directory / "results.jsonl").write_text("".join(json.dumps(row) + "\n" for row in data))
        (directory / "batch.json").write_text(json.dumps({
            "tier": tier, "kernel": "7.2.4", "load": [1, 1], "seconds": 1, "runs": len(data),
            "build": {"version": ["shit 0.1.0", f"commit: {commit}"], "sha256": {"shit": binary or commit}}, **info,
        }))
        return directory

    SELECTION = "--suite", "review", "--config", "hook"
    ONE_CASE = *SELECTION, "--profile", "implicit"

    def run_gate(self, base, head, *options, state="open", gate=True, selection=ONE_CASE):
        gate = [
            "--gate", "--base-commit", BASE_COMMIT, "--head-commit", HEAD_COMMIT,
            "--base-catalog", self.files["known-failures.json"], "--base-runs", self.files["trunk-runs.json"],
            *selection,
        ] if gate else []
        env = {**os.environ, "PATH": f"{self.tmp}:{os.environ['PATH']}", "STATE": state}
        return subprocess.run(
            [sys.executable, HERE / "compare.py", base, head, *gate, *options],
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

    def test_reads_the_catalog_of_the_base_only(self):
        base = self.batch("base", rows("exact", 10), BASE_COMMIT)
        head = self.batch("head", mix(SILENT, 1), HEAD_COMMIT)
        blob = subprocess.run(
            ["git", "hash-object", self.files["known-failures.json"]], capture_output=True, text=True, check=True,
        ).stdout.strip()
        result = self.run_gate(base, head)
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"git blob {blob}", result.stdout)
        # The head's own catalog lists its result.
        own = self.tmp / "own.json"
        own.write_text(json.dumps({"318": {CASE: [SILENT["signature"]]}}))
        marked = self.tmp / "marked.json"
        marked.write_text(json.dumps({CASE: {"runs": 100, "once": 0}}))
        for option, file in (("--base-catalog", own), ("--base-runs", marked)):
            with self.subTest(option=option):
                result = self.run_gate(base, head, option, file)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn(f"{file} is not the", result.stderr)
        # A file that cannot be used is no verdict either.
        self.assertEqual(self.run_gate(base, head, "--base-runs", own).returncode, 2)
        # A base commit from before the files existed.
        (self.tmp / "base-blobs/trunk-runs.json").unlink()
        self.assertIn("cannot read trunk-runs.json", self.run_gate(base, head).stderr)

    def test_the_base_counts_decide_which_cases_a_suite_has(self):
        """New counts of the change put the case over 2%, out of the CI set."""
        moved = "ebpf-lsm/carried-move/hook/off/0"
        self.files["trunk-runs.json"].write_text(json.dumps({moved: {"runs": 79, "once": 0}}))
        (self.tmp / "base-blobs/trunk-runs.json").write_text(blob_id(self.files["trunk-runs.json"]) + "\n")
        base = self.batch("base", rows("exact", 10, moved), BASE_COMMIT)
        head = self.batch("head", mix({**SILENT, "case": moved}, 1), HEAD_COMMIT)
        argv = [
            "compare.py", base, head, "--gate", "--base-commit", BASE_COMMIT, "--head-commit", HEAD_COMMIT,
            "--base-catalog", self.files["known-failures.json"], "--base-runs", self.files["trunk-runs.json"],
            "--suite", "ci", "--config", "hook", "--profile", "carried-move",
        ]
        path = {"PATH": f"{self.tmp}:{os.environ['PATH']}"}
        with mock.patch.object(scoreboard, "UNSTABLE", frozenset({moved})), mock.patch.dict(os.environ, path), \
                mock.patch.object(sys, "argv", list(map(str, argv))), contextlib.redirect_stdout(io.StringIO()):
            self.assertNotIn(moved, {case.id for case in scoreboard.SUITES["ci"]("ebpf-lsm")})
            self.assertEqual(compare.main(), 1)

    def test_does_not_run_without_the_files_of_the_base(self):
        base = self.batch("base", rows("exact", 10), BASE_COMMIT)
        head = self.batch("head", rows("exact", 10), HEAD_COMMIT)
        result = self.run_gate(
            base, head, "--gate", "--base-commit", BASE_COMMIT, "--head-commit", HEAD_COMMIT, gate=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--gate needs --base-catalog and --base-runs", result.stderr)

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

    def test_finished_directories_need_a_selection_and_all_its_cases(self):
        base = self.batch("base", rows("exact", 10), BASE_COMMIT)
        head = self.batch("head", rows("exact", 10), HEAD_COMMIT)
        self.assertEqual(self.run_gate(base, head).returncode, 0)
        for selection in ((), self.SELECTION[:2], self.SELECTION[2:], ("--profile", "implicit")):
            with self.subTest(selection=selection):
                result = self.run_gate(base, head, selection=selection)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("--gate needs --suite and --config", result.stderr)
        result = self.run_gate(base, head, selection=self.SELECTION)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn(f"{base} does not hold the 29 selected case(s): 28 missing", result.stderr)
        # Both directories are checked.
        more = [*rows("exact", 10), *rows("exact", 10, "ebpf-lsm/nested/hook/off/0")]
        result = self.run_gate(base, self.batch("more", more, HEAD_COMMIT))
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("more does not hold the 1 selected case(s): 0 missing, 1 not selected", result.stderr)

    def test_a_case_unsupported_on_both_sides_is_no_pass(self):
        nested = "ebpf-lsm/nested/hook/off/0"
        selection = *self.ONE_CASE, "--profile", "nested"
        heading = "Not compared: 1 case(s) with runs that were unsupported on both sides in stage 1."
        for name, count in (("all", 10), ("one", 1)):
            with self.subTest(name):
                data = [*rows("exact", 10, nested), *rows("unsupported", count), *rows("exact", 10 - count)]
                base = self.batch(f"{name}-base", data, BASE_COMMIT)
                head = self.batch(f"{name}-head", data, HEAD_COMMIT)
                result = self.run_gate(base, head, selection=selection)
                self.assertEqual((result.returncode, result.stderr), (3, ""))
                self.assertIn(heading, result.stdout)
                self.assertIn(f"| `{CASE}` | {count} of 10 |", result.stdout)
                # Without --gate it is reported only.
                result = self.run_gate(base, head, gate=False)
                self.assertEqual(result.returncode, 0)
                self.assertIn(heading, result.stdout)
        # A loss in another case is still a loss.
        data = [*mix({**SILENT, "case": nested}, 1), *rows("unsupported", 10)]
        head = self.batch("worse", data, HEAD_COMMIT)
        self.assertEqual(self.run_gate(self.tmp / "all-base", head, selection=selection).returncode, 1)

    def test_warns_below_ten_repeats(self):
        base = self.batch("base", rows("exact", 3), BASE_COMMIT)
        head = self.batch("head", rows("exact", 3), HEAD_COMMIT)
        for gate in (True, False):
            self.assertIn("ran fewer than 10 times, the least 3", self.run_gate(base, head, gate=gate).stdout)


if __name__ == "__main__":
    unittest.main()
