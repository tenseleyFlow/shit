# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path
import tempfile
import unittest

from scoreboard import (
    FixtureIdentities, OutcomeResult, digest, gate_result, load_known, observation, observed_values,
)


FIXTURE = FixtureIdentities(1000, 100, 1, frozenset({2049}))
HOSTED = FixtureIdentities(1001, 1001, 4, frozenset({4097}))
VARIABLE_CASE = "ebpf-lsm/mixed/preload/off/19"
NOTE = "Two hasu runs recorded different partial restores."
OUTCOME_RULE = {"outcome": "wrong", "note": NOTE}
WRONG = {
    "outcome": "wrong",
    "undo_status": 0,
    "before_to_after": [{"path": "66696c65", "fields": ["content"]}],
    "post_to_after": [],
}


class KnownFailuresTest(unittest.TestCase):
    def load(self, issues):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known.json"
            path.write_text(json.dumps(issues))
            return load_known(path)

    def test_loads_exact_and_outcome_only_failures(self):
        exact = "a" * 64
        known = self.load({
            "297": {"exact-case": [exact]},
            "299": {VARIABLE_CASE: OUTCOME_RULE},
        })
        self.assertEqual(known, {
            "exact-case": {exact: {"issue": 297}},
            VARIABLE_CASE: OutcomeResult(299, NOTE),
        })

    def test_rejects_unscoped_or_ambiguous_rules(self):
        for issues in (
            {"299": {VARIABLE_CASE: ["*"]}},
            {"299": {VARIABLE_CASE: {}}},
            {"299": {"ebpf-lsm/mixed/preload/off/*": OUTCOME_RULE}},
            {"299": {VARIABLE_CASE: {"outcome": "exact", "note": NOTE}}},
            {"299": {VARIABLE_CASE: OUTCOME_RULE}, "297": {VARIABLE_CASE: ["a" * 64]}},
        ):
            with self.subTest(issues=issues), self.assertRaises(ValueError):
                self.load(issues)

    def test_outcome_only_failure_requires_an_issue_and_evidence(self):
        for issues in (
            {"": {VARIABLE_CASE: OUTCOME_RULE}},
            {"0": {VARIABLE_CASE: OUTCOME_RULE}},
            {"299": {VARIABLE_CASE: {"outcome": "wrong"}}},
            {"299": {VARIABLE_CASE: {"outcome": "wrong", "note": " "}}},
            {"299": {VARIABLE_CASE: {"outcome": "wrong", "note": "First run\nSecond run"}}},
        ):
            with self.subTest(issues=issues), self.assertRaises(ValueError):
                self.load(issues)

    def test_exact_gate_flags_improvement_and_different_damage(self):
        damaged = {"66696c65": {"content": "baseline-damage"}}
        fingerprint = digest(observation(WRONG, damaged, FIXTURE))
        known = {"case": {fingerprint: {"issue": 291}}}
        self.assertIsNone(gate_result("case", WRONG, damaged, known, FIXTURE)[1])
        regression = {"66696c65": {"content": "different-damage"}}
        self.assertIn("unrecognized", gate_result("case", WRONG, regression, known, FIXTURE)[1])
        self.assertIn("unrecognized", gate_result("another-case", WRONG, damaged, known, FIXTURE)[1])

        for outcome in ("exact", "dir-mtime", "refused"):
            with self.subTest(outcome=outcome):
                report = {"outcome": outcome}
                self.assertIn(f"observed {outcome}", gate_result("case", report, {}, known, None)[1])
                self.assertEqual(gate_result("another-case", report, {}, known, None), ({}, None))

    def test_outcome_only_gate_accepts_any_wrong_and_rejects_a_class_change(self):
        known = self.load({"299": {VARIABLE_CASE: OUTCOME_RULE}})
        for path, field in (("6f74686572", "content"), ("66696c65", "mode")):
            with self.subTest(path=path, field=field):
                report = {**WRONG, "before_to_after": [{"path": path, "fields": [field]}]}
                after = {path: {field: "changed"}}
                entry, problem = gate_result(VARIABLE_CASE, report, after, known, FIXTURE)
                self.assertIsNone(problem)
                self.assertEqual(entry["issue"], 299)
                self.assertEqual(entry["note"], NOTE)
                self.assertIn("unrecognized", gate_result(
                    "ebpf-lsm/mixed/preload/on/19", report, after, known, FIXTURE
                )[1])
        for outcome in ("exact", "dir-mtime", "refused"):
            with self.subTest(outcome=outcome):
                _, problem = gate_result(VARIABLE_CASE, {"outcome": outcome}, {}, known, None)
                self.assertIn(f"observed {outcome}", problem)

    def test_exact_results_keep_individual_issues_and_reject_a_third_result(self):
        def after(content):
            return {"66696c65": {"content": content}}

        issues = {}
        for issue, content in ((296, "walk cap"), (311, "double unlink")):
            signature = digest(observation(WRONG, after(content), FIXTURE))
            issues[str(issue)] = {"case": {"fingerprints": [signature], "note": content}}
        known = self.load(issues)

        for issue, content in ((296, "walk cap"), (311, "double unlink")):
            with self.subTest(issue=issue):
                entry, problem = gate_result("case", WRONG, after(content), known, FIXTURE)
                self.assertIsNone(problem)
                self.assertEqual(entry["issue"], issue)
                self.assertEqual(entry["note"], content)

        _, problem = gate_result("case", WRONG, after("third result"), known, FIXTURE)
        self.assertIn("unrecognized wrong result", problem)
        with self.assertRaises(ValueError):
            self.load({"": issues["311"]})

    def test_owner_uses_the_pre_command_fixture_uid(self):
        self.assertEqual(observed_values({"uid": 1000}, ["uid"], FIXTURE), {"uid": "fixture-owner"})
        self.assertEqual(observed_values({"uid": 1001}, ["uid"], HOSTED), {"uid": "fixture-owner"})
        self.assertEqual(observed_values({"uid": 1000}, ["uid"], HOSTED), {"uid": "other-user"})

    def test_group_distinguishes_fixture_second_and_other_groups(self):
        for fixture, group, expected in (
            (FIXTURE, 100, "fixture-group"), (HOSTED, 1001, "fixture-group"),
            (FIXTURE, 1, "fixture-second-group"), (HOSTED, 4, "fixture-second-group"),
            (FIXTURE, 4, "other-group"), (HOSTED, 1, "other-group"),
        ):
            with self.subTest(fixture=fixture, group=group):
                self.assertEqual(observed_values({"gid": group}, ["gid"], fixture), {"gid": expected})

    def test_device_distinguishes_fixture_other_and_missing_devices(self):
        for fixture, device, expected in (
            (FIXTURE, 2049, "fixture-device"), (HOSTED, 4097, "fixture-device"),
            (FIXTURE, 4097, "other-device"), (HOSTED, 2049, "other-device"),
            (FIXTURE, None, None),
        ):
            with self.subTest(fixture=fixture, device=device):
                self.assertEqual(observed_values({"rdev": device}, ["rdev"], fixture), {"rdev": expected})

    def test_fixture_identities_use_the_baseline_and_logged_chown_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "before.json").write_text(json.dumps({
                "2e": {"uid": 1000, "gid": 100, "rdev": None},
                "646576": {"uid": 10, "gid": 20, "rdev": 2049},
            }))
            (case / "mutations.jsonl").write_text(json.dumps({
                "operation": "chown", "args": ["other-0", "uid=-1", "gid=1"],
            }))
            self.assertEqual(FixtureIdentities.from_case(case), FIXTURE)

    def test_added_entries_keep_values_and_normalize_timestamps_and_tmpfile_names(self):
        def fingerprint(path, mtime, mode):
            name = path.encode().hex()
            report = {**WRONG, "post_to_after": [{"path": name, "fields": ["added"]}]}
            after = {"66696c65": {"content": "damage"}, name: {
                "kind": "file", "mode": mode, "mtime": mtime, "links": [name],
                "xattrs": {"75": "76"}, "acl": {},
            }}
            return digest(observation(report, after, FIXTURE))

        original = fingerprint("#12 (deleted)", [11, 12], 0o640)
        self.assertEqual(original, fingerprint("#99 (deleted)", [21, 22], 0o640))
        self.assertNotEqual(original, fingerprint("#99 (deleted)", [21, 22], 0o600))


if __name__ == "__main__":
    unittest.main()
