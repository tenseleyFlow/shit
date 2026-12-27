# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path
import tempfile
import unittest

from scoreboard import digest, gate_result, load_known, observation


VARIABLE_CASE = "ebpf-lsm/mixed/preload/off/19"
BOUNDS = {"before_to_after": {"66696c65": ["content"]}, "post_to_after": {}}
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

    def test_loads_exact_and_bounded_fingerprints(self):
        exact = "a" * 64
        known = self.load({
            "297": {"exact-case": [exact]},
            "299": {VARIABLE_CASE: BOUNDS},
        })
        self.assertEqual(known, {"exact-case": (297, [exact]), VARIABLE_CASE: (299, BOUNDS)})

    def test_rejects_unscoped_or_ambiguous_rules(self):
        for issues in (
            {"299": {VARIABLE_CASE: ["*"]}},
            {"299": {VARIABLE_CASE: {}}},
            {"299": {"another-case": BOUNDS}},
            {"297": {VARIABLE_CASE: BOUNDS}},
            {"299": {VARIABLE_CASE: BOUNDS}, "297": {VARIABLE_CASE: ["a" * 64]}},
        ):
            with self.subTest(issues=issues), self.assertRaises(ValueError):
                self.load(issues)

    def test_exact_gate_flags_improvement_and_different_damage(self):
        damaged = {"66696c65": {"content": "baseline-damage"}}
        fingerprint = digest(observation(WRONG, damaged))
        known = {"case": (291, [fingerprint])}
        self.assertIsNone(gate_result("case", WRONG, damaged, known)[1])
        regression = {"66696c65": {"content": "different-damage"}}
        self.assertIn("unrecognized", gate_result("case", WRONG, regression, known)[1])
        self.assertIn("unrecognized", gate_result("another-case", WRONG, damaged, known)[1])

        for outcome in ("exact", "dir-mtime", "refused"):
            with self.subTest(outcome=outcome):
                report = {"outcome": outcome}
                self.assertIn(f"observed {outcome}", gate_result("case", report, {}, known)[1])
                self.assertEqual(gate_result("another-case", report, {}, known), ({}, None))

    def test_bounded_gate_flags_improvement_and_unrelated_damage(self):
        known = {VARIABLE_CASE: (299, BOUNDS)}
        damaged = {"66696c65": {"content": "new-damage"}}
        self.assertIsNone(gate_result(VARIABLE_CASE, WRONG, damaged, known)[1])
        self.assertIn("observed exact", gate_result(
            VARIABLE_CASE, {"outcome": "exact"}, {}, known
        )[1])
        for path, field in (("6f74686572", "content"), ("66696c65", "mode")):
            with self.subTest(path=path, field=field):
                report = {**WRONG, "before_to_after": [{"path": path, "fields": [field]}]}
                self.assertIn("unexpected changes", gate_result(
                    VARIABLE_CASE, report, {path: {field: "changed"}}, known
                )[1])

    def test_added_entries_keep_values_and_normalize_timestamps_and_tmpfile_names(self):
        def fingerprint(path, mtime, mode):
            name = path.encode().hex()
            report = {**WRONG, "post_to_after": [{"path": name, "fields": ["added"]}]}
            after = {"66696c65": {"content": "damage"}, name: {
                "kind": "file", "mode": mode, "mtime": mtime, "links": [name],
                "xattrs": {"75": "76"}, "acl": {},
            }}
            return digest(observation(report, after))

        original = fingerprint("#12 (deleted)", [11, 12], 0o640)
        self.assertEqual(original, fingerprint("#99 (deleted)", [21, 22], 0o640))
        self.assertNotEqual(original, fingerprint("#99 (deleted)", [21, 22], 0o600))


if __name__ == "__main__":
    unittest.main()
