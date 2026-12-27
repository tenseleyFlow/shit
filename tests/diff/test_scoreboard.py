# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path
import tempfile
import unittest

from scoreboard import gate_result, load_known


class KnownFailuresTest(unittest.TestCase):
    def load(self, issues):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known.json"
            path.write_text(json.dumps(issues))
            return load_known(path)

    def test_loads_exact_and_variable_fingerprints(self):
        exact = "successful:2e=mode:"
        known, variable = self.load({
            "297": {"exact-case": [exact]},
            "299": {"variable-case": ["*"]},
        })
        self.assertEqual(known, {("exact-case", exact): 297})
        self.assertEqual(variable, {"variable-case": 299})

    def test_rejects_ambiguous_or_malformed_variable_entries(self):
        for issues in (
            {"299": {"case": "*"}},
            {"299": {"case": ["*", "successful:2e=mode:"]}},
            {"299": {"case": ["*", "*"]}},
            {"299": {"case": ["*"]}, "297": {"case": ["*"]}},
            {"299": {"case": ["*"]}, "297": {"case": ["successful:2e=mode:"]}},
        ):
            with self.subTest(issues=issues), self.assertRaises(ValueError):
                self.load(issues)

    def test_gate_requires_wrong_for_variable_case(self):
        wrong = {
            "outcome": "wrong",
            "undo_status": 0,
            "before_to_after": [{"path": "2e", "fields": ["mode"]}],
            "post_to_after": [],
        }
        known = {("exact-case", "successful:2e=mode:"): 297}
        variable = {"variable-case": 299}
        metadata, problem = gate_result("variable-case", wrong, known, variable)
        self.assertEqual(metadata, {"signature": "successful:2e=mode:", "issue": 299})
        self.assertIsNone(problem)
        self.assertIsNone(gate_result("exact-case", wrong, known, variable)[1])

        different_wrong = {**wrong, "undo_status": 1}
        self.assertIsNone(gate_result("variable-case", different_wrong, known, variable)[1])
        _, problem = gate_result("exact-case", different_wrong, known, variable)
        self.assertIn("new wrong result", problem)

        for outcome in ("exact", "dir-mtime", "refused"):
            with self.subTest(outcome=outcome):
                report = {"outcome": outcome}
                metadata, problem = gate_result("variable-case", report, known, variable)
                self.assertEqual(metadata, {"issue": 299})
                self.assertIn(f"observed {outcome}", problem)
                self.assertEqual(gate_result("exact-case", report, known, variable), ({}, None))


if __name__ == "__main__":
    unittest.main()
