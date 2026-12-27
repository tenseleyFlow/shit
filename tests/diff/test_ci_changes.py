# SPDX-License-Identifier: AGPL-3.0-or-later

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from scoreboard import HERE, SUITES


CASE = "ebpf-lsm/carried-move/hook/off/0"


class CiChangesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base, self.head = (Path(tmp.name) / name / "tests/diff" for name in ("base", "head"))
        for directory in (self.base, self.head):
            directory.mkdir(parents=True)
            for file in HERE.iterdir():
                if file.suffix in (".py", ".json"):
                    shutil.copy(file, directory)
            self.set_counts(directory, 79, 0)

    def set_counts(self, directory, runs, once):
        file = directory / "trunk-runs.json"
        file.write_text(json.dumps({**json.loads(file.read_text()), CASE: {"runs": runs, "once": once}}))

    def report(self, tier="ebpf-lsm"):
        result = subprocess.run(
            [sys.executable, self.head / "ci_changes.py", "--tier", tier, self.base.parent.parent],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_names_every_case_that_new_counts_remove(self):
        output = self.report()
        count = int(re.search(r"(\d+) cases", output)[1])
        self.assertIn(f"{count} cases, {count} on the base: 0 removed, 0 added.", output)
        self.set_counts(self.head, 79, 2)
        output = self.report()
        self.assertIn(f"{count - 1} cases, {count} on the base: 1 removed, 0 added.", output)
        self.assertIn(f"| `{CASE}` | 0 of 79 | 2 of 79 |", output)
        self.assertNotIn(CASE, self.report("fanotify-perm"))

    def test_a_case_that_the_code_drops_is_named_too(self):
        code = self.head / "scoreboard.py"
        shape = "if in_ci_shape(c) and"
        code.write_text(code.read_text().replace(shape, f'{shape} c.profile != "mixed" and'))
        output = self.report("fanotify-perm")
        removed = [case.id for case in SUITES["ci"]("fanotify-perm") if case.profile == "mixed"]
        self.assertTrue(removed)
        self.assertEqual([case for case in removed if f"| `{case}` |" not in output], [])

    def test_a_base_without_the_set_is_said_so(self):
        (self.base / "scoreboard.py").write_text("")
        self.assertIn("The base has no list of CI cases to compare with.", self.report())


if __name__ == "__main__":
    unittest.main()
