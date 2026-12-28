# SPDX-License-Identifier: AGPL-3.0-or-later

import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from scoreboard import HERE


# A file has capabilities while FILE.caps exists. FILE.stuck cannot be cleared
# and FILE.unreadable cannot be queried.
FAKES = {
    "getcap": '[ ! -e "$1.unreadable" ] || exit 1\n[ ! -e "$1.caps" ] || echo "$1 cap_dac_read_search=ep"\n',
    "sudo": '[ "$1" != -n ] || shift\nexec "$@"\n',
    "setcap": '[ "$1" = -r ] && [ ! -e "$2.stuck" ] && rm "$2.caps"\n',
}


class ClearCapsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        for name, body in FAKES.items():
            (self.tmp / name).write_text(f"#!/bin/sh\n{body}")
            (self.tmp / name).chmod(0o755)
        self.helper, self.reader = (self.tmp / name for name in ("shit-helper", "shit-tree-dac"))
        for file in (self.helper, self.reader):
            file.touch()
            self.flag(file, "caps").touch()

    def flag(self, file, name):
        return self.tmp / f"{file.name}.{name}"

    def clear(self):
        return subprocess.run(
            [HERE / "clear-caps.sh", self.helper, self.reader, self.tmp / "absent"],
            env={**os.environ, "PATH": f"{self.tmp}:{os.environ['PATH']}"}, capture_output=True, text=True,
        )

    def test_clears_every_file(self):
        for _ in range(2):
            self.assertEqual(self.clear().returncode, 0)
            self.assertFalse(self.flag(self.helper, "caps").exists() or self.flag(self.reader, "caps").exists())

    def test_one_failure_does_not_leave_the_other_grant(self):
        for broken, other in ((self.helper, self.reader), (self.reader, self.helper)):
            for problem in ("stuck", "unreadable"):
                with self.subTest(broken=broken.name, problem=problem):
                    self.flag(broken, "caps").touch()
                    self.flag(other, "caps").touch()
                    self.flag(broken, problem).touch()
                    result = self.clear()
                    self.flag(broken, problem).unlink()
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(broken.name, result.stderr)
                    self.assertFalse(self.flag(other, "caps").exists())

    def test_the_workflow_uses_it(self):
        workflow = (HERE.parent.parent / ".github/workflows/differential-undo.yml").read_text()
        self.assertEqual(workflow.count("tests/diff/clear-caps.sh "), 2)
        self.assertNotIn("return 1", workflow)


if __name__ == "__main__":
    unittest.main()
