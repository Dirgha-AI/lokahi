# -*- coding: utf-8 -*-
"""WP-00 no-mocks guard: the guard script is itself tested so a broken guard
cannot silently pass every pull request."""
from __future__ import annotations

import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "check-no-mocks.sh")


class TestCheckNoMocks(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            ["bash", SCRIPT, *args], cwd=ROOT, capture_output=True, text=True, timeout=60
        )

    def test_self_test_catches_planted_mock(self):
        result = self._run("--self-test")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("self-test passed", result.stdout)

    def test_protected_paths_are_clean(self):
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("clean", result.stdout)


if __name__ == "__main__":
    unittest.main()
