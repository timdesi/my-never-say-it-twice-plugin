import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 9 — rule_loaded telemetry: count only matched load reasons."""
import os
import tempfile
import unittest

from lib import storage

import rule_loaded


class TestRuleLoaded(unittest.TestCase):
    def _counts(self, td):
        meta = storage.read_meta(td)
        return meta.get("rule_loaded", {})

    def test_counts_path_glob_match(self):
        with tempfile.TemporaryDirectory() as td:
            rule_loaded.handle(td, {"reason": "path_glob_match", "instruction_path": "CLAUDE.md"})
            rule_loaded.handle(td, {"reason": "path_glob_match", "instruction_path": "CLAUDE.md"})
            self.assertEqual(self._counts(td)["CLAUDE.md"], 2)

    def test_counts_nested_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            rule_loaded.handle(td, {"reason": "nested_traversal", "instruction_path": ".claude/rules/x.md"})
            self.assertEqual(self._counts(td)[".claude/rules/x.md"], 1)

    def test_init_reason_not_counted(self):
        with tempfile.TemporaryDirectory() as td:
            rule_loaded.handle(td, {"reason": "init", "instruction_path": "CLAUDE.md"})
            self.assertEqual(self._counts(td), {})

    def test_unknown_reason_not_counted(self):
        with tempfile.TemporaryDirectory() as td:
            rule_loaded.handle(td, {"reason": "auto", "instruction_path": "CLAUDE.md"})
            self.assertEqual(self._counts(td), {})

    def test_missing_path_not_counted(self):
        with tempfile.TemporaryDirectory() as td:
            rule_loaded.handle(td, {"reason": "path_glob_match"})
            self.assertEqual(self._counts(td), {})

    def test_absolute_in_project_stored_repo_relative(self):
        with tempfile.TemporaryDirectory() as td:
            path_abs = os.path.join(td, "CLAUDE.md")
            rule_loaded.handle(
                td, {"reason": "path_glob_match", "instruction_path": path_abs}
            )
            self.assertEqual(self._counts(td), {"CLAUDE.md": 1})

    def test_absolute_outside_project_stored_redacted_basename(self):
        # security-1-5: a personal /home/<user>/... instruction_path must never
        # persist as a meta.json key; outside the project it is reduced to the
        # redacted basename before it is stored.
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as home:
            personal = os.path.join(home, "alice", "notes.md")
            os.makedirs(os.path.dirname(personal))
            rule_loaded.handle(
                td, {"reason": "nested_traversal", "instruction_path": personal}
            )
            counts = self._counts(td)
            self.assertEqual(len(counts), 1)
            key = next(iter(counts))
            self.assertNotIn("alice", key)
            self.assertNotIn("/" + os.path.basename(home), key)
            self.assertEqual(key, "notes.md")


if __name__ == "__main__":
    unittest.main()
