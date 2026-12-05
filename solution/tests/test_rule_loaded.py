import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 9 — rule_loaded telemetry: count only matched load reasons."""
import os
import tempfile
import threading
import unittest
from unittest import mock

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

    def test_counter_bump_goes_through_update_meta(self):
        # PR review minor-2: the read-increment-write of meta.rule_loaded must
        # go through storage.update_meta (the .meta.lock RMW entry point), not
        # a raw unlocked write_meta.
        with tempfile.TemporaryDirectory() as td:
            seen = []
            real_update = storage.update_meta

            def recording(root, fn):
                seen.append(fn)
                return real_update(root, fn)

            with mock.patch.object(storage, "update_meta", side_effect=recording):
                rule_loaded.handle(
                    td, {"reason": "path_glob_match", "instruction_path": "CLAUDE.md"}
                )
            self.assertEqual(len(seen), 1)  # exactly one locked RMW
            self.assertEqual(self._counts(td), {"CLAUDE.md": 1})
            sample = {}
            seen[0](sample)  # the mutator itself increments the counted key
            self.assertEqual(sample.get("rule_loaded"), {"CLAUDE.md": 1})

    def test_concurrent_rule_loaded_increments_no_lost_update(self):
        # minor-2: two threads hammering the counter must not lose updates.
        # The unlocked read-modify-write could read the same pre-write value
        # and clobber; update_meta (flock) serializes each bump.
        with tempfile.TemporaryDirectory() as td:
            n = 50
            barrier = threading.Barrier(2)

            def worker():
                for _ in range(n):
                    barrier.wait()
                    rule_loaded.handle(
                        td,
                        {"reason": "path_glob_match", "instruction_path": "CLAUDE.md"},
                    )

            t1 = threading.Thread(target=worker)
            t2 = threading.Thread(target=worker)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            self.assertEqual(storage.read_meta(td).get("rule_loaded", {}).get("CLAUDE.md"), n * 2)


if __name__ == "__main__":
    unittest.main()
