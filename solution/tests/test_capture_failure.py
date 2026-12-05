import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 6 — capture_failure entry point (redacted failure capture)."""
import os
import tempfile
import unittest

import capture_failure


def s(prefix, body, suffix=""):
    return "".join((prefix, body, suffix))


class TestCaptureFailure(unittest.TestCase):
    def test_bash_failure_stores_redacted_command(self):
        with tempfile.TemporaryDirectory() as td:
            token = s("t", "u" * 40)
            data = {
                "tool_name": "Bash",
                "tool_input": {"command": "deploy --token " + token + " --force"},
                "error": "Error: 1 test failed\n  details",
                "is_interrupt": False,
                "session_id": "s1",
            }
            capture_failure.handle(td, data)
            rows = _read_failures(td)
            self.assertEqual(len(rows), 1)
            self.assertNotIn(token, rows[0]["command"])
            self.assertEqual(rows[0]["tool_name"], "Bash")
            self.assertEqual(len(rows[0]["signature"]), 16)

    def test_is_interrupt_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            data = {
                "tool_name": "Bash",
                "tool_input": {"command": "npm test"},
                "error": "interrupted",
                "is_interrupt": True,
                "session_id": "s1",
            }
            capture_failure.handle(td, data)
            self.assertEqual(_read_failures(td), [])

    def test_home_path_redacted_in_file_path(self):
        with tempfile.TemporaryDirectory() as td:
            personal = "/".join(("/home", "bob", "proj", "x.py"))
            data = {
                "tool_name": "Write",
                "tool_input": {"file_path": personal},
                "error": "permission denied",
                "is_interrupt": False,
                "session_id": "s1",
            }
            capture_failure.handle(td, data)
            rows = _read_failures(td)
            self.assertNotIn("/home/bob", rows[0]["file_path"])

    def test_colon_less_secret_shaped_error_is_redacted(self):
        # A CLI that prints a bare sk-… token with no colon must not survive
        # into failures.jsonl nor a distilled learning rule (security-1-1 /
        # R-qa-8). Two identical failures so a learning rule would be built.
        with tempfile.TemporaryDirectory() as td:
            token = "sk-" + "m" * 30
            for _ in range(2):
                capture_failure.handle(
                    td,
                    {"tool_name": "Bash",
                     "tool_input": {"command": "npm run deploy"},
                     "error": token, "is_interrupt": False, "session_id": "s1"},
                )
            rows = _read_failures(td)
            self.assertEqual(len(rows), 2)
            blob = " ".join(str(r) for r in rows)
            self.assertNotIn(token, blob)

    def test_list_file_path(self):
        with tempfile.TemporaryDirectory() as td:
            data = {
                "tool_name": "Edit",
                "tool_input": {"file_path": ["a.py", "b.py"]},
                "error": "failed",
                "is_interrupt": False,
                "session_id": "s1",
            }
            capture_failure.handle(td, data)
            rows = _read_failures(td)
            self.assertIn("a.py", rows[0]["file_path"])
            self.assertIn("b.py", rows[0]["file_path"])


def _read_failures(td):
    from lib import storage

    return storage.read_jsonl(
        os.path.join(td, ".claude", "project-memory", "raw", "failures.jsonl")
    )


if __name__ == "__main__":
    unittest.main()
