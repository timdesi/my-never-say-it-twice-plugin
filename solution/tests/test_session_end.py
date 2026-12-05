import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 9 — session_end logic: raw-log rollover + meta compaction (no wall clock)."""
import os
import tempfile
import unittest

from lib import capture, storage

import session_end


class TestSessionEnd(unittest.TestCase):
    def test_rolls_raw_decisions_over_caps(self):
        with tempfile.TemporaryDirectory() as td:
            mem = os.path.join(td, ".claude", "project-memory", "raw")
            os.makedirs(mem, exist_ok=True)
            path = os.path.join(mem, "decisions.jsonl")
            for i in range(20):
                storage.append_jsonl(path, {"i": i})
            # Force a tiny cap so the handler drops most rows.
            session_end.RAW_DECISIONS_MAX_LINES = 5
            try:
                session_end.handle(td, {"session_id": "s1"})
            finally:
                session_end.RAW_DECISIONS_MAX_LINES = 5000
            rows = storage.read_jsonl(path)
            self.assertEqual(len(rows), 5)
            self.assertEqual([r["i"] for r in rows], list(range(15, 20)))

    def test_rolls_raw_failures_over_caps(self):
        with tempfile.TemporaryDirectory() as td:
            mem = os.path.join(td, ".claude", "project-memory", "raw")
            os.makedirs(mem, exist_ok=True)
            path = os.path.join(mem, "failures.jsonl")
            for i in range(10):
                storage.append_jsonl(path, {"i": i})
            session_end.RAW_FAILURES_MAX_LINES = 3
            try:
                session_end.handle(td, {"session_id": "s1"})
            finally:
                session_end.RAW_FAILURES_MAX_LINES = 3000
            rows = storage.read_jsonl(path)
            self.assertEqual(len(rows), 3)

    def test_compacts_other_sessions_markers(self):
        with tempfile.TemporaryDirectory() as td:
            meta = {
                "remind_shown": {"s1": {"r_a": True}, "s2": {"r_b": True}},
                "proposals_shown": {"s1": True, "s3": True},
            }
            storage.write_meta(td, meta)
            session_end.handle(td, {"session_id": "s1"})
            meta = storage.read_meta(td)
            self.assertEqual(meta["remind_shown"], {"s1": {"r_a": True}})
            self.assertEqual(meta["proposals_shown"], {"s1": True})

    def test_empty_meta_is_noop(self):
        with tempfile.TemporaryDirectory() as td:
            session_end.handle(td, {"session_id": "s1"})
            self.assertEqual(storage.read_meta(td), {})

    def test_resets_rule_loaded_at_session_boundary(self):
        # fit-1-2: re-load telemetry should reflect only in-session re-loads, so
        # a cumulative counter can never trip native-enforcement proposals on
        # one-off loads across many sessions.
        with tempfile.TemporaryDirectory() as td:
            storage.write_meta(
                td, {"rule_loaded": {"CLAUDE.md": 3, ".claude/rules/x.md": 1}}
            )
            session_end.handle(td, {"session_id": "s1"})
            self.assertEqual(storage.read_meta(td).get("rule_loaded"), {})


if __name__ == "__main__":
    unittest.main()
