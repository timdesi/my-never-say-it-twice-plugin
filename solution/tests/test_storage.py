import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Atomic writes, JSONL append/lock, and cap enforcement (I-3, I-7)."""
import json
import os
import tempfile
import threading
import unittest

from lib import storage


class TestReadWriteJson(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "rules.json")
            storage.write_json_atomic(p, {"a": 1})
            self.assertEqual(storage.read_json(p), {"a": 1})

    def test_missing_returns_default(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(storage.read_json(os.path.join(td, "nope.json")))
            self.assertEqual(
                storage.read_json(os.path.join(td, "nope.json"), default=[]), []
            )

    def test_broken_file_returns_default(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "x.json")
            with open(p, "w") as fh:
                fh.write("not json{{{")
            self.assertEqual(storage.read_json(p, default="d"), "d")

    def test_atomic_write_keeps_previous_on_failure(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "rules.json")
            storage.write_json_atomic(p, {"v": "original"})
            with open(p) as fh:
                original = fh.read()
            # Simulate a crash mid-write: os.replace raises.
            real_replace = os.replace
            try:
                os.replace = lambda *a, **k: (_ for _ in ()).throw(OSError("boom"))
                with self.assertRaises(OSError):
                    storage.write_json_atomic(p, {"v": "replacement"})
            finally:
                os.replace = real_replace
            with open(p) as fh:
                self.assertEqual(fh.read(), original)
            # No stray temp file left behind.
            leftovers = [f for f in os.listdir(td) if f.startswith(".tmp-")]
            self.assertEqual(leftovers, [])

    def test_nested_dirs_created(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "state", "meta.json")
            storage.write_json_atomic(p, {"k": "v"})
            self.assertTrue(os.path.isfile(p))


class TestJsonlAppend(unittest.TestCase):
    def test_append_read_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "raw", "d.jsonl")
            storage.append_jsonl(p, {"n": 1})
            storage.append_jsonl(p, {"n": 2})
            rows = storage.read_jsonl(p)
            self.assertEqual([r["n"] for r in rows], [1, 2])

    def test_missing_jsonl_is_empty(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(storage.read_jsonl(os.path.join(td, "no.jsonl")), [])

    def test_lock_serializes_two_appenders(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "raw", "d.jsonl")
            seen = []
            errors = []

            def worker(start):
                try:
                    for i in range(50):
                        storage.append_jsonl(p, {"w": start, "i": i})
                except Exception as exc:  # pragma: no cover - failure path
                    errors.append(exc)

            t1 = threading.Thread(target=worker, args=(1,))
            t2 = threading.Thread(target=worker, args=(2,))
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            self.assertEqual(errors, [])
            rows = storage.read_jsonl(p)
            self.assertEqual(len(rows), 100)
            # Every written row is structurally intact (each line parses).
            with open(p) as fh:
                for line in fh:
                    json.loads(line)


class TestReviewLockReentrant(unittest.TestCase):
    """Minor C: review_lock is thread-aware re-entrant so a same-thread
    nesting (run_review holding it while a proposals writer takes it again)
    completes instead of self-deadlocking on a second flock of a fresh FD."""

    def test_review_lock_nests_same_thread(self):
        with tempfile.TemporaryDirectory() as td:
            with storage.review_lock(td):
                with storage.review_lock(td):
                    pass
            # Deeply nested too.
            with storage.review_lock(td):
                with storage.review_lock(td):
                    with storage.review_lock(td):
                        pass


class TestEnforceCaps(unittest.TestCase):
    def test_drops_oldest_by_line_count(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "d.jsonl")
            for i in range(5):
                storage.append_jsonl(p, {"i": i})
            dropped = storage.enforce_caps(p, max_lines=3)
            self.assertEqual(dropped, 2)
            rows = storage.read_jsonl(p)
            self.assertEqual([r["i"] for r in rows], [2, 3, 4])

    def test_drops_oldest_by_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "d.jsonl")
            # Each row is well under the cap, so enforcement can always reach
            # the cap exactly (each individual line fits within max_bytes).
            for i in range(4):
                storage.append_jsonl(p, {"i": i, "pad": "x" * 40})
            storage.enforce_caps(p, max_bytes=100)
            rows = storage.read_jsonl(p)
            # The newest rows survive; the oldest are dropped first.
            self.assertTrue(rows)
            with open(p) as fh:
                body = fh.read()
            self.assertLessEqual(len(body.encode("utf-8")), 100)

    def test_missing_file_is_noop(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(storage.enforce_caps(os.path.join(td, "x")), 0)

    def test_under_caps_is_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "d.jsonl")
            for i in range(2):
                storage.append_jsonl(p, {"i": i})
            self.assertEqual(storage.enforce_caps(p, max_lines=10, max_bytes=100000), 0)
            self.assertEqual(len(storage.read_jsonl(p)), 2)


if __name__ == "__main__":
    unittest.main()
