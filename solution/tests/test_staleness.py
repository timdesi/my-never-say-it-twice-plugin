import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 5 — staleness and retirement (job 2)."""
import datetime
import os
import tempfile
import unittest
from unittest import mock

from lib import staleness
from lib.rules import Rule


def rule(**kw):
    base = dict(id="r_x", text="a rule")
    base.update(kw)
    return Rule(**base)


def utc_ts(y, mo, d, h=0):
    return datetime.datetime(y, mo, d, h, tzinfo=datetime.timezone.utc).timestamp()


class TestUntilDate(unittest.TestCase):
    def test_not_done_before_date(self):
        r = rule(until="date:2030-01-01")
        self.assertFalse(staleness.until_satisfied("/p", r, now=utc_ts(2026, 12, 5)))

    def test_done_on_and_after_date(self):
        r = rule(until="date:2026-12-05")
        self.assertTrue(staleness.until_satisfied("/p", r, now=utc_ts(2026, 12, 5)))
        self.assertTrue(staleness.until_satisfied("/p", r, now=utc_ts(2026, 12, 6)))

    def test_utc_boundary_is_machine_independent(self):
        r = rule(until="date:2026-12-05")
        # 2026-12-05 23:00 UTC-8 is 2026-12-06 07:00 UTC: passed.
        # A local-time implementation would misjudge this; we pin UTC.
        self.assertTrue(staleness.until_satisfied("/p", r, now=utc_ts(2026, 12, 6, 7)))


class TestUntilFile(unittest.TestCase):
    def test_done_when_file_disappears(self):
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "legacy.js")
            with open(target, "w") as fh:
                fh.write("x")
            r = rule(until="file:" + "legacy.js")
            self.assertFalse(staleness.until_satisfied(td, r))
            os.unlink(target)
            self.assertTrue(staleness.until_satisfied(td, r))

    def test_invalid_until_is_not_satisfied(self):
        r = rule(until="bogus")
        with tempfile.TemporaryDirectory() as td:
            self.assertFalse(staleness.until_satisfied(td, r))

    def test_missing_file_target_still_done(self):
        # The correct meaning of "until X is gone": a genuinely missing
        # file: target stays "done". The plugin simply never fabricates such
        # a target for an unresolvable merge phrase (PR #1), so a "done" here
        # is intentional, not a bug to "fix" into unsatisfied.
        with tempfile.TemporaryDirectory() as td:
            r = rule(until="file:" + "ghost.py")
            self.assertTrue(staleness.until_satisfied(td, r))
            status, _ = staleness.evaluate_rule(td, r)
            self.assertEqual(status, "done")


class TestUntilSymbol(unittest.TestCase):
    def test_done_when_symbol_absent(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(until="symbol:" + "generateTypes")
            with open(os.path.join(td, "a.py"), "w") as fh:
                fh.write("x = 1\n")
            self.assertTrue(staleness.until_satisfied(td, r))
            with open(os.path.join(td, "a.py"), "w") as fh:
                fh.write("def generateTypes():\n    pass\n")
            self.assertFalse(staleness.until_satisfied(td, r))


class TestSymbolScanSafety(unittest.TestCase):
    """correctness-2-2 / correctness-2-3: the symbol scan's tri-state and its
    refusal to follow symlinks or open non-regular files."""

    def test_budget_exhaustion_is_unknown_not_absent(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "a.py"), "w") as fh:
                fh.write("def generateTypes():\n    pass\n")
            # The scan never even started (budget already spent): the symbol is
            # NOT confidently missing, so the answer is unknown (None).
            self.assertIsNone(
                staleness.symbol_mentioned(td, "generateTypes", max_files=0)
            )
            # With a normal budget the scan completes and finds it.
            self.assertTrue(staleness.symbol_mentioned(td, "generateTypes"))

    def test_unknown_scan_does_not_retire_symbol_rule(self):
        # A budget-exhausted scan is not evidence the symbol is gone: neither
        # of the two retirement gates (stale evaluate, done until_satisfied)
        # may fire on None.
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(staleness, "symbol_mentioned", return_value=None):
                status, _ = staleness.evaluate_rule(td, rule(symbols=["generateTypes"]))
                self.assertEqual(status, "ok")
                self.assertFalse(
                    staleness.until_satisfied(td, rule(until="symbol:" + "generateTypes"))
                )

    def test_scan_skips_symlink_never_follows_out_of_root(self):
        # correctness-2-3: a symlink to a file outside the scanned root must be
        # skipped (lstat, not full-stat), or the scan could leak a defined
        # symbol from outside the project.
        if not hasattr(os, "symlink"):
            self.skipTest("no symlink support")
        with tempfile.TemporaryDirectory() as outer:
            root = os.path.join(outer, "proj")
            os.makedirs(root)
            outside = os.path.join(outer, "outside.py")
            with open(outside, "w") as fh:
                fh.write("def onlyOutsideTarget():\n    pass\n")
            with open(os.path.join(root, "a.py"), "w") as fh:
                fh.write("x = 1\n")
            os.symlink(outside, os.path.join(root, "link.py"))
            self.assertFalse(
                staleness.symbol_mentioned(root, "onlyOutsideTarget", max_files=10)
            )

    def test_scan_skips_fifo_without_opening(self):
        # correctness-2-3: opening a FIFO for reading would block; the scan
        # must lstat and skip non-regular files instead.
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo support")
        with tempfile.TemporaryDirectory() as td:
            os.mkfifo(os.path.join(td, "pipe"))
            with open(os.path.join(td, "a.py"), "w") as fh:
                fh.write("x = 1\n")
            self.assertFalse(
                staleness.symbol_mentioned(td, "neverInAFifo", max_files=10)
            )


class TestEvaluateRule(unittest.TestCase):
    def test_ref_removed_is_stale(self):
        with tempfile.TemporaryDirectory() as td:
            ref = os.path.join(td, "src", "gen.py")
            os.makedirs(os.path.dirname(ref))
            with open(ref, "w") as fh:
                fh.write("x")
            r = rule(refs=["src/gen.py"])
            self.assertEqual(staleness.evaluate_rule(td, r), ("ok", ""))
            os.unlink(ref)
            status, reason = staleness.evaluate_rule(td, r)
            self.assertEqual(status, "stale")
            self.assertIn("gen.py", reason)

    def test_symbol_missing_is_stale(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(symbols=["generateTypes", "generateMore"])
            with open(os.path.join(td, "a.py"), "w") as fh:
                fh.write("def generateTypes():\n    pass\n")
                fh.write("def generateMore():\n    pass\n")
            self.assertEqual(staleness.evaluate_rule(td, r), ("ok", ""))
            with open(os.path.join(td, "a.py"), "w") as fh:
                fh.write("def unrelated():\n    pass\n")
            status, reason = staleness.evaluate_rule(td, r)
            self.assertEqual(status, "stale")
            self.assertIn("generateTypes", reason)

    def test_until_satisfied_is_done_even_with_refs(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(until="date:2026-12-05", refs=["definitely/missing.py"])
            status, reason = staleness.evaluate_rule(td, r, now=utc_ts(2026, 12, 6))
            self.assertEqual(status, "done")
            self.assertIn("until", reason)

    def test_all_ok(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "keep.py"), "w") as fh:
                fh.write("def present():\n    pass\n")
            r = rule(refs=["keep.py"], symbols=["present"], until="")
            self.assertEqual(staleness.evaluate_rule(td, r), ("ok", ""))


class TestUpdateStatuses(unittest.TestCase):
    def test_persists_status_changes(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(
                id="r_1",
                text="use the generator",
                refs=["src/gen.py"],
                until="date:2026-12-05",
            )
            from lib import rules as rules_mod

            rules_mod.save_rules(td, [r])
            changes = staleness.update_statuses(td, [r], now=utc_ts(2026, 12, 6))
            self.assertEqual(changes, [("r_1", "done")])
            self.assertEqual(r.status, "done")
            reloaded = rules_mod.load_rules(td)
            self.assertEqual(reloaded[0].status, "done")

    def test_no_change_no_write(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(id="r_1", text="fine", refs=["nope/missing.py"], status="active")
            from lib import rules as rules_mod

            rules_mod.save_rules(td, [r])
            changes = staleness.update_statuses(td, [r])
            self.assertEqual(changes, [("r_1", "stale")])
            # Rule already stale -> no further change.
            changes2 = staleness.update_statuses(td, [r])
            self.assertEqual(changes2, [])

    def test_scan_skips_memory_dir(self):
        with tempfile.TemporaryDirectory() as td:
            mem = os.path.join(td, ".claude", "project-memory", "raw")
            os.makedirs(mem)
            with open(os.path.join(mem, "d.jsonl"), "w") as fh:
                fh.write('{"text": "the symbol appears here only"}\n')
            r = rule(symbols=["clearlyOnlyInMemory"])
            # The symbol only exists in the memory dir -> treated as missing.
            status, _ = staleness.evaluate_rule(td, r)
            self.assertEqual(status, "stale")

    def test_skip_ids_skips_evaluation_keeps_full_list(self):
        # Finding #2: the staleness pass must never be handed a filtered rule
        # subset (its internal save_rules would then persist only that subset
        # and silently delete the skipped rules). skip_ids skips only the
        # evaluation of the named rules and keeps the full list in the save.
        with tempfile.TemporaryDirectory() as td:
            r_new = rule(id="r_new", text="brand new",
                         refs=["nope/missing.py"], status="active")
            r_old = rule(id="r_old", text="pre existing",
                         refs=["also/missing.py"], status="active")
            from lib import rules as rules_mod

            rules_mod.save_rules(td, [r_new, r_old])
            changes = staleness.update_statuses(
                td, [r_new, r_old], skip_ids={"r_new"}
            )
            # The skipped rule is not evaluated (stays active); the other is.
            self.assertEqual(changes, [("r_old", "stale")])
            self.assertEqual(r_new.status, "active")
            self.assertEqual(r_old.status, "stale")
            # The full list is persisted, never a filtered subset.
            reloaded = rules_mod.load_rules(td)
            self.assertEqual([r.id for r in reloaded], ["r_new", "r_old"])


if __name__ == "__main__":
    unittest.main()
