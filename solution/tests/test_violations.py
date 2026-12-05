import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 7 — violation counters, pinned boundary, reset, expiry."""
import datetime
import os
import tempfile
import unittest

from lib import violations
from lib.rules import Rule


def rule(**kw):
    base = dict(id="r_1", text="Never run npm publish", forbid_text=["npm publish"], block_after=3)
    base.update(kw)
    return Rule(**base)


def day_age(days_ago):
    return (
        datetime.datetime.now() - datetime.timedelta(days=days_ago) - datetime.timedelta(hours=1)
    ).timestamp()


class TestCheckBoundary(unittest.TestCase):
    def test_first_through_third_remind_fourth_blocks(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(block_after=3)
            self.assertEqual(violations.check(td, r, True, tool="Bash")[0], "remind")
            self.assertEqual(violations.check(td, r, True, tool="Bash")[0], "remind")
            self.assertEqual(violations.check(td, r, True, tool="PowerShell")[0], "remind")
            mode, count = violations.check(td, r, True, tool="Bash")
            self.assertEqual((mode, count), ("block", 4))

    def test_counts_one_per_rule_regardless_of_tool(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(block_after=3)
            for tool in ("Edit", "Write", "Write", "Write"):
                mode, count = violations.check(td, r, True, tool=tool)
            self.assertEqual((mode, count), ("block", 4))

    def test_block_after_one_blocks_on_second(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(block_after=1)
            self.assertEqual(violations.check(td, r, True, tool="Edit")[0], "remind")
            mode, count = violations.check(td, r, True, tool="Edit")
            self.assertEqual((mode, count), ("block", 2))

    def test_non_violating_never_increments(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(block_after=3)
            for _ in range(5):
                self.assertEqual(violations.check(td, r, False, tool="Read")[0], "none")
            data = violations.read_violations(td)
            self.assertNotIn("r_1", data)

    def test_last_violating_tool_recorded(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule()
            violations.check(td, r, True, tool="Edit")
            violations.check(td, r, True, tool="Write")
            data = violations.read_violations(td)
            self.assertEqual(data["r_1"]["last_violating_tool"], "Write")
            self.assertEqual(data["r_1"]["mode"], "remind")

    def test_different_rule_independent_counters(self):
        with tempfile.TemporaryDirectory() as td:
            r1 = rule(id="r_a")
            r2 = rule(id="r_b")
            violations.check(td, r1, True, tool="Edit")
            violations.check(td, r1, True, tool="Edit")
            violations.check(td, r2, True, tool="Edit")
            data = violations.read_violations(td)
            self.assertEqual(data["r_a"]["count"], 2)
            self.assertEqual(data["r_b"]["count"], 1)


class TestResetAndExpiry(unittest.TestCase):
    def test_reset_rule(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule()
            violations.check(td, r, True, tool="Edit")
            violations.reset_rule(td, "r_1")
            self.assertNotIn("r_1", violations.read_violations(td))

    def test_expire_old_by_now(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule()
            violations.check(td, r, True, tool="Edit", now=day_age(10))
            violations.check(td, r2 := Rule(id="r_fresh", text="x"), True, tool="Edit")
            violations.expire_old(td, reset_days=7, now=day_age(1))
            data = violations.read_violations(td)
            self.assertNotIn("r_1", data)
            self.assertIn("r_fresh", data)

    def test_no_expiry_within_window(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule()
            violations.check(td, r, True, tool="Edit", now=day_age(2))
            violations.expire_old(td, reset_days=7, now=day_age(1))
            self.assertIn("r_1", violations.read_violations(td))


if __name__ == "__main__":
    unittest.main()
