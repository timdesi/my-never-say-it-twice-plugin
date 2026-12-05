import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 8 — proposals: managed block, replace_line, expiry (I-8)."""
import unittest

from lib import proposals
from lib.rules import NSIT_END, NSIT_START


MD = (
    "# Repo\n"
    "Some intro.\n"
    + NSIT_START
    + "\n"
    "- keep generated files out of git\n"
    + NSIT_END
    + "\n"
    "Unmanaged trailing line.\n"
)


class TestManagedBlock(unittest.TestCase):
    def test_parses_block(self):
        prefix, inner, suffix = proposals.managed_block(MD)
        self.assertTrue(prefix.endswith(NSIT_START))
        self.assertIn("- keep generated files out of git", inner)
        self.assertTrue(suffix.startswith(NSIT_END))
        self.assertIn("Unmanaged trailing line.", suffix)

    def test_missing_markers_returns_none(self):
        self.assertIsNone(proposals.managed_block("# no block here\n"))

    def test_partial_marker_returns_none(self):
        self.assertIsNone(proposals.managed_block("# " + NSIT_START + " no end\n"))


class TestApplyAddStaysInBlock(unittest.TestCase):
    def test_add_inserts_inside_block_only(self):
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="add", section="managed block",
            content="- run the linter\n", review_count=1,
        )
        out = proposals.apply_proposal(MD, p)
        # New line sits between the markers.
        self.assertLess(out.index("- run the linter"),
                        out.index(NSIT_END))
        self.assertGreater(out.index("- run the linter"),
                           out.index(NSIT_START))
        # Unmanaged trailing line is untouched, exactly once.
        self.assertEqual(out.count("Unmanaged trailing line."), 1)
        # Markers preserved exactly once.
        self.assertEqual(out.count(NSIT_START), 1)
        self.assertEqual(out.count(NSIT_END), 1)

    def test_replace_removes_target_line_inside_block(self):
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="replace", section="managed block",
            target_line="- keep generated files out of git",
            content="- always keep generated files out of git\n", review_count=1,
        )
        out = proposals.apply_proposal(MD, p)
        self.assertNotIn("- keep generated files out of git", out)
        self.assertIn("- always keep generated files out of git", out)
        self.assertIn("Unmanaged trailing line.", out)

    def test_replace_rstrips_trailing_newline_in_target(self):
        # PR #4 hardening: a replace target carrying a trailing newline must
        # still remove the line (currently a silent no-op in the replace
        # branch, which only the remove/replace_line branches rstrip).
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="replace", section="managed block",
            target_line="- keep generated files out of git\n",
            content="- always keep generated files out of git\n", review_count=1,
        )
        out = proposals.apply_proposal(MD, p)
        self.assertNotIn("- keep generated files out of git", out)
        self.assertIn("- always keep generated files out of git", out)


class TestReplaceLine(unittest.TestCase):
    def test_replaces_exactly_the_matched_line(self):
        target = "# Repo\n- old native instruction\nmiddle\n- other native instruction\n"
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="replace_line",
            target_line="- old native instruction",
            content="- new instruction\n", review_count=1,
        )
        out = proposals.apply_proposal(target, p)
        self.assertEqual(
            out,
            "# Repo\n- new instruction\nmiddle\n- other native instruction\n",
        )

    def test_duplicate_target_stops_and_asks(self):
        # SKILL.md's documented contract (correctness-1-7): if the target line
        # occurs more than once, stop and ask rather than guess.
        target = "# Repo\n- old native instruction\nmiddle\n- old native instruction\n"
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="replace_line",
            target_line="- old native instruction",
            content="- new instruction\n", review_count=1,
        )
        with self.assertRaises(ValueError):
            proposals.apply_proposal(target, p)

    def test_no_match_returns_unchanged(self):
        target = "plain file\n- a different line\n"
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="replace_line",
            target_line="- not present", content="- new\n", review_count=1,
        )
        self.assertEqual(proposals.apply_proposal(target, p), target)

    def test_no_block_markers_needed_for_replace_line(self):
        target = "plain file\n- old line\n"
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="replace_line",
            target_line="- old line", content="- new line\n", review_count=1,
        )
        self.assertEqual(proposals.apply_proposal(target, p), "plain file\n- new line\n")


class TestRemoveProposal(unittest.TestCase):
    def test_remove_deletes_rule_line_from_managed_block(self):
        target = MD  # contains "- keep generated files out of git" in the block
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="remove", section="managed block",
            target_line="- keep generated files out of git",
            content="", replace_id="r_1", review_count=1,
        )
        out = proposals.apply_proposal(target, p)
        self.assertNotIn("- keep generated files out of git", out)
        # The unmanaged trailing line survives, markers stay intact.
        self.assertIn("Unmanaged trailing line.", out)
        self.assertEqual(out.count(NSIT_START), 1)
        self.assertEqual(out.count(NSIT_END), 1)


class TestEmptyManagedBlockAdd(unittest.TestCase):
    def test_add_to_empty_block_lands_on_its_own_line(self):
        # correctness-1-10: when the block is empty the new line must not glue
        # itself onto the open marker.
        target = "# Repo\n" + NSIT_START + NSIT_END + "\n"
        p = proposals.new_proposal(
            target="CLAUDE.md", kind="add", section="managed block",
            content="- run the linter\n", review_count=1,
        )
        out = proposals.apply_proposal(target, p)
        self.assertIn(NSIT_START + "\n- run the linter\n" + NSIT_END, out)


class TestStore(unittest.TestCase):
    def _tmp(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        return d

    def test_append_and_expire(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p1 = proposals.new_proposal(target="CLAUDE.md", kind="add",
                                        content="x\n", review_count=1)
            p2 = proposals.new_proposal(target="CLAUDE.md", kind="add",
                                        content="y\n", review_count=3)
            proposals.append_proposal(td, p1)
            proposals.append_proposal(td, p2)
            self.assertEqual(len(proposals.read_proposals(td)), 2)
            # p1 (created review 1) expires after 2 more reviews; p2 is fresh.
            proposals.expire_proposals(td, review_count=4)
            states = {p["id"]: p["state"] for p in proposals.read_proposals(td)}
            self.assertEqual(states[p1["id"]], "expired")
            self.assertIn(states[p2["id"]], ("pending", "shown"))

    def test_mark_proposal(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = proposals.new_proposal(target="CLAUDE.md", kind="add", content="x\n")
            proposals.append_proposal(td, p)
            proposals.mark_proposal(td, p["id"], "shown")
            self.assertEqual(proposals.read_proposals(td)[0]["state"], "shown")


if __name__ == "__main__":
    unittest.main()
