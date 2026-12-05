import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 8 — session_start: memory index surfaced as stdout."""
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

from lib import rules as rules_mod

import session_start


def write_index(td, text):
    mem = os.path.join(td, ".claude", "project-memory")
    os.makedirs(mem, exist_ok=True)
    with open(os.path.join(mem, "memory.md"), "w") as fh:
        fh.write(text)


class TestSessionStart(unittest.TestCase):
    def test_empty_store_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(session_start.handle(td))

    def test_missing_store_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(session_start.handle(td))

    def test_populated_returns_text(self):
        with tempfile.TemporaryDirectory() as td:
            write_index(td, "# Project memory\n- r_1 (project) a rule (why)\n")
            self.assertIn("a rule", session_start.handle(td))

    def test_main_prints_to_stdout(self):
        with tempfile.TemporaryDirectory() as td:
            write_index(td, "hello memory\n")
            out = io.StringIO()
            with mock.patch.object(sys, "stdout", out), \
                 mock.patch("session_start.project_root", return_value=td):
                rc = session_start.main()
            self.assertEqual(rc, 0)
            self.assertEqual(out.getvalue(), "hello memory\n")

    def test_done_stale_rules_not_in_index(self):
        # Full index rendering is rules.render_index's job; assert the surface
        # passes the rendered index through unchanged when rules are retired.
        from lib import rules
        from lib.rules import Rule

        with tempfile.TemporaryDirectory() as td:
            active = Rule(id="r_a", text="a live rule", created="2026-12-05T00:00:00Z")
            stale = Rule(id="r_s", text="stale", status="stale")
            rules_mod.save_rules(td, [active, stale])
            index = rules.render_index(rules_mod.load_rules(td))
            write_index(td, index)
            text = session_start.handle(td)
            self.assertIn("a live rule", text)
            self.assertNotIn("r_s", text)

    def test_surface_carries_project_reason_and_bare_folder_title(self):
        # R-qa-2 headline at the session surface: a project rule's reason is
        # shown; a folder rule's reason stays out (bare title only).
        from lib import rules
        from lib.rules import Rule

        with tempfile.TemporaryDirectory() as td:
            proj = Rule(
                id="r_p", text="keep dist out of git", why="generated output",
                created="2026-12-05T00:00:00Z",
            )
            folder = Rule(
                id="r_f", text="hand-edit only in src/lib", why="hand edits lost",
                scope="folder", paths=["src/lib"], created="2026-12-05T00:00:00Z",
            )
            rules_mod.save_rules(td, [proj, folder])
            index = rules.render_index(rules_mod.load_rules(td))
            write_index(td, index)
            text = session_start.handle(td)
            self.assertIn("generated output", text)
            self.assertIn("(folder)", text)
            self.assertNotIn("hand edits lost", text)


if __name__ == "__main__":
    unittest.main()
