import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 7 — pre_tool scoped remind / deny, fail-open, JSON-on-stdout."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from lib import rules as rules_mod
from lib import storage

import pre_tool


def write_rules(td, rule_dicts):
    mem = os.path.join(td, ".claude", "project-memory")
    os.makedirs(mem, exist_ok=True)
    rules_mod.save_rules(td, [rules_mod.Rule(**r) for r in rule_dicts])


def read_violations(td):
    from lib import violations

    return violations.read_violations(td)


class TestPreToolHandle(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = self.td.name

    def tearDown(self):
        self.td.cleanup()

    def test_unmatched_path_is_empty(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="api only", scope="folder", paths=["packages/api/**"])],
        )
        data = {"tool_name": "Read", "tool_input": {"file_path": "packages/web/x.js"},
                "session_id": "s1"}
        self.assertIsNone(pre_tool.handle(self.root, data))

    def test_non_violating_scoped_read_reminds_once_never_denies(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="api only", scope="folder", paths=["**"],
                  forbid_tools=["Write"], block_after=3)],
        )
        ev = {"tool_name": "Read", "tool_input": {"file_path": "a.py"}, "session_id": "s1"}
        first = pre_tool.handle(self.root, ev)
        self.assertIsNotNone(first)
        self.assertIn("api only", first["hookSpecificOutput"]["additionalContext"])
        second = pre_tool.handle(self.root, ev)
        self.assertIsNone(second)  # once per session
        # New session -> reminds again (marker is per session).
        ev2 = dict(ev, session_id="s2")
        self.assertIsNotNone(pre_tool.handle(self.root, ev2))
        # Never incremented a counter.
        self.assertEqual(read_violations(self.root), {})

    def test_violating_edit_denies_on_fourth_with_rule_text(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="stop editing dist", scope="folder", paths=["**"],
                  forbid_tools=["Edit"], block_after=3)],
        )
        ev = {"tool_name": "Edit", "tool_input": {"file_path": "dist/x.js"}, "session_id": "s1"}
        for _ in range(3):
            out = pre_tool.handle(self.root, ev)
            self.assertIsNotNone(out)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        out = pre_tool.handle(self.root, ev)
        self.assertEqual(
            out["hookSpecificOutput"]["permissionDecision"], "deny"
        )
        self.assertIn("stop editing dist", out["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertEqual(read_violations(self.root)["r_1"]["count"], 4)

    def test_alternating_violating_tools_still_deny_on_fourth_total(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="no editing", scope="folder", paths=["**"],
                  forbid_tools=["Edit", "Write"], block_after=3)],
        )
        outs = []
        for tool in ("Edit", "Write", "Edit", "Write"):
            ev = {"tool_name": tool, "tool_input": {"file_path": "dist/x.js"},
                  "session_id": "s1"}
            outs.append(pre_tool.handle(self.root, ev))
        # First three remind, the fourth (a Write) denies.
        self.assertNotIn("permissionDecision", outs[0]["hookSpecificOutput"])
        self.assertNotIn("permissionDecision", outs[1]["hookSpecificOutput"])
        self.assertNotIn("permissionDecision", outs[2]["hookSpecificOutput"])
        self.assertEqual(outs[3]["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(read_violations(self.root)["r_1"]["count"], 4)

    def test_bash_forbid_text_match(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder", paths=["**"],
                  forbid_text=["npm publish"], block_after=3)],
        )
        ok = {"tool_name": "Bash", "tool_input": {"command": "cd packages/api && npm test"},
              "session_id": "s1", "cwd": self.root}
        self.assertIsNotNone(pre_tool.handle(self.root, ok))  # scoped non-violating remind
        bad = {"tool_name": "Bash", "tool_input": {"command": "cd packages/api && npm publish --force"},
               "session_id": "s1", "cwd": self.root}
        for _ in range(3):
            out = pre_tool.handle(self.root, bad)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        out = pre_tool.handle(self.root, bad)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_out_of_root_cwd_still_enforces_folder_rule(self):
        # PR #5: a tool-input cwd pointing outside the root must not silently
        # stop a folder-scoped rule from matching its relative path tokens
        # (fall back to root: fail-open, never a new deny vector).
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["scripts/**"], forbid_text=["npm publish"], block_after=3)],
        )
        with tempfile.TemporaryDirectory() as other:
            ev = {"tool_name": "Bash",
                  "tool_input": {"command": "npm publish scripts/out.js", "cwd": other},
                  "session_id": "s1"}
            for _ in range(3):
                out = pre_tool.handle(self.root, ev)
                self.assertIsNotNone(out)
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
            out = pre_tool.handle(self.root, ev)
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_in_root_tool_input_cwd_same_behavior(self):
        # Positive control: an in-root cwd gives the same result for a
        # relative token, so the confinement fallback did not regress it.
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["scripts/**"], forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "npm publish scripts/out.js", "cwd": self.root},
              "session_id": "s1"}
        for _ in range(3):
            out = pre_tool.handle(self.root, ev)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        out = pre_tool.handle(self.root, ev)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_symlinked_root_alias_still_enforces_folder_rule(self):
        # M1 (impl review): the #5 cwd confinement resolves to a CANONICAL
        # realpath, so when the project root is reached through a symlink
        # alias (macOS /tmp -> /private/tmp, symlinked project/home dirs), a
        # folder-scoped rule must still match. If match_path compared the
        # canonical candidate against the LEXICAL alias root, relpath would
        # start with ".." and the rule would be silently skipped (never deny).
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["scripts/**"], forbid_text=["npm publish"], block_after=3)],
        )
        with tempfile.TemporaryDirectory() as holder:
            alias = os.path.join(holder, "project-alias")
            os.symlink(self.root, alias)
            ev = {"tool_name": "Bash",
                  "tool_input": {"command": "npm publish scripts/out.js", "cwd": alias},
                  "session_id": "s1"}
            for _ in range(3):
                out = pre_tool.handle(alias, ev)
                self.assertIsNotNone(out)
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
            out = pre_tool.handle(alias, ev)
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_project_rule_forbid_text_blocks_anywhere(self):
        # The Job-6 walkthrough: a native (project-scoped, no paths) rule with a
        # classifier blocks the violating command project-wide.
        write_rules(
            self.root,
            [dict(id="r_1", text="never run npm publish", scope="project",
                  forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash", "tool_input": {"command": "npm publish"},
              "session_id": "s1", "cwd": self.root}
        for _ in range(3):
            out = pre_tool.handle(self.root, ev)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        out = pre_tool.handle(self.root, ev)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("never run npm publish",
                      out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_project_rule_non_violating_read_reminds_once(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="never run npm publish", scope="project",
                  forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Read", "tool_input": {"file_path": "a.py"}, "session_id": "s1"}
        out = pre_tool.handle(self.root, ev)
        self.assertIsNotNone(out)
        self.assertIn("never run npm publish", out["hookSpecificOutput"]["additionalContext"])
        self.assertIsNone(pre_tool.handle(self.root, ev))  # once per session
        self.assertEqual(read_violations(self.root), {})

    def test_stale_done_rule_on_matching_path_is_empty(self):
        write_rules(
            self.root,
            [
                dict(id="r_stale", text="stale one", scope="folder", paths=["**"],
                     status="stale", forbid_tools=["Edit"]),
                dict(id="r_done", text="done one", scope="folder", paths=["**"],
                     status="done", forbid_tools=["Edit"]),
            ],
        )
        ev = {"tool_name": "Edit", "tool_input": {"file_path": "a.py"}, "session_id": "s1"}
        self.assertIsNone(pre_tool.handle(self.root, ev))

    def test_remind_marker_preserves_other_meta_fields(self):
        # minor-2: the remind-shown marker write must be a locked merge
        # (update_meta), never a wholesale snapshot clobber of meta.json.
        # Single-threaded (as here) this only smoke-tests the merge; the same
        # clobber only bites under concurrency, which the threaded
        # test_concurrent_rule_loaded_increments_no_lost_update pins exactly.
        write_rules(
            self.root,
            [dict(id="r_1", text="api only", scope="folder", paths=["**"],
                  forbid_tools=["Write"])],
        )
        storage.write_meta(self.root, {"rule_loaded": {"CLAUDE.md": 5}})
        ev = {"tool_name": "Read", "tool_input": {"file_path": "a.py"}, "session_id": "s1"}
        out = pre_tool.handle(self.root, ev)
        self.assertIsNotNone(out)
        meta = storage.read_meta(self.root)
        self.assertTrue(meta["remind_shown"]["s1"]["r_1"])
        self.assertEqual(meta["rule_loaded"], {"CLAUDE.md": 5})

    def test_until_satisfied_rule_is_skipped_live(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="until gone", scope="folder", paths=["**"],
                  forbid_tools=["Edit"], until="file:" + "missing.py")],
        )
        ev = {"tool_name": "Edit", "tool_input": {"file_path": "a.py"}, "session_id": "s1"}
        self.assertIsNone(pre_tool.handle(self.root, ev))

    def test_write_list_file_path(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="api only", scope="folder", paths=["packages/api/**"],
                  forbid_tools=["Write"], block_after=3)],
        )
        ev = {"tool_name": "Write",
              "tool_input": {"file_path": ["packages/api/router.py"]},
              "session_id": "s1"}
        # In scope and violating -> reminds (not deny before the 4th).
        out = pre_tool.handle(self.root, ev)
        self.assertIsNotNone(out)
        self.assertNotIn("permissionDecision", out["hookSpecificOutput"])


class TestPreToolMain(unittest.TestCase):
    def _run_main(self, root, payload):
        stdin = io.StringIO(json.dumps(payload))
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", stdin), \
             mock.patch.object(sys, "stdout", out), \
             mock.patch("pre_tool.project_root", return_value=root):
            rc = pre_tool.main()
        return rc, out.getvalue()

    def test_deny_is_json_on_stdout_with_exit_0(self):
        with tempfile.TemporaryDirectory() as td:
            write_rules(
                td,
                [dict(id="r_1", text="stop editing dist", scope="folder", paths=["**"],
                      forbid_tools=["Edit"], block_after=1)],
            )
            ev = {"tool_name": "Edit", "tool_input": {"file_path": "dist/x.js"},
                  "session_id": "s1"}
            # First call reminds (count 1 <= 1); second denies (count 2 > 1).
            rc, outtext = self._run_main(td, ev)
            self.assertEqual(rc, 0)
            self.assertNotIn("permissionDecision", json.loads(outtext)["hookSpecificOutput"])
            rc, outtext = self._run_main(td, ev)
            self.assertEqual(rc, 0)
            payload = json.loads(outtext)
            self.assertEqual(
                payload["hookSpecificOutput"]["permissionDecision"], "deny"
            )
            self.assertIn("stop editing dist", payload["hookSpecificOutput"]["permissionDecisionReason"])

    def test_empty_output_exit_0(self):
        with tempfile.TemporaryDirectory() as td:
            ev = {"tool_name": "Read", "tool_input": {"file_path": "a.py"}}
            rc, outtext = self._run_main(td, ev)
            self.assertEqual(rc, 0)
            self.assertEqual(outtext.strip(), "")

    def test_script_error_exit_1_no_decision(self):
        with tempfile.TemporaryDirectory() as td:
            ev = {"tool_name": "Edit", "tool_input": {"file_path": "a.py"}, "session_id": "s1"}
            out = io.StringIO()
            stdin = io.StringIO(json.dumps(ev))
            with mock.patch.object(sys, "stdin", stdin), \
                 mock.patch.object(sys, "stdout", out), \
                 mock.patch("pre_tool.project_root", return_value=td), \
                 mock.patch("pre_tool.rules.load_rules", side_effect=RuntimeError("boom")):
                rc = pre_tool.main()
            self.assertEqual(rc, 1)
            self.assertEqual(out.getvalue().strip(), "")
            self.assertNotIn("permissionDecision", out.getvalue())


if __name__ == "__main__":
    unittest.main()
