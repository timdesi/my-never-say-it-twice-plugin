import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 4 — rule model, load/validate/drop, index rendering."""
import json
import os
import tempfile
import unittest

from lib import rules, storage
from lib.rules import NSIT_END, NSIT_START, Rule


def rule(**kw):
    base = dict(id="r_x", text="Do the thing", created="2026-12-05T00:00:00Z")
    base.update(kw)
    return Rule(**base)


class TestLoadValidate(unittest.TestCase):
    def test_load_drops_malformed_keeps_valid(self):
        with tempfile.TemporaryDirectory() as td:
            mem = os.path.join(td, ".claude", "project-memory")
            os.makedirs(mem)
            with open(os.path.join(mem, "rules.json"), "w") as fh:
                fh.write(
                    "[\n"
                    '  {"id": "r1", "text": "ok one"},\n'
                    '  {"text": "no id"},\n'
                    '  {"id": "r2"},\n'
                    '  {"id": "r3", "text": 42},\n'
                    '  {"id": "r4", "text": "", "status": "bogus"},\n'
                    '  {"id": "r5", "text": "ok two", "status": "stale", "scope": "folder"}\n'
                    "]\n"
                )
            loaded = rules.load_rules(td)
            ids = [r.id for r in loaded]
            self.assertEqual(ids, ["r1", "r5"])
            self.assertEqual(loaded[1].status, "stale")
            self.assertEqual(loaded[1].scope, "folder")

    def test_load_missing_file_is_empty(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(rules.load_rules(td), [])

    def test_status_filter(self):
        rs = [
            rule(id="a", status="active"),
            rule(id="b", status="done"),
            rule(id="c", status="stale"),
            rule(id="d", status="disabled"),
        ]
        self.assertEqual([r.id for r in rules.status_filter(rs)], ["a"])
        self.assertEqual(
            [r.id for r in rules.status_filter(rs, {"active", "stale"})], ["a", "c"]
        )

    def test_normalize_text(self):
        self.assertEqual(rules.normalize_text("- Run  things   "), "run things")
        self.assertEqual(rules.normalize_text("*Run things"), "run things")
        self.assertEqual(rules.normalize_text("  Run things\n "), "run things")

    def test_can_enforce(self):
        self.assertFalse(rule().can_enforce())
        self.assertTrue(rule(forbid_tools=["Write"]).can_enforce())
        self.assertTrue(rule(forbid_text=["npm publish"]).can_enforce())


class TestIndexRender(unittest.TestCase):
    def test_pinned_index_line_format(self):
        # No filesystem needed to render; build rules directly.
        rules_list = [
            rule(
                id="r_proj",
                scope="project",
                text="Regenerate types before editing dist",
                why="dist is generated and hand edits are overwritten",
                created="2026-12-05T00:00:00Z",
            ),
            rule(
                id="r_folder",
                scope="folder",
                text="Only touch packages/api via its script",
                why="never shown",
                created="2026-12-05T01:00:00Z",
            ),
            rule(
                id="r_task",
                scope="task",
                text="When doing deploys, run the dry-run first",
                why="never shown",
                created="2026-12-05T02:00:00Z",
            ),
        ]
        index = rules.render_index(rules_list)
        proj_line = [l for l in index.splitlines() if l.startswith("- r_proj")][0]
        folder_line = [l for l in index.splitlines() if l.startswith("- r_folder")][0]
        task_line = [l for l in index.splitlines() if l.startswith("- r_task")][0]

        # Project line carries the short text AND the reason when short.
        self.assertIn("(project)", proj_line)
        self.assertIn("Regenerate types", proj_line)
        self.assertIn("dist is generated", proj_line)
        # Folder/task lines: bare title only, no reason, no body.
        self.assertIn("(folder)", folder_line)
        self.assertNotIn("never shown", folder_line)
        self.assertLessEqual(len(folder_line.split("(folder)")[1].strip()), 60)
        self.assertIn("(task)", task_line)
        self.assertNotIn("never shown", task_line)
        self.assertLessEqual(len(task_line.split("(task)")[1].strip()), 60)

    def test_deterministic_ordering(self):
        rs = [
            rule(id="r_b", text="second", created="2026-12-05T00:02:00Z"),
            rule(id="r_a", text="first", created="2026-12-05T00:01:00Z"),
        ]
        out1 = rules.render_index(rs)
        out2 = rules.render_index(list(reversed(rs)))
        self.assertEqual(out1, out2)
        self.assertLess(out1.index("first"), out1.index("second"))

    def test_caps_200_lines_and_10000_chars(self):
        rs = [
            rule(id="r_%03d" % i, text="Rule number %d " % i + "x" * 40, created="2026-12-05T%02d:00:00Z" % (i // 60))
            for i in range(500)
        ]
        index = rules.render_index(rs)
        self.assertLessEqual(len(index.splitlines()), 200)
        self.assertLessEqual(len(index), 10000)

    def test_multiline_rule_collapses_to_one_index_line(self):
        # fit-1-4: a captured prompt keeps literal \n (truncate preserves it),
        # which must never break the one-line-per-rule index form or inflate
        # the 200-line / 10000-char caps.
        rs = [
            rule(
                id="r_ml",
                text="Run the formatter first\nThen run the linter",
                why="two lines\nas well",
                scope="project",
                created="2026-12-05T00:00:00Z",
            )
        ]
        index = rules.render_index(rs)
        line = [l for l in index.splitlines() if l.startswith("- r_ml")][0]
        self.assertNotIn("\n", line)
        self.assertIn("Run the formatter first Then run the linter", line)
        # One physical line per rule, no matter how many embedded newlines.
        self.assertEqual(len(index.splitlines()), len(rs) + len(rules.INDEX_PREAMBLE))

    def test_managed_block_rules_omitted(self):
        claude_md = (
            "# Repo\n"
            + NSIT_START
            + "\n- keep generated files out of git\n"
            + NSIT_END
            + "\n"
        )
        rs = [
            rule(id="r_block", text="keep generated files out of git"),
            rule(id="r_other", text="Run the linter before committing"),
        ]
        index = rules.render_index(rs, claude_md_text=claude_md)
        self.assertNotIn("r_block", index)
        self.assertIn("r_other", index)

    def test_stale_and_done_omitted_from_index(self):
        rs = [
            rule(id="r_active", text="active one"),
            rule(id="r_stale", text="stale one", status="stale"),
            rule(id="r_done", text="done one", status="done"),
        ]
        index = rules.render_index(rs)
        self.assertIn("r_active", index)
        self.assertNotIn("r_stale", index)
        self.assertNotIn("r_done", index)


class TestQuarantine(unittest.TestCase):
    """Finding #6: invalid rules.json entries are preserved verbatim in
    rules.quarantine.json (with a stderr warning) instead of being silently
    dropped at load and then wiped by the next save."""

    def _write_rules(self, td, data):
        mem = os.path.join(td, ".claude", "project-memory")
        os.makedirs(mem)
        with open(os.path.join(mem, "rules.json"), "w") as fh:
            json.dump(data, fh)

    def test_invalid_entries_quarantined_not_silently_deleted(self):
        with tempfile.TemporaryDirectory() as td:
            valid = {"id": "r1", "text": "ok one"}
            bad_status = {"id": "bad", "text": "x", "status": "bogus"}
            bad_scope = {"id": "bad2", "text": "y", "scope": "floder"}
            self._write_rules(td, [valid, bad_status, bad_scope])
            loaded = rules.load_rules(td)
            self.assertEqual([r.id for r in loaded], ["r1"])
            q = storage.read_json(rules.quarantine_path(td), default=[])
            self.assertEqual(q, [bad_status, bad_scope])
            # The next Stop's save writes only valid rules; quarantine keeps
            # the raw invalid entries verbatim (recoverable).
            rules.save_rules(td, loaded)
            with open(os.path.join(
                td, ".claude", "project-memory", "rules.json"
            )) as fh:
                saved = json.load(fh)
            self.assertEqual([r["id"] for r in saved], ["r1"])
            self.assertEqual(
                storage.read_json(rules.quarantine_path(td), default=[]),
                [bad_status, bad_scope],
            )

    def test_load_quarantines_non_list_top_level(self):
        with tempfile.TemporaryDirectory() as td:
            self._write_rules(td, {"oops": True})
            self.assertEqual(rules.load_rules(td), [])
            self.assertEqual(
                storage.read_json(rules.quarantine_path(td), default=[]),
                [{"oops": True}],
            )

    def test_repeated_load_does_not_stack_quarantine_duplicates(self):
        # R6.1: read-only load callers (prompt_context/pre_tool) run every
        # Stop; the dedup guard must stop the same invalid entry stacking.
        with tempfile.TemporaryDirectory() as td:
            self._write_rules(td, [{"id": "bad", "text": "x", "status": "bogus"}])
            rules.load_rules(td)
            rules.load_rules(td)
            rules.load_rules(td)
            self.assertEqual(
                storage.read_json(rules.quarantine_path(td), default=[]),
                [{"id": "bad", "text": "x", "status": "bogus"}],
            )

    def test_unparseable_rules_json_quarantined_not_silently_wiped(self):
        # Review m3: a whole-file syntax error (stray comma / unbalanced brace)
        # must not be silently returned as [] and then overwritten by the next
        # Stop's save — the raw text is preserved in the quarantine side-file.
        with tempfile.TemporaryDirectory() as td:
            mem = os.path.join(td, ".claude", "project-memory")
            os.makedirs(mem)
            with open(os.path.join(mem, "rules.json"), "w") as fh:
                fh.write('{"id": "r1", "text": "ok one",]')  # malformed JSON
            self.assertEqual(rules.load_rules(td), [])
            q = storage.read_json(rules.quarantine_path(td), default=[])
            self.assertEqual(len(q), 1)
            self.assertIn('"ok one"', q[0])
            # The next Stop's save can no longer wipe what is now preserved.
            self.assertTrue(os.path.exists(rules.quarantine_path(td)))
            rules.load_rules(td)  # repeated loads must not stack duplicates
            self.assertEqual(
                len(storage.read_json(rules.quarantine_path(td), default=[])), 1
            )

    def test_null_top_level_rules_json_quarantined(self):
        # Review m3: the literal JSON `null` is a non-list top-level document —
        # preserved whole rather than silently dropped.
        with tempfile.TemporaryDirectory() as td:
            mem = os.path.join(td, ".claude", "project-memory")
            os.makedirs(mem)
            with open(os.path.join(mem, "rules.json"), "w") as fh:
                fh.write("null")
            self.assertEqual(rules.load_rules(td), [])
            self.assertEqual(
                storage.read_json(rules.quarantine_path(td), default=[]),
                [None],
            )


class TestRuleSerialization(unittest.TestCase):
    def test_round_trip(self):
        r = rule(
            id="r_1",
            why="why",
            scope="folder",
            paths=["**/*.py"],
            forbid_tools=["Write"],
            source_ids=["d_1"],
        )
        copy = Rule.from_dict(r.to_dict())
        self.assertEqual(copy.to_dict(), r.to_dict())

    def test_missing_fields_default(self):
        copy = Rule.from_dict({"id": "r_9", "text": "hi"})
        self.assertEqual(copy.status, "active")
        self.assertEqual(copy.scope, "project")
        self.assertEqual(copy.block_after, 3)
        self.assertEqual(copy.source, [])

    def test_block_after_coercion_pins(self):
        # fit-1-13: a hand-edited rules.json value must not corrupt the locked
        # increment. '0' (or a non-int) means "can't be expressed" -> default 3;
        # only a positive int survives.
        cases = {0: 3, "0": 3, "abc": 3, None: 3, True: 3, False: 3, 5: 5, "7": 7}
        for raw, expected in cases.items():
            copy = Rule.from_dict({"id": "r_c", "text": "x", "block_after": raw})
            self.assertEqual(copy.block_after, expected, raw)


if __name__ == "__main__":
    unittest.main()
