import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 6 — prompt_context entry point (task surfacing + decision capture)."""
import os
import tempfile
import unittest

from lib import rules as rules_mod
from lib import storage

import prompt_context


def s(prefix, body, suffix=""):
    return "".join((prefix, body, suffix))


def write_rule(td, **kw):
    base = dict(id="r_1", text="run the dry run before deploys", scope="task",
                prompt=["deploy", "release"])
    base.update(kw)
    rules_mod.save_rules(td, [rules_mod.Rule(**base)])


def read_decisions(td):
    return storage.read_jsonl(
        os.path.join(td, ".claude", "project-memory", "raw", "decisions.jsonl")
    )


class TestPromptContextSurfacing(unittest.TestCase):
    def test_task_keyword_surfaces_rule(self):
        with tempfile.TemporaryDirectory() as td:
            write_rule(td)
            out = prompt_context.handle(
                td,
                {"prompt": "Can we deploy the api?", "session_id": "s1", "prompt_id": "p1"},
            )
            self.assertIsNotNone(out)
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertIn("run the dry run", ctx)
            self.assertIn("(task)", ctx)

    def test_no_keyword_no_surfacing(self):
        with tempfile.TemporaryDirectory() as td:
            write_rule(td)
            out = prompt_context.handle(
                td, {"prompt": "refactor the api router", "session_id": "s1"}
            )
            self.assertIsNone(out)

    def test_done_stale_rules_surface_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            for status in ("done", "stale", "disabled"):
                write_rule(td, id="r_" + status, status=status)
            out = prompt_context.handle(
                td, {"prompt": "time to deploy", "session_id": "s1"}
            )
            self.assertIsNone(out)

    def test_until_satisfied_rule_surfaces_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            write_rule(td, id="r_u", until="file:" + "gone.py")
            out = prompt_context.handle(
                td, {"prompt": "time to deploy", "session_id": "s1"}
            )
            self.assertIsNone(out)


class TestDecisionCapture(unittest.TestCase):
    def test_decision_prompt_writes_row_with_reason(self):
        with tempfile.TemporaryDirectory() as td:
            out = prompt_context.handle(
                td,
                {"prompt": "from now on use the api layer because it stays clean",
                 "session_id": "s1", "prompt_id": "p1"},
            )
            rows = read_decisions(td)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["actor"], "user")
            self.assertIn("stays clean", rows[0]["reason_hint"])

    def test_question_keyword_prompt_writes_nothing(self):
        # Finding #3 (capture surface): a prompt that contains a decision
        # keyword but is a QUESTION is not a directive, so it is never stored
        # as a durable decision row. The round-3 major also closes the ?-less
        # form: a wh-question without "?", an infinitive wh-question and an
        # impersonal question inversion are still questions, not directives
        # (review m1).
        for prompt in (
            "why do you never mention the api?",
            "why do you never run npm publish",
            "how to never run npm publish",
            "whether to never run npm publish",
            "is there a way to never run npm publish",
        ):
            with self.subTest(prompt=prompt):
                td = tempfile.TemporaryDirectory()
                try:
                    prompt_context.handle(
                        td.name,
                        {"prompt": prompt, "session_id": "s1"},
                    )
                    self.assertEqual(read_decisions(td.name), [])
                finally:
                    td.cleanup()

    def test_plain_prompt_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            prompt_context.handle(td, {"prompt": "what's the time?", "session_id": "s1"})
            self.assertEqual(read_decisions(td), [])

    def test_secret_and_personal_path_redacted_at_this_surface(self):
        with tempfile.TemporaryDirectory() as td:
            token = s("api", "key=" + "z" * 40)
            secret = s("s", "k") + "-" + "abc" * 10
            vault = "/".join(("/home", "bob", "vault"))
            prompt = (
                "always store the %s and %s under %s so it stays safe"
                % (token, secret, vault)
            )
            prompt_context.handle(td, {"prompt": prompt, "session_id": "s1"})
            rows = read_decisions(td)
            self.assertEqual(len(rows), 1)
            self.assertNotIn("z" * 10, rows[0]["text"])
            self.assertNotIn(secret, rows[0]["text"])
            self.assertNotIn("/home/bob", rows[0]["text"])

    def test_captured_files_extracted(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "packages", "api"))
            with open(os.path.join(td, "packages", "api", "gen.py"), "w") as fh:
                fh.write("x")
            prompt_context.handle(
                td,
                {"prompt": "remember: run packages/api/gen.py after a change",
                 "session_id": "s1"},
            )
            rows = read_decisions(td)
            self.assertIn("packages/api/gen.py", rows[0]["files"])


if __name__ == "__main__":
    unittest.main()
