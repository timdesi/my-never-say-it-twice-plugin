import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 1 — manifests and wiring skeleton.

Proves the marketplace identity (owner ``timdesi``), the plugin manifest
(no hooks/skills keys — default scan only, single registration), and that
every hook handler in ``hooks.json`` is exec-form and points at a script
that exists under the plugin root.
"""
import json
import os
import sys
import unittest

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
SOLUTION = os.path.join(REPO, "solution")
PLUGIN_JSON = os.path.join(SOLUTION, ".claude-plugin", "plugin.json")
MARKETPLACE_JSON = os.path.join(REPO, ".claude-plugin", "marketplace.json")
HOOKS_JSON = os.path.join(SOLUTION, "hooks", "hooks.json")
SKILL_MD = os.path.join(SOLUTION, "skills", "memory", "SKILL.md")
TRY_PLUGIN = os.path.join(REPO, "try-plugin")
README_MD = os.path.join(REPO, "README.md")

RESERVED_NAMES = {
    "claude",
    "claude-code",
    "anthropic",
    "claude-plugins",
    "code",
    "csv",
    "docx",
    "pdf",
    "sketch",
    "text",
    "xlsx",
    "xls",
}


class TestPluginManifest(unittest.TestCase):
    def setUp(self):
        with open(PLUGIN_JSON, "r") as fh:
            self.manifest = json.load(fh)

    def test_plugin_json_parses_and_name_is_kebab_non_reserved(self):
        name = self.manifest["name"]
        self.assertIn("-", name)
        self.assertEqual(name, name.lower())
        self.assertNotIn(name.lower(), RESERVED_NAMES)
        self.assertTrue(name.replace("-", "").replace(".", "").isalnum())

    def test_has_no_hooks_or_skills_keys(self):
        # Single-registration guard (D9): declaring hooks/skills would
        # double-register the default-location handlers.
        self.assertNotIn("hooks", self.manifest)
        self.assertNotIn("skills", self.manifest)

    def test_metadata_present(self):
        self.assertEqual(self.manifest["version"], "0.1.0")
        self.assertTrue(self.manifest.get("displayName"))
        self.assertTrue(self.manifest.get("description"))
        self.assertTrue(self.manifest.get("author", {}).get("name"))
        self.assertTrue(self.manifest.get("keywords"))


class TestMarketplace(unittest.TestCase):
    def test_owner_is_timdesi_and_source_is_solution(self):
        with open(MARKETPLACE_JSON, "r") as fh:
            mkt = json.load(fh)
        self.assertEqual(mkt["owner"]["name"], "timdesi")
        self.assertEqual(mkt["plugins"][0]["source"], "./solution")
        self.assertEqual(mkt["plugins"][0]["name"], "never-say-it-twice")


class TestHookWiring(unittest.TestCase):
    EVENT_MATCHERS = {
        "SessionStart": {
            "startup",
            "resume",
            "clear",
            "compact",
            "fork",
        },
        "PreToolUse": {
            "Read",
            "Write",
            "Edit",
            "Bash",
            "PowerShell",
        },
        "PostToolUseFailure": {
            "Bash",
            "PowerShell",
            "Write",
            "Edit",
            "WebFetch",
            "WebSearch",
        },
        "InstructionsLoaded": {
            "path_glob_match",
            "nested_traversal",
        },
        "UserPromptSubmit": None,
        "Stop": None,
        "SessionEnd": None,
    }

    def setUp(self):
        with open(HOOKS_JSON, "r") as fh:
            self.hooks = json.load(fh)

    def test_top_level_hooks_wrapper(self):
        self.assertIn("hooks", self.hooks)
        order = list(self.hooks["hooks"].keys())
        self.assertEqual(
            order,
            [
                "SessionStart",
                "UserPromptSubmit",
                "PreToolUse",
                "PostToolUseFailure",
                "Stop",
                "SessionEnd",
                "InstructionsLoaded",
            ],
        )

    def test_every_handler_is_exec_form_and_script_exists(self):
        for event, groups in self.hooks["hooks"].items():
            for group in groups:
                for handler in group["hooks"]:
                    self.assertEqual(handler["type"], "command")
                    self.assertEqual(handler["command"], "python3")
                    args = handler.get("args") or []
                    self.assertTrue(args, "handler has args")
                    script = args[0]
                    self.assertTrue(
                        script.startswith("${CLAUDE_PLUGIN_ROOT}/"),
                        script,
                    )
                    rel = script.replace("${CLAUDE_PLUGIN_ROOT}/", "", 1)
                    self.assertTrue(
                        os.path.isfile(os.path.join(SOLUTION, rel)),
                        "script missing: %s" % script,
                    )

    def test_matchers_are_in_documented_set(self):
        for event, groups in self.hooks["hooks"].items():
            allowed = self.EVENT_MATCHERS.get(event)
            for group in groups:
                matcher = group.get("matcher")
                if allowed is None:
                    self.assertIsNone(
                        matcher, "%s should have no matcher, got %r" % (event, matcher)
                    )
                else:
                    # Matcher values are exact-string pipe alternations; every
                    # token must be from the documented per-event set and the
                    # token set must be complete, so a typo'd event name or
                    # matcher cannot silently disable a hook.
                    tokens = set(matcher.split("|"))
                    self.assertEqual(tokens, allowed, event)


class TestSkill(unittest.TestCase):
    def test_memory_skill_exists(self):
        self.assertTrue(os.path.isfile(SKILL_MD))
        with open(SKILL_MD, "r") as fh:
            head = fh.read(200)
        self.assertIn("name: memory", head)


class TestTryPlugin(unittest.TestCase):
    def test_still_loads_solution_unchanged(self):
        with open(TRY_PLUGIN, "r") as fh:
            text = fh.read()
        self.assertIn('--plugin-dir "$repo/solution"', text)


class TestReadme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(README_MD, "r", encoding="utf-8") as fh:
            cls.text = fh.read()

    def test_does_not_start_with_the_challenge_brief_title(self):
        # check:41-42 FAIL — the README must no longer open with the brief's
        # "# Never say it twice" heading (the challenge title).
        first_line = self.text.splitlines()[0].strip()
        self.assertFalse(first_line.startswith("# Never say it twice"))

    def test_mentions_the_install_command(self):
        self.assertIn("/plugin install never-say-it-twice", self.text)
        self.assertIn("timdesi", self.text)

    def test_describes_where_memory_lives(self):
        self.assertIn(".claude/project-memory", self.text)

    def test_documents_validation_commands(self):
        for cmd in (
            "claude plugin validate ./solution",
            "./check",
            "./try-plugin ~/some-project",
            "python3 -m unittest discover -s solution/tests",
        ):
            self.assertIn(cmd, self.text), cmd


if __name__ == "__main__":
    unittest.main()
