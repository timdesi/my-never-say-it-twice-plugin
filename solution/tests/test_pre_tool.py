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

    def test_bash_forbid_echo_never_counts_nor_denies(self):
        # Finding #1: a benign echo that merely QUOTES a forbid phrase must
        # never count toward the deny counter (only an actual invocation of
        # the command's leading words matches).
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder", paths=["**"],
                  forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": 'echo "npm publish" out.js'},
              "session_id": "s1", "cwd": self.root}
        for _ in range(4):
            out = pre_tool.handle(self.root, ev)
            if out is not None:
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        self.assertEqual(read_violations(self.root), {})

    def test_bash_forbid_grep_never_counts_nor_denies(self):
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder", paths=["**"],
                  forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": 'grep -rn "npm publish" src/scanner.js'},
              "session_id": "s1", "cwd": self.root}
        for _ in range(4):
            out = pre_tool.handle(self.root, ev)
            if out is not None:
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        self.assertEqual(read_violations(self.root), {})

    def test_bash_forbid_comment_never_counts_nor_denies(self):
        # A shell comment that mentions the forbid phrase, and a full-line
        # comment, must never count: comments are stripped before matching.
        # Each command carries a path token (out.js) so the paths=["**"] rule
        # is genuinely scoped and forbid matching is actually exercised —
        # otherwise the subtest would pass without testing comment stripping.
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder", paths=["**"],
                  forbid_text=["npm publish"], block_after=3)],
        )
        for command in ("npm install out.js # npm publish", "# npm publish out.js"):
            with self.subTest(command=command):
                ev = {"tool_name": "Bash",
                      "tool_input": {"command": command},
                      "session_id": "s1", "cwd": self.root}
                for _ in range(4):
                    out = pre_tool.handle(self.root, ev)
                    if out is not None:
                        self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
                self.assertEqual(read_violations(self.root), {})

    def test_bash_forbid_tokenized_segments_match_leading_words(self):
        # Direct unit on the matcher: only an actual leading-words invocation
        # of the forbid phrase matches (whole-token equality).
        self.assertTrue(
            pre_tool._bash_mentions_forbid("cd packages/api && npm publish --force", ["npm publish"])
        )
        self.assertFalse(
            pre_tool._bash_mentions_forbid("cd packages/api && npm test", ["npm publish"])
        )
        self.assertTrue(pre_tool._bash_mentions_forbid("npm publish", ["npm publish"]))
        self.assertFalse(pre_tool._bash_mentions_forbid('echo "npm publish"', ["npm publish"]))
        self.assertTrue(pre_tool._bash_mentions_forbid("sudo npm publish", ["npm publish"]))
        self.assertFalse(
            pre_tool._bash_mentions_forbid("git commit -m 'npm publish'", ["npm publish"])
        )

    def test_bash_forbid_wrapper_args_are_skipped_before_matching(self):
        # Round-3 review minor #2: a leading wrapper's OWN arguments (a
        # duration, env assignments, options, value-taking options) must not
        # hide the invoked command, while the real command is never consumed
        # ("npx --yes npm publish" must keep matching "npm publish").
        for command in (
            "timeout 10 npm publish",
            "timeout --kill-after 5s npm publish",
            "env FOO=1 npm publish",
            "env -i PATH=/bin npm publish",
            "npx --yes npm publish",
            "npx --package my-pkg npm publish",
            "sudo -u www npm publish",
            "sudo -u www -- npm publish",
            "sudo --user www npm publish",
            "xargs -0 npm publish",
            "nice -n 10 npm publish",
        ):
            self.assertTrue(
                pre_tool._bash_mentions_forbid(command, ["npm publish"]),
                repr(command),
            )
        # A wrapper arg that turns the invocation into a non-command (an echo)
        # still must NOT match — the wrapper-arg skip never creates a match.
        for command in (
            "sudo -u www echo npm publish",
            "timeout 10 echo npm publish",
            "env FOO=1 echo npm publish",
            "npx --yes echo npm publish",
            "sudo echo npm publish",
        ):
            self.assertFalse(
                pre_tool._bash_mentions_forbid(command, ["npm publish"]),
                repr(command),
            )

    def test_bash_forbid_command_string_invocations_count(self):
        # Round-3 review minor m2: genuine invocations the old substring
        # matcher counted must still count once the tokenizer is in place — a
        # shell/eval/-c command string, a value-as-command option, a long
        # value-taking option run, and a quoted "#" that is NOT a comment.
        for command in (
            "bash -c \"npm publish\"",
            "sh -c 'npm publish'",
            "zsh -c 'npm publish'",
            "dash -c 'npm publish'",
            "bash -lc 'npm publish'",
            "eval 'npm publish'",
            "npx -c \"npm publish\"",
            "env -S 'npm publish'",
            "env -S 'FOO=1 npm publish'",
            "sudo -u a -g b -h c -p d npm publish",
            'echo "count: #7" && npm publish',
        ):
            self.assertTrue(
                pre_tool._bash_mentions_forbid(command, ["npm publish"]),
                repr(command),
            )
        # The command they invoke, not the wrapper, decides — and an echo /
        # script-file / non-command still never matches.
        for command in (
            "bash -c 'echo npm publish'",
            "sh setup.sh",
            "bash setup.sh",
            "eval 'echo npm publish'",
            "npx -c 'echo npm publish'",
            "env -S 'echo npm publish'",
            "git commit -m 'npm publish # note' && npm test",
            "echo 'npm publish # note'",
        ):
            self.assertFalse(
                pre_tool._bash_mentions_forbid(command, ["npm publish"]),
                repr(command),
            )

    def test_bash_forbid_shell_dash_c_invocation_denies(self):
        # Round-3 review minor m2, end-to-end: a genuine invocation hidden
        # behind a ``-c`` command-string wrapper is a violation and denies on
        # the (block_after + 1)-th call, like a plain ``npm publish``.
        for i, command in enumerate(
            ("bash -c \"npm publish\"", "sh -c 'npm publish'", "npx -c \"npm publish\"")
        ):
            rid = "r_%d" % (i + 1)
            with self.subTest(command=command):
                write_rules(
                    self.root,
                    [dict(id=rid, text="never run npm publish", scope="project",
                          forbid_text=["npm publish"], block_after=3)],
                )
                ev = {"tool_name": "Bash", "tool_input": {"command": command},
                      "session_id": "s1", "cwd": self.root}
                for _ in range(3):
                    out = pre_tool.handle(self.root, ev)
                    self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
                out = pre_tool.handle(self.root, ev)
                self.assertEqual(
                    out["hookSpecificOutput"]["permissionDecision"], "deny"
                )
                self.assertEqual(read_violations(self.root)[rid]["count"], 4)

    def test_cd_scripts_and_publish_denies_folder_rule(self):
        # Minor B: ``cd scripts && npm publish`` enforces the scripts/**
        # folder rule even though the command itself carries no path token.
        os.makedirs(os.path.join(self.root, "scripts"), exist_ok=True)
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["scripts/**"], forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "cd scripts && npm publish"},
              "session_id": "s1", "cwd": self.root}
        for _ in range(3):
            out = pre_tool.handle(self.root, ev)
            self.assertIsNotNone(out)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        out = pre_tool.handle(self.root, ev)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(read_violations(self.root)["r_1"]["count"], 4)

    def test_cd_escape_never_scopes_folder_rule(self):
        # Minor B + Risk R2: an escaping ``cd ..`` (which the confined cwd
        # resolves to the root itself) must never scope a folder rule — not
        # even a paths=["**"] one that would match the root and create a
        # brand-new project-wide deny.
        os.makedirs(os.path.join(self.root, "scripts"), exist_ok=True)
        write_rules(
            self.root,
            [
                dict(id="r_1", text="never publish", scope="folder",
                     paths=["scripts/**"], forbid_text=["npm publish"], block_after=3),
                dict(id="r_2", text="never publish anywhere", scope="folder",
                     paths=["**"], forbid_text=["npm publish"], block_after=3),
            ],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "cd .. && npm publish"},
              "session_id": "s1", "cwd": os.path.join(self.root, "scripts")}
        for _ in range(4):
            out = pre_tool.handle(self.root, ev)
            if out is not None:
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        self.assertEqual(read_violations(self.root), {})

    def test_cd_non_violating_still_reminds_once(self):
        # Positive control: a non-violating ``cd`` command against a
        # cd-scopable rule still only reminds once per session (never denies).
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder", paths=["**"],
                  forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "cd packages/api && npm test"},
              "session_id": "s1", "cwd": self.root}
        first = pre_tool.handle(self.root, ev)
        self.assertIsNotNone(first)
        self.assertNotIn("permissionDecision", first["hookSpecificOutput"])
        self.assertIsNone(pre_tool.handle(self.root, ev))  # once per session
        self.assertEqual(read_violations(self.root), {})

    def test_cd_tilde_expansion_never_scopes_folder_rule(self):
        # Round-3 review major (cd-escape): ``cd ~`` needs shell expansion —
        # bash goes to $HOME, OUTSIDE the project in the typical case. The old
        # candidate resolved the literal ``<root>/~`` path (in-root), scoped a
        # paths=["**"] folder forbid rule, and DENIED a command that actually
        # runs outside the project: a brand-new deny vector. It must never
        # scope (no deny, no count).
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["**"], forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "cd ~ && npm publish"},
              "session_id": "s1", "cwd": self.root}
        for _ in range(4):
            out = pre_tool.handle(self.root, ev)
            if out is not None:
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        self.assertEqual(read_violations(self.root), {})

    def test_cd_var_expansion_never_scopes_folder_rule(self):
        # The same escape via variable expansion: ``cd $HOME`` / a quoted
        # ``cd "$HOME"`` resolve to a lexically-unreachable target (usually
        # outside the project) and must never scope a folder rule.
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["**"], forbid_text=["npm publish"], block_after=3)],
        )
        for command in ("cd $HOME && npm publish", 'cd "$HOME" && npm publish'):
            with self.subTest(command=command):
                ev = {"tool_name": "Bash",
                      "tool_input": {"command": command},
                      "session_id": "s1", "cwd": self.root}
                for _ in range(4):
                    out = pre_tool.handle(self.root, ev)
                    if out is not None:
                        self.assertNotIn(
                            "permissionDecision", out["hookSpecificOutput"])
                self.assertEqual(read_violations(self.root), {})

    def test_cd_chained_escape_never_scopes_folder_rule(self):
        # The chain escape: ``cd scripts && cd ../..`` leaves the project
        # before ``npm publish`` runs, so the CHAIN (not just the leading
        # segment) must resolve to the final directory and fail the in-root
        # guard. The old first-segment-only resolution scoped ``scripts`` and
        # denied an out-of-project action.
        os.makedirs(os.path.join(self.root, "scripts"), exist_ok=True)
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["**"], forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "cd scripts && cd ../.. && npm publish"},
              "session_id": "s1", "cwd": self.root}
        for _ in range(4):
            out = pre_tool.handle(self.root, ev)
            if out is not None:
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        self.assertEqual(read_violations(self.root), {})

    def test_cd_chained_in_root_still_denies_folder_rule(self):
        # Chain resolution must still ENFORCE a genuine in-root chained cd:
        # ``cd scripts && cd api`` (both existing dirs) runs ``npm publish``
        # inside ``scripts/api`` and must deny the scripts/** rule — a guard
        # that the expansion/chain tightening did not over-reject.
        os.makedirs(os.path.join(self.root, "scripts", "api"), exist_ok=True)
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["scripts/**"], forbid_text=["npm publish"], block_after=3)],
        )
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "cd scripts && cd api && npm publish"},
              "session_id": "s1", "cwd": self.root}
        for _ in range(3):
            out = pre_tool.handle(self.root, ev)
            self.assertIsNotNone(out)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        out = pre_tool.handle(self.root, ev)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(read_violations(self.root)["r_1"]["count"], 4)

    def test_cd_scope_candidate_rejects_expansion_and_resolves_chain(self):
        # Direct unit on the cd scope candidate: expansion/reserved targets
        # are rejected, the ENTIRE leading cd chain resolves to the final
        # directory, only real in-root directories qualify, and a chain that
        # escapes (or returns to) the root is dropped.
        os.makedirs(os.path.join(self.root, "scripts", "api"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "other"), exist_ok=True)
        scripts_api = os.path.realpath(os.path.join(self.root, "scripts", "api"))
        other = os.path.realpath(os.path.join(self.root, "other"))
        self.assertEqual(
            pre_tool._cd_scope_candidate(
                "cd scripts && cd api && npm publish", self.root, self.root
            ),
            scripts_api,
        )
        self.assertEqual(
            pre_tool._cd_scope_candidate("cd other && npm publish", self.root, self.root),
            other,
        )
        # Shell-expansion / reserved targets: never a candidate.
        for command in (
            "cd ~ && npm publish",
            "cd ~/other-repo && npm publish",
            "cd $HOME && npm publish",
            'cd "$HOME" && npm publish',
            "cd - && npm publish",
        ):
            with self.subTest(command=command):
                self.assertIsNone(
                    pre_tool._cd_scope_candidate(command, self.root, self.root)
                )
        # Escaping / root-returning chains and invalid cds: never a candidate.
        self.assertIsNone(
            pre_tool._cd_scope_candidate(
                "cd scripts && cd ../.. && npm publish", self.root, self.root
            )
        )
        self.assertIsNone(
            pre_tool._cd_scope_candidate(
                "cd other && cd .. && npm publish", self.root, self.root
            )
        )
        self.assertIsNone(
            pre_tool._cd_scope_candidate(
                "cd scripts api && npm publish", self.root, self.root
            )
        )
        # A directory that does not exist is not a candidate even in-root.
        self.assertIsNone(
            pre_tool._cd_scope_candidate(
                "cd missing && npm publish", self.root, self.root
            )
        )
        # No leading cd at all: never a candidate.
        self.assertIsNone(
            pre_tool._cd_scope_candidate("npm publish", self.root, self.root)
        )

    def test_top_level_cwd_used_for_folder_scoping(self):
        # Finding #2: the PreToolUse event carries cwd at the TOP level
        # (data["cwd"]); the code must honor it for relative-token scoping
        # instead of silently ignoring it and falling back to root.
        os.makedirs(os.path.join(self.root, "packages", "api"), exist_ok=True)
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["packages/api/**"], forbid_text=["npm publish"], block_after=3)],
        )
        api_cwd = os.path.join(self.root, "packages", "api")
        ev = {"tool_name": "Bash",
              "tool_input": {"command": "npm publish out.js"},
              "session_id": "s1", "cwd": api_cwd}
        for _ in range(3):
            out = pre_tool.handle(self.root, ev)
            self.assertIsNotNone(out)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        out = pre_tool.handle(self.root, ev)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_top_level_cwd_wins_over_out_of_root_tool_input_cwd(self):
        # Finding #2 chain order: when both are present the top-level cwd is
        # honoured (the tool_input.cwd is only a fallback), so an out-of-root
        # tool_input.cwd never steals the scoping from an in-root top-level
        # cwd.
        os.makedirs(os.path.join(self.root, "packages", "api"), exist_ok=True)
        write_rules(
            self.root,
            [dict(id="r_1", text="never publish", scope="folder",
                  paths=["packages/api/**"], forbid_text=["npm publish"], block_after=3)],
        )
        api_cwd = os.path.join(self.root, "packages", "api")
        with tempfile.TemporaryDirectory() as other:
            ev = {"tool_name": "Bash",
                  "tool_input": {"command": "npm publish out.js", "cwd": other},
                  "session_id": "s1", "cwd": api_cwd}
            for _ in range(3):
                out = pre_tool.handle(self.root, ev)
                self.assertIsNotNone(out)
                self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
            out = pre_tool.handle(self.root, ev)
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
