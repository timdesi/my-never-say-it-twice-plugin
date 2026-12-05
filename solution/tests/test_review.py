import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 8 — review: capture, distill, dedup, native import, proposal flow."""
import os
import tempfile
import unittest

from lib import capture, proposals, rules as rules_mod, storage
from lib.rules import NSIT_END, NSIT_START, Rule
from lib.review import run_review

import pre_tool


def s(prefix, body, suffix=""):
    return "".join((prefix, body, suffix))


def make_project(claude_md=None):
    td = tempfile.mkdtemp()
    with open(os.path.join(td, "CLAUDE.md"), "w") as fh:
        fh.write(claude_md if claude_md is not None else "# Repo\n")
    return td


def rules_of(td):
    return rules_mod.load_rules(td)


def proposals_of(td):
    return storage.read_json(os.path.join(
        td, ".claude", "project-memory", "state", "proposals.json"
    ), default=[])


def decisions_of(td):
    return storage.read_jsonl(os.path.join(
        td, ".claude", "project-memory", "raw", "decisions.jsonl"
    ))


def failures_of(td):
    return storage.read_jsonl(os.path.join(
        td, ".claude", "project-memory", "raw", "failures.jsonl"
    ))


def memory_of(td):
    with open(os.path.join(td, ".claude", "project-memory", "memory.md")) as fh:
        return fh.read()


def tree_snapshot(td):
    snap = {}
    for dirpath, _dirs, files in os.walk(td):
        if ".claude" in dirpath.split(os.sep) and "project-memory" in dirpath:
            continue
        for name in files:
            full = os.path.join(dirpath, name)
            with open(full, "rb") as fh:
                snap[full] = fh.read()
    return snap


class TestMemoryMarkerCapture(unittest.TestCase):
    def test_marker_creates_one_redacted_entry_and_rule(self):
        td = make_project()
        run_review(td, session_id="s1", last_assistant_message="Done.\nMEMORY: Always use the api layer because it is clean\n")
        rows = decisions_of(td)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "agent")
        self.assertFalse(rows[0]["candidate"])
        self.assertIn("it is clean", rows[0]["reason_hint"])
        rls = rules_of(td)
        self.assertEqual(len(rls), 1)
        self.assertIn("Always use the api layer", rls[0].text)
        self.assertIn("it is clean", rls[0].why)
        # A project rule got an add proposal.
        kinds = [p["kind"] for p in proposals_of(td) if p["state"] == "pending"]
        self.assertIn("add", kinds)

    def test_possible_agreement_is_candidate(self):
        td = make_project()
        run_review(td, session_id="s1",
                   last_assistant_message="From now on I'll keep the api layer thin.")
        rows = decisions_of(td)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["candidate"])


class TestFailureDistillation(unittest.TestCase):
    def _seed_two_failures(self, td):
        for _ in range(2):
            capture.append_failure(td, tool_name="Bash", command="npm test",
                                   error="Error: 1 test failed", session_id="s1")

    def test_two_identical_failures_one_proposed_rule(self):
        td = make_project()
        self._seed_two_failures(td)
        run_review(td, session_id="s1")
        rls = rules_of(td)
        learning = [r for r in rls if r.kind == "learning"]
        self.assertEqual(len(learning), 1)
        adds = [p for p in proposals_of(td) if p["kind"] == "add"]
        self.assertEqual(len(adds), 1)

    def test_single_failure_no_proposed_rule_raw_kept(self):
        td = make_project()
        capture.append_failure(td, tool_name="Bash", command="npm test",
                               error="Error: 1 test failed", session_id="s1")
        run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td) if r.kind == "learning"], [])
        self.assertEqual(len(failures_of(td)), 1)
        self.assertEqual([p for p in proposals_of(td) if p["kind"] == "add"], [])

    def test_duplicate_candidate_no_new_proposal(self):
        td = make_project()
        self._seed_two_failures(td)
        run_review(td, session_id="s1")
        self.assertEqual(len(proposals_of(td)), 1)
        self._seed_two_failures(td)
        run_review(td, session_id="s1")
        # Dedup: identical rule already exists -> no duplicate proposal.
        self.assertEqual(len(proposals_of(td)), 1)
        learning = [r for r in rules_of(td) if r.kind == "learning"]
        self.assertEqual(len(learning), 1)


class TestConflictAndReplace(unittest.TestCase):
    def test_conflicting_rule_replace_with_replace_id(self):
        td = make_project()
        rules_mod.save_rules(
            td, [Rule(id="r_old", text="run npm publish to release the package")]
        )
        capture.append_decision(
            td, text="never run npm publish, use the release script instead",
            actor="user", session_id="s1",
        )
        run_review(td, session_id="s1")
        replaces = [p for p in proposals_of(td) if p["kind"] == "replace"]
        self.assertEqual(len(replaces), 1)
        self.assertEqual(replaces[0]["replace_id"], "r_old")

    def test_stale_native_line_replace_line_proposal(self):
        td = make_project(
            "# Repo\n- always run npm publish to release the package\n"
        )
        run_review(td, session_id="s1")
        native = [r for r in rules_of(td) if "native" in r.source]
        self.assertEqual(len(native), 1)
        capture.append_decision(
            td,
            text="never run npm publish to release, use the release script",
            actor="user", session_id="s2",
        )
        run_review(td, session_id="s2")
        rls = [p for p in proposals_of(td) if p["kind"] == "replace_line"]
        self.assertEqual(len(rls), 1)
        self.assertIn("always run npm publish", rls[0]["target_line"])

    def test_native_import_merge_with_captured_rule_no_duplicate(self):
        td = make_project("- always run the linter before committing\n")
        run_review(td, session_id="s1")
        self.assertEqual(len(rules_of(td)), 1)
        capture.append_decision(
            td, text="always run the linter before committing", actor="user",
            session_id="s2",
        )
        run_review(td, session_id="s2")
        same = [r for r in rules_of(td) if r.text == "always run the linter before committing"]
        self.assertEqual(len(same), 1)
        self.assertIn("native", same[0].source)
        self.assertIn("capture", same[0].source)


class TestNativeSecrets(unittest.TestCase):
    def test_native_secret_line_persists_nowhere(self):
        token = s("se", "c") + "-" + "r" * 30
        line = "- never run deploy --api" + "key " + token
        td = make_project("# Repo\n" + line + "\n")
        run_review(td, session_id="s1")
        rls = rules_of(td)
        self.assertEqual(len(rls), 1)
        self.assertNotIn(token, rls[0].text)
        self.assertNotIn(token, memory_of(td))
        blob = (
            storage.read_json(os.path.join(td, ".claude", "project-memory", "rules.json"), default=[])
            + proposals_of(td)
            + decisions_of(td)
            + failures_of(td)
        )
        text = str(blob)
        self.assertNotIn(token, text)


class TestIndexViaReview(unittest.TestCase):
    def test_folder_rule_renders_bare_title_only(self):
        td = make_project()
        os.makedirs(os.path.join(td, "packages", "api"))
        with open(os.path.join(td, "packages", "api", "gen.py"), "w") as fh:
            fh.write("x")
        capture.append_decision(
            td,
            text="remember to regenerate packages/api/gen.py because hand edits are lost",
            actor="user", session_id="s1",
            files=["packages/api/gen.py"],
            reason="hand edits are lost",
        )
        run_review(td, session_id="s1")
        md = memory_of(td)
        folder_lines = [l for l in md.splitlines() if "(folder)" in l]
        self.assertEqual(len(folder_lines), 1)
        title = folder_lines[0].split("(folder)")[1].strip()
        self.assertLessEqual(len(title), 60)
        self.assertNotIn("hand edits are lost", folder_lines[0])

    def test_index_caps_with_500_rules(self):
        td = make_project()
        many = [
            Rule(id="r_%03d" % i, text="Rule number %d " % i + "x" * 40,
                 created="2026-12-05T%02d:00:00Z" % (i // 60))
            for i in range(500)
        ]
        rules_mod.save_rules(td, many)
        run_review(td, session_id="s1")
        md = memory_of(td)
        self.assertLessEqual(len(md.splitlines()), 200)
        self.assertLessEqual(len(md), 10000)

    def test_accepted_rule_in_managed_block_omitted_from_index(self):
        claude = (
            "# Repo\n"
            + NSIT_START
            + "\n- keep generated files out of git\n"
            + NSIT_END
            + "\n"
        )
        td = make_project(claude)
        rules_mod.save_rules(
            td, [Rule(id="r_block", text="keep generated files out of git")]
        )
        run_review(td, session_id="s1")
        md = memory_of(td)
        self.assertNotIn("keep generated files out of git", md)


class TestClassifierMergeScope(unittest.TestCase):
    """security-2-1: a captured classifier merged onto an identical native
    line must carry the candidate's folder scope/paths, or the deny would turn
    a file-scoped "never edit X" into a project-wide block on unrelated
    paths."""

    def test_merged_enforceable_rule_denies_only_its_folder(self):
        claude = "# Repo\n- never edit dist/out.js because it is generated\n"
        td = make_project(claude)
        os.makedirs(os.path.join(td, "dist"))
        with open(os.path.join(td, "dist", "out.js"), "w") as fh:
            fh.write("window.x = 1\n")
        # A captured folder decision whose text matches the native line verbatim.
        capture.append_decision(
            td,
            text="never edit dist/out.js because it is generated",
            actor="user", session_id="s1",
            files=["dist/out.js"],
            reason="generated output",
        )
        run_review(td, session_id="s1")

        merged = [r for r in rules_of(td) if "dist/out.js" in r.text]
        self.assertEqual(len(merged), 1)
        r = merged[0]
        self.assertTrue(r.can_enforce())
        self.assertEqual(r.scope, "folder")
        self.assertEqual(r.paths, ["dist/out.js"])
        self.assertEqual(r.refs, ["dist/out.js"])

        # Writing into the scoped folder reminds 3x then blocks.
        ev = {"tool_name": "Write",
              "tool_input": {"file_path": "dist/out.js"},
              "session_id": "sB"}
        for _ in range(3):
            out = pre_tool.handle(td, ev)
            self.assertIsNotNone(out)
            self.assertNotIn("permissionDecision", out["hookSpecificOutput"])
        blocked = pre_tool.handle(td, ev)
        self.assertEqual(blocked["hookSpecificOutput"]["permissionDecision"], "deny")

        # Writing an UNRELATED path never reminds, increments or blocks: the
        # merged rule stays folder-scoped (security-2-1).
        other = {"tool_name": "Write",
                 "tool_input": {"file_path": "src/other.py"},
                 "session_id": "sB"}
        self.assertIsNone(pre_tool.handle(td, other))
        self.assertIsNone(pre_tool.handle(td, other))


class TestConfinementAndInvariants(unittest.TestCase):
    def test_review_never_writes_outside_memory_dir(self):
        td = make_project("# Repo\n- a plain line that is not a rule\n")
        before = tree_snapshot(td)
        run_review(td, session_id="s1",
                   last_assistant_message="MEMORY: Always use the api layer\n")
        after = tree_snapshot(td)
        self.assertEqual(before, after)
        # memory files were created under the memory dir.
        self.assertTrue(os.path.isdir(os.path.join(td, ".claude", "project-memory")))

    def test_stop_additional_context_once_per_session_and_no_decision(self):
        td = make_project()
        r1 = run_review(td, session_id="s1",
                        last_assistant_message="MEMORY: Always use the api layer\n")
        # run_review returns exactly one key; nothing decision-shaped leaks
        # (fit-1-10: the old assertNotIn('decision', r1) could never fail).
        self.assertEqual(set(r1), {"additional_context"})
        self.assertIsNotNone(r1["additional_context"])
        self.assertIn("pending memory proposals", r1["additional_context"])
        # Second Stop in the same session proposes nothing / no re-nag.
        r2 = run_review(td, session_id="s1")
        self.assertIsNone(r2["additional_context"])
        self.assertEqual(set(r2), {"additional_context"})

    def test_stop_hook_active_does_nothing(self):
        td = make_project()
        res = run_review(td, session_id="s1", stop_hook_active=True,
                         last_assistant_message="MEMORY: Always use the api layer\n")
        self.assertIsNone(res["additional_context"])
        self.assertEqual(decisions_of(td), [])
        self.assertEqual(os.listdir(os.path.join(td, ".claude", "project-memory")) if os.path.isdir(os.path.join(td, ".claude", "project-memory")) else [], [])

    def test_too_early_retirement_until_done_rule(self):
        td = make_project()
        rules_mod.save_rules(
            td, [Rule(id="r_u", text="use the gen script", until="file:" + "gone.py")]
        )
        run_review(td, session_id="s1")
        self.assertEqual(rules_of(td)[0].status, "done")
        self.assertNotIn("use the gen script", memory_of(td))

    def test_duplicate_proposal_expiry_after_sessions(self):
        td = make_project()
        capture.append_failure(td, tool_name="Bash", command="npm test",
                               error="Error: boom", session_id="s1")
        capture.append_failure(td, tool_name="Bash", command="npm test",
                               error="Error: boom", session_id="s1")
        run_review(td, session_id="s1")  # review 1 -> proposal created
        for _ in range(3):
            run_review(td, session_id="s9")  # later reviews, no new props
        props = proposals_of(td)
        adds = [p["state"] for p in props if p.get("kind") == "add"]
        self.assertTrue(all(st != "pending" for st in adds), adds)


class TestEntryPointStalenessAndSecrets(unittest.TestCase):
    """Entry-point (run_review-level) coverage the plan names (correctness-1-14)."""

    def test_refs_gone_drives_rule_to_stale_through_run_review(self):
        td = make_project()
        ref = os.path.join(td, "src", "gen.py")
        os.makedirs(os.path.dirname(ref))
        with open(ref, "w") as fh:
            fh.write("x")
        rules_mod.save_rules(
            td, [Rule(id="r_ref", text="regenerate via src/gen.py", refs=["src/gen.py"])]
        )
        os.unlink(ref)
        run_review(td, session_id="s1")
        self.assertEqual(rules_of(td)[0].status, "stale")
        self.assertNotIn("regenerate via src", memory_of(td))

    def test_until_date_retires_at_stop(self):
        from lib.capture import utc_now
        td = make_project()
        rules_mod.save_rules(
            td, [Rule(id="r_d", text="keep the legacy shim", until="date:2026-01-01")]
        )
        run_review(
            td, session_id="s1",
            now=int(utc_now().replace(year=2026, month=12, day=5).timestamp()),
        )
        self.assertEqual(rules_of(td)[0].status, "done")
        self.assertNotIn("keep the legacy shim", memory_of(td))

    def test_secret_shaped_error_never_reaches_learning_rule_or_proposals(self):
        # Two identical failures whose error is a colon-less secret-shaped
        # string distill a learning rule; the token must not survive in
        # rules.json, memory.md or proposals.json (the M1 error path).
        token = s("sk-", "p" * 30)
        td = make_project()
        for _ in range(2):
            capture.append_failure(
                td, tool_name="Bash", command="npm run ship",
                error=token, session_id="s1",
            )
        run_review(td, session_id="s1")
        blob = " ".join([
            str(r.to_dict()) for r in rules_of(td)
        ]) + memory_of(td) + str(proposals_of(td))
        self.assertNotIn(token, blob)
        self.assertTrue(any(r.kind == "learning" for r in rules_of(td)))

    def test_native_secret_line_replace_line_body_is_clean(self):
        # A captured conflict against a secret-bearing native line yields a
        # replace_line proposal whose target_line and body carry no secret
        # (security-1-4 / correctness-1-14).
        token = s("sk-", "q" * 30)
        td = make_project("# Repo\n- never deploy with --key %s\n" % token)
        run_review(td, session_id="s1")
        capture.append_decision(
            td, text="never deploy with a key at all, use vaultctl",
            actor="user", session_id="s2",
        )
        run_review(td, session_id="s2")
        blob = str(proposals_of(td)) + " ".join(
            str(r.to_dict()) for r in rules_of(td)
        )
        self.assertNotIn(token, blob)

    def test_remove_reoffered_while_line_stays_in_block(self):
        # correctness-1-6: once a rule is done/stale but its line is still in
        # the managed block, a removal proposal must keep being offered (an
        # expired one is re-created) so the line never persists silently.
        claude = (
            "# Repo\n" + NSIT_START + "\n- keep dist out of git\n" + NSIT_END + "\n"
        )
        td = make_project(claude)
        rules_mod.save_rules(
            td, [Rule(id="r_d", text="keep dist out of git", status="done")]
        )
        run_review(td, session_id="s1")

        def live_removes():
            return [
                p for p in proposals_of(td)
                if p.get("kind") == "remove" and p.get("state") in ("pending", "shown")
            ]

        self.assertTrue(live_removes())
        for i in range(5):
            run_review(td, session_id="s%d" % (i + 2))
        self.assertTrue(live_removes())


if __name__ == "__main__":
    unittest.main()
