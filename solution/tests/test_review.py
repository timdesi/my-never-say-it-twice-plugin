import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 8 — review: capture, distill, dedup, native import, proposal flow."""
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from lib import capture, proposals, rules as rules_mod, storage
from lib.rules import NSIT_END, NSIT_START, Rule
from lib.review import run_review

import lib.review as review_mod
import pre_tool
import prompt_context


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

    def test_non_marker_never_reply_yields_no_add_proposal(self):
        # PR #2: a possible-agreement candidate row (stored for provenance)
        # must never be promoted to a rule + add proposal on its own strength;
        # only a durable (candidate=False) row — a MEMORY: marker or a captured
        # user decision — can become a rule.
        td = make_project()
        run_review(td, session_id="s1",
                   last_assistant_message="We should never deploy on Fridays.")
        rows = decisions_of(td)
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["candidate"])
        self.assertEqual([r for r in rules_of(td) if "deploy" in r.text], [])
        self.assertEqual(
            [p for p in proposals_of(td)
             if p["kind"] == "add" and "deploy" in p.get("content", "")],
            [],
        )

    def test_candidate_confirmed_by_later_memory_marker_is_promoted(self):
        # PR #2 confirmation path: a later durable MEMORY: row with the same
        # text promotes normally (dedup_merge suppresses a repeat).
        td = make_project()
        run_review(td, session_id="s1",
                   last_assistant_message="From now on never edit generated files.")
        self.assertEqual(len(decisions_of(td)), 1)
        self.assertTrue(decisions_of(td)[0]["candidate"])
        self.assertEqual(
            [r for r in rules_of(td) if "generated files" in r.text], []
        )
        run_review(td, session_id="s2",
                   last_assistant_message="MEMORY: never edit generated files.")
        durable = [
            r for r in decisions_of(td)
            if r["actor"] == "agent" and not r["candidate"]
        ]
        self.assertEqual(len(durable), 1)
        self.assertEqual(
            len([r for r in rules_of(td) if "generated files" in r.text]), 1
        )
        self.assertEqual(
            len([p for p in proposals_of(td) if p["kind"] == "add"]), 1
        )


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

    def test_identical_failures_across_windows_learn(self):
        # PR #3: the ≥2 same-signature gate is CUMULATIVE across the whole
        # failures log, not per Stop-window — rows are never consumed, so a
        # signature that reaches 2 across separate sessions still learns.
        td = make_project()
        capture.append_failure(td, tool_name="Bash", command="npm test",
                               error="Error: 1 test failed", session_id="s1")
        run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td) if r.kind == "learning"], [])
        self.assertEqual(len(failures_of(td)), 1)  # row stays raw, unconsumed
        capture.append_failure(td, tool_name="Bash", command="npm test",
                               error="Error: 1 test failed", session_id="s2")
        run_review(td, session_id="s2")
        learning = [r for r in rules_of(td) if r.kind == "learning"]
        self.assertEqual(len(learning), 1)
        self.assertEqual(len(failures_of(td)), 2)
        self.assertEqual(len([p for p in proposals_of(td) if p["kind"] == "add"]), 1)

    def test_failure_learning_text_is_single_line(self):
        # m1 (impl review): the learning-rule body built from failure rows
        # must be collapsed to one logical line (invariant #6), so a
        # multi-line error can never embed a "\n" into rules.json/proposals.
        td = make_project()
        for _ in range(2):
            capture.append_failure(td, tool_name="Bash", command="npm test",
                                   error="boom\nsecond line", session_id="s1")
        run_review(td, session_id="s1")
        learning = [r for r in rules_of(td) if r.kind == "learning"]
        self.assertEqual(len(learning), 1)
        self.assertNotIn("\n", learning[0].text)
        adds = [p for p in proposals_of(td) if p["kind"] == "add"]
        self.assertEqual(len(adds), 1)
        # Content is the exact one-line rule text + a single trailing line
        # terminator (no embedded newline from the multi-line error).
        self.assertEqual(adds[0]["content"], "- %s\n" % learning[0].text)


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

    def test_multiline_candidate_builds_single_line_proposals(self):
        # PR #4: multi-line captured text must collapse to one logical line in
        # the stored rule and in every add/replace/remove proposal built from
        # it, so proposals.apply_proposal's per-line compare really matches.
        td = make_project()
        capture.append_decision(
            td,
            text="Always regenerate the docs.\nThey are rebuilt by the CI pipeline.",
            actor="user", session_id="s1",
        )
        run_review(td, session_id="s1")
        rls = rules_of(td)
        self.assertEqual(len(rls), 1)
        self.assertNotIn("\n", rls[0].text)
        self.assertEqual(
            rls[0].text,
            "Always regenerate the docs. They are rebuilt by the CI pipeline.",
        )
        for p in proposals_of(td):
            if p["kind"] in ("add", "replace", "remove"):
                self.assertNotIn("\n", p.get("target_line", ""))
                self.assertNotIn("\n", p.get("content", "").rstrip("\n"))

    def test_multiline_remove_target_really_removes_line(self):
        # PR #4 end-to-end: a remove proposal for a multi-line rule whose
        # single-line rendering already sits in the managed block must carry a
        # single-line target so applying it removes the superseded line.
        line = "- never edit dist/out.js. It is generated."
        claude = "# Repo\n" + NSIT_START + "\n" + line + "\n" + NSIT_END + "\n"
        td = make_project(claude)
        rules_mod.save_rules(
            td,
            [Rule(id="r_u", text="never edit dist/out.js.\nIt is generated.",
                  until="file:" + "ghost-xyz")],
        )
        run_review(td, session_id="s1")
        removes = [p for p in proposals_of(td) if p["kind"] == "remove"]
        self.assertEqual(len(removes), 1)
        p = removes[0]
        self.assertNotIn("\n", p["target_line"])
        self.assertEqual(p["target_line"], "- never edit dist/out.js. It is generated.")
        out = proposals.apply_proposal(claude, p)
        self.assertNotIn("never edit dist/out.js", out)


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

    def test_unresolvable_until_not_retired_same_stop(self):
        # PR #1: a rule with an unresolvable merge-style until target must be
        # stored with until == "" and stay active — never fabricated into a
        # missing file: target that vacuously retires it in the same Stop that
        # created it (and offers a remove for a rule that just appeared).
        td = make_project()
        capture.append_decision(
            td,
            text="Never deploy until the api migration is merged.",
            actor="user", session_id="s1",
        )
        run_review(td, session_id="s1")
        rls = rules_of(td)
        self.assertEqual(len(rls), 1)
        self.assertEqual(rls[0].until, "")
        self.assertEqual(rls[0].status, "active")
        self.assertEqual([p for p in proposals_of(td) if p["kind"] == "remove"], [])
        run_review(td, session_id="s2")
        self.assertEqual(rules_of(td)[0].status, "active")
        self.assertEqual([p for p in proposals_of(td) if p["kind"] == "remove"], [])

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

    def test_run_review_preserves_unrelated_meta_fields(self):
        # minor-2: run_review's final meta persist must be a locked merge
        # (update_meta), preserving fields another hook set concurrently —
        # never a snapshot clobber that drops rule_loaded or a sentinel.
        td = make_project()
        storage.update_meta(td, lambda m: m.update({
            "rule_loaded": {"CLAUDE.md": 5},
            "sentinel": "keep-me",
        }))
        run_review(td, session_id="s1",
                   last_assistant_message="MEMORY: Always use the api layer\n")
        meta = storage.read_meta(td)
        self.assertEqual(meta.get("sentinel"), "keep-me")
        self.assertEqual(meta.get("rule_loaded"), {"CLAUDE.md": 5})
        self.assertTrue(meta.get("last_review_ts"))
        self.assertGreaterEqual(int(meta.get("review_count") or 0), 1)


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


class TestReviewCutoffAndDedup(unittest.TestCase):
    """PR review minor-1 (cutoff before the reads) and minor-3 (enforce dedup)."""

    def test_decision_appended_during_review_is_distilled_next_window(self):
        # minor-1: the review cutoff is captured before the raw-log reads, so a
        # decision appended mid-review by a non-locked writer (e.g. the
        # UserPromptSubmit append) is distilled by the NEXT review, never lost
        # between the read and an end-of-review stamp.
        td = make_project()
        real_decisions_since = review_mod.decisions_since
        state = {"calls": 0}

        def sniffing(root, last_ts):
            state["calls"] += 1
            rows = real_decisions_since(root, last_ts)
            if state["calls"] == 1:
                capture.append_decision(
                    td, text="Always run the smoke test.", actor="user",
                    session_id="s_mid",
                )
            return rows

        with mock.patch.object(review_mod, "decisions_since", side_effect=sniffing):
            run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td) if "smoke test" in r.text], [])
        run_review(td, session_id="s2")
        self.assertEqual(
            len([r for r in rules_of(td) if "smoke test" in r.text]), 1
        )
        adds = [p for p in proposals_of(td) if p["kind"] == "add"]
        self.assertTrue(any("smoke test" in p.get("content", "") for p in adds))

    def test_enforce_proposal_offered_once_per_rule(self):
        # minor-3: while a pending/shown enforce proposal exists for a rule,
        # later Stops must not append a duplicate.
        td = make_project("- always run the linter before committing\n")
        run_review(td, session_id="s1")  # imports the native rule
        storage.update_meta(
            td, lambda m: m.setdefault("rule_loaded", {}).update({"CLAUDE.md": 3})
        )
        run_review(td, session_id="s2")  # offers the enforce proposal
        run_review(td, session_id="s3")  # must NOT offer a second

        def live_enforces():
            return [
                p for p in proposals_of(td)
                if p.get("kind") == "enforce"
                and p.get("state") in ("pending", "shown")
            ]

        self.assertEqual(len(live_enforces()), 1)

    def test_enforce_proposal_skips_non_active_rule(self):
        # Review m4: a disabled/done/stale native rule must not be offered an
        # enforce proposal even while its instruction path keeps a hot counter.
        td = make_project("- always run the linter before committing\n")
        run_review(td, session_id="s1")  # imports the native rule
        rls = rules_mod.load_rules(td)
        self.assertEqual(len(rls), 1)
        rls[0].status = "disabled"
        rules_mod.save_rules(td, rls)
        storage.update_meta(
            td, lambda m: m.setdefault("rule_loaded", {}).update({"CLAUDE.md": 3})
        )
        run_review(td, session_id="s2")
        # The disabled rule must never come back as an enforce offer, and no
        # fresh active twin may be re-imported from the still-present native
        # line (import_native_rules dedups against the working list).
        self.assertEqual(rules_mod.load_rules(td)[0].status, "disabled")
        self.assertEqual(
            [p for p in proposals_of(td) if p.get("kind") == "enforce"],
            [],
        )


class TestReplaceDeferral(unittest.TestCase):
    """Finding #1: a rule that conflicts with a captured decision stays
    ``active`` while its replace/replace_line proposal is pending or expired;
    it is marked ``disabled`` only when that proposal's state is ``applied``
    (observed at the next review). Learning candidates never create a replace
    proposal and never disable a user rule."""

    def _seed_conflicting_publish(self, td):
        rules_mod.save_rules(
            td, [Rule(id="r_old", text="run npm publish to release the package",
                      status="active", scope="project")]
        )
        capture.append_decision(
            td, text="never run npm publish, use the release script instead",
            actor="user", session_id="s1",
        )

    def test_declined_expired_replace_keeps_conflicting_rule_active(self):
        td = make_project()
        self._seed_conflicting_publish(td)
        run_review(td, session_id="s1")
        replaces = [p for p in proposals_of(td) if p["kind"] == "replace"]
        self.assertEqual(len(replaces), 1)
        self.assertEqual(replaces[0]["replace_id"], "r_old")
        # Drafting the replace proposal must NOT disable the superseded rule.
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(len(old), 1)
        self.assertEqual(old[0].status, "active")

        # Decline/expire the replace: the conflicting rule stays active through
        # the next review and still surfaces in memory.md.
        proposals.mark_proposal(td, replaces[0]["id"], "expired")
        run_review(td, session_id="s2")
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(len(old), 1)
        self.assertEqual(old[0].status, "active")
        self.assertIn("run npm publish to release the package", memory_of(td))
        self.assertEqual(
            [p for p in proposals_of(td)
             if p.get("kind") in ("replace", "replace_line")
             and p.get("state") == "applied"],
            [],
        )

    def test_applied_replace_disables_superseded_rule_at_next_review(self):
        td = make_project()
        self._seed_conflicting_publish(td)
        run_review(td, session_id="s1")
        replaces = [p for p in proposals_of(td) if p["kind"] == "replace"]
        self.assertEqual(len(replaces), 1)
        pid = replaces[0]["id"]
        # Drafting the replace must not disable the superseded rule yet.
        old_draft = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(old_draft[0].status, "active")

        # The user accepts: the memory skill marks the proposal applied (there
        # is no Python accept hook), then the next Stop reviews again.
        proposals.mark_proposal(td, pid, "applied")
        run_review(td, session_id="s2")
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(len(old), 1)
        self.assertEqual(old[0].status, "disabled")
        self.assertNotIn("run npm publish to release the package", memory_of(td))
        replacer = [
            r for r in rules_of(td)
            if r.text == "never run npm publish, use the release script instead"
        ]
        self.assertEqual(len(replacer), 1)
        self.assertEqual(replacer[0].status, "active")
        self.assertIn(replacer[0].text, memory_of(td))

        # Idempotent: the next review keeps the disabled state stable.
        run_review(td, session_id="s3")
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(old[0].status, "disabled")

    def test_learning_candidate_never_disables_user_rule(self):
        td = make_project()
        # An active user project rule whose topic overlaps the failure-derived
        # learning text (both carry "failed"/"command"/"check" — the backtick
        # source of the learning sentence must not defeat _topics_conflict).
        rules_mod.save_rules(
            td, [Rule(id="r_old",
                      text="check the failed command log before retrying",
                      status="active", scope="project")]
        )
        # Two identical failures -> a kind="learning" candidate.
        for _ in range(2):
            capture.append_failure(
                td, tool_name="Bash", command="npm publish",
                error="Auth failed: 401", session_id="s1",
            )
        run_review(td, session_id="s1")
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(len(old), 1)
        self.assertEqual(old[0].status, "active")
        self.assertEqual(
            [p for p in proposals_of(td)
             if p.get("kind") in ("replace", "replace_line")],
            [],
        )
        learning = [r for r in rules_of(td) if r.kind == "learning"]
        self.assertEqual(len(learning), 1)

    def test_reassertion_of_disabled_rule_after_applied_replace_is_not_swallowed(self):
        # Review M1: after an applied replace disables the superseded rule, a
        # verbatim re-assertion of that rule's text — the natural recovery act
        # — must fall through to a fresh active rule + add proposal. The
        # disabled rule must NOT absorb the identical text in dedup_merge's
        # identical branch (which is filtered to active rules only), or the
        # user gets neither the restored rule nor any proposal for it.
        td = make_project()
        rules_mod.save_rules(
            td, [Rule(id="r_old",
                      text="src/gen.js is generated, never edit it",
                      status="active", scope="project")]
        )
        # The file the replacer names must exist so the folder-scoped replacer
        # is not retired by refs staleness during this test.
        os.makedirs(os.path.join(td, "src"), exist_ok=True)
        with open(os.path.join(td, "src", "gen.js"), "w") as fh:
            fh.write("// generated\n")
        # A conflicting decision carrying a file target -> a folder-scoped
        # candidate that replaces r_old (which stays active until accepted).
        capture.append_decision(
            td, text="never edit src/gen.js by hand, run the generator instead",
            actor="user", files=["src/gen.js"], session_id="s1",
        )
        run_review(td, session_id="s1")
        replaces = [p for p in proposals_of(td) if p["kind"] == "replace"]
        self.assertEqual(len(replaces), 1)
        self.assertEqual(replaces[0]["replace_id"], "r_old")
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(old[0].status, "active")

        # The user accepts the replace -> r_old is disabled at the next Stop.
        proposals.mark_proposal(td, replaces[0]["id"], "applied")
        run_review(td, session_id="s2")
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(old[0].status, "disabled")

        # The user re-asserts the old rule's exact text.
        capture.append_decision(
            td, text="src/gen.js is generated, never edit it",
            actor="user", session_id="s3",
        )
        run_review(td, session_id="s3")

        refreshed = [
            r for r in rules_of(td)
            if r.text == "src/gen.js is generated, never edit it"
            and r.status == "active"
        ]
        # A fresh active rule exists for the re-asserted text: it is neither
        # swallowed by the disabled rule nor merged onto it.
        self.assertEqual(len(refreshed), 1)
        self.assertNotEqual(refreshed[0].id, "r_old")
        old = [r for r in rules_of(td) if r.id == "r_old"]
        self.assertEqual(old[0].status, "disabled")
        # The recovery is surfaced to the user as an add proposal.
        adds = [p for p in proposals_of(td)
                if p["kind"] == "add" and p["state"] in ("pending", "shown")]
        self.assertTrue(
            any("src/gen.js is generated, never edit it" in p.get("content", "")
                for p in adds),
            "re-assertion of a disabled rule must be surfaced as an add proposal",
        )


class TestFolderRuleGrace(unittest.TestCase):
    """Finding #2: a just-captured folder rule is never assessed for
    refs/symbols staleness in the Stop that created it; that evaluation starts
    from the next Stop (a "never edit src/new/x.js" for a not-yet-created file
    must not retire in the same Stop it appeared)."""

    def _capture_new_folder_rule(self, td):
        capture.append_decision(
            td,
            actor="user",
            text="never edit src/new/x.js until the api exists",
            files=["src/new/x.js"],
            session_id="s1",
        )

    def test_just_captured_folder_rule_stays_active_at_creation(self):
        td = make_project()
        self._capture_new_folder_rule(td)
        run_review(td, session_id="s1")
        folder = [r for r in rules_of(td) if r.scope == "folder"]
        self.assertEqual(len(folder), 1)
        r = folder[0]
        self.assertEqual(r.paths, ["src/new/x.js"])
        self.assertEqual(r.refs, ["src/new/x.js"])
        self.assertEqual(r.status, "active")
        self.assertIn(r.id, memory_of(td))
        # No remove proposal is offered for a rule that just appeared.
        self.assertEqual([p for p in proposals_of(td) if p["kind"] == "remove"], [])

    def test_ref_staleness_begins_at_next_review(self):
        td = make_project()
        self._capture_new_folder_rule(td)
        run_review(td, session_id="s1")
        folder = [r for r in rules_of(td) if r.scope == "folder"]
        self.assertEqual(folder[0].status, "active")
        # The file still does not exist: from the NEXT Stop the ref is
        # evaluated normally -> stale + a remove proposal.
        run_review(td, session_id="s2")
        folder = [r for r in rules_of(td) if r.scope == "folder"]
        self.assertEqual(folder[0].status, "stale")
        removes = [p for p in proposals_of(td) if p["kind"] == "remove"]
        self.assertTrue(
            any("src/new/x.js" in p.get("target_line", "") for p in removes)
        )
        self.assertNotIn(folder[0].id, memory_of(td))

    def test_sentence_final_path_captures_clean_ref(self):
        # Finding #3 end-to-end: a sentence-final "dist/out.js." captures a
        # clean folder rule whose path/ref is "dist/out.js" and which matches
        # the real repo-relative path.
        td = make_project()
        os.makedirs(os.path.join(td, "dist"))
        with open(os.path.join(td, "dist", "out.js"), "w") as fh:
            fh.write("x\n")
        files = capture.extract_files("never edit dist/out.js.", td)
        self.assertEqual(files, ["dist/out.js"])
        capture.append_decision(
            td,
            actor="user",
            text="never edit dist/out.js until the api exists",
            files=files,
            session_id="s1",
        )
        run_review(td, session_id="s1")
        folder = [r for r in rules_of(td) if r.scope == "folder"]
        self.assertEqual(len(folder), 1)
        r = folder[0]
        self.assertEqual(r.paths, ["dist/out.js"])
        self.assertEqual(r.refs, ["dist/out.js"])
        self.assertEqual(r.status, "active")
        self.assertTrue(
            rules_mod.match_path(td, r, os.path.join(td, "dist", "out.js"))
        )

    def test_bare_slash_target_never_scopes_folder_rule_to_root(self):
        # Review M4: "never edit .//" — whose tool-target token cleans to the
        # bare "/" — must NOT produce a folder rule with paths=["/"] (inert in
        # rules.match_path: the pattern strips to "" and is skipped, so the
        # rule would never deny and staleness would never retire it, leaving a
        # permanent dead entry in memory.md). It degrades to a project
        # remind-only rule instead.
        td = make_project()
        capture.append_decision(
            td, text="never edit .// because it is generated",
            actor="user", session_id="s1",
        )
        run_review(td, session_id="s1")
        rls = rules_of(td)
        self.assertFalse(any(r.scope == "folder" for r in rls))
        self.assertFalse(any(p == "/" or p.endswith("/") for r in rls for p in r.paths))
        # The decision still became a (remind-only) project rule.
        mention = [r for r in rls if "generated" in r.text]
        self.assertEqual(len(mention), 1)
        self.assertEqual(mention[0].scope, "project")
        self.assertEqual(mention[0].paths, [])


class TestRuleWorthyIntent(unittest.TestCase):
    """Finding #4: negated/idiomatic speech never becomes a rule and never
    infers a deny classifier; genuine imperatives and first-person intent
    still promote and still infer."""

    def test_never_mind_speech_yields_no_add_proposal(self):
        td = make_project()
        capture.append_decision(
            td, actor="user", text="never mind, let me check the api",
            candidate=False,
        )
        run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td) if "api" in r.text], [])
        self.assertEqual(
            [p for p in proposals_of(td)
             if p["kind"] == "add" and "api" in p.get("content", "")],
            [],
        )

    def test_negated_first_person_statement_infers_no_deny(self):
        # Unit: the classifier gate returns no deny for a first-person
        # negated/conditional statement.
        self.assertEqual(
            review_mod.infer_classifier("I would never run npm publish"),
            ([], []),
        )
        # End-to-end: the same statement never becomes a rule at all.
        td = make_project()
        capture.append_decision(
            td, actor="user", text="I would never run npm publish", candidate=False,
        )
        run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td)], [])
        self.assertEqual(
            [p for p in proposals_of(td) if p.get("forbid_text") or p.get("forbid_tools")],
            [],
        )

    def test_imperative_never_command_still_infers_forbid_text(self):
        # A genuine imperative keeps inferring a command deny.
        self.assertEqual(
            review_mod.infer_classifier("Never run npm publish"),
            ([], ["npm publish"]),
        )
        # A negated first-person "we" statement must not become a deny.
        self.assertEqual(
            review_mod.infer_classifier("We should never deploy on Fridays"),
            ([], []),
        )
        # First-person intent/directive still promotes.
        self.assertTrue(
            review_mod._rule_worthy({
                "text": "From now on always run the smoke test",
                "actor": "user", "files": [], "candidate": False,
            })
        )

    def test_contracted_and_must_first_person_negation_infers_no_deny(self):
        # Finding M1: real contractions glue the modal to the subject with no
        # whitespace ("I'd", "We'd", "I'll", "We've") and `must` is a modal —
        # the deny gate must catch all of them so ordinary first-person
        # negated speech can never become an auto-enforced deny.
        for phrase in (
            "I'd never run npm publish",
            "We'd never run npm publish",
            "I'll never run npm publish",
            "We've never run npm publish",
            "We must never run npm publish",
            "I must never run npm publish",
        ):
            self.assertEqual(review_mod.infer_classifier(phrase), ([], []))
        # End-to-end: the finding's exact example never becomes a rule and no
        # deny classifier surfaces anywhere.
        td = make_project()
        capture.append_decision(
            td, actor="user", text="I'd never run npm publish", candidate=False,
        )
        run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td)], [])
        self.assertEqual(
            [p for p in proposals_of(td)
             if p.get("forbid_text") or p.get("forbid_tools")],
            [],
        )

    def test_question_keyword_prompt_no_row_no_rule_no_add_proposal(self):
        # Finding #3 (capture + promotion): a keyword-bearing QUESTION is
        # never stored as a durable decision row, and a durable row of that
        # text can never become a rule or an add proposal.
        td = make_project()
        prompt_context.handle(td, {"prompt": "why do you never mention the api?",
                                   "session_id": "s1", "prompt_id": "p1"})
        self.assertEqual(decisions_of(td), [])
        # Even a directly-appended durable row of the question form is inert.
        capture.append_decision(
            td, actor="user", text="why do you never mention the api?",
            candidate=False,
        )
        run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td) if "api" in r.text], [])
        self.assertEqual(
            [p for p in proposals_of(td)
             if p["kind"] == "add" and "api" in p.get("content", "")],
            [],
        )

    def test_never_mind_and_question_forms_infer_no_classifier(self):
        # Finding #3 (classifier surface): a question-shaped command phrase
        # never infers a deny classifier even though it contains the keyword.
        self.assertEqual(
            review_mod.infer_classifier("why do you never run npm publish?"),
            ([], []),
        )
        # End-to-end: the durable question row promotes to no rule at all.
        td = make_project()
        capture.append_decision(
            td, actor="user", text="why do you never run npm publish?",
            candidate=False,
        )
        run_review(td, session_id="s1")
        self.assertEqual([r for r in rules_of(td)], [])
        self.assertEqual(
            [p for p in proposals_of(td)
             if p.get("forbid_text") or p.get("forbid_tools")],
            [],
        )

    def test_questionless_and_third_person_never_forms_make_no_rule(self):
        # Round-3 review major: the finding-#3 gate must close the ?-less
        # leak — a wh-question without "?", an infinitive wh-question, an
        # impersonal question inversion and a third-person statement still
        # contain "never X", but none of them is a directive. They must never
        # become a rule and must never infer a deny classifier (the old bug
        # surfaced a project-wide forbid_text=["npm publish"] deny with
        # block_after=3).
        for text in (
            "why do you never run npm publish",
            "they never run npm publish",
            "they never publish to npm",
            # Round-3 review m1: ?-less infinitive / impersonal-question
            # forms must not auto-enforce a project-wide deny either.
            "how to never run npm publish",
            "whether to never run npm publish",
            "is there a way to never run npm publish",
            "what to never run npm publish",
            "when to never run npm publish",
        ):
            self.assertEqual(
                review_mod.infer_classifier(text), ([], []), repr(text)
            )
            td = make_project()
            capture.append_decision(
                td, actor="user", text=text, candidate=False, session_id="s1",
            )
            run_review(td, session_id="s1")
            self.assertEqual([r for r in rules_of(td)], [], repr(text))
            self.assertEqual(
                [p for p in proposals_of(td) if p["kind"] == "add"],
                [],
                repr(text),
            )
            self.assertEqual(
                [p for p in proposals_of(td)
                 if p.get("forbid_text") or p.get("forbid_tools")],
                [],
                repr(text),
            )
        # Capture surface: a ?-less wh/infinitive/impersonal-question prompt is
        # not stored as a durable decision row at all.
        td = make_project()
        for prompt in (
            "why do you never run npm publish",
            "how to never run npm publish",
            "whether to never run npm publish",
            "is there a way to never run npm publish",
        ):
            with self.subTest(prompt=prompt):
                prompt_context.handle(
                    td, {"prompt": prompt, "session_id": "s1", "prompt_id": "p1"}
                )
                self.assertEqual(decisions_of(td), [])

    def test_bare_first_person_negation_makes_no_rule(self):
        # Round-3 review minor #4: "I never run npm publish" / "we don't ..."
        # (bare first-person negation, no would/could) is a declaration, not a
        # directive — it must not even promote to a remind-only rule + add
        # proposal (decision #3 item 6 lists negated first-person statements
        # as explicitly NOT directives).
        for text in (
            "I never run npm publish",
            "we never run npm publish",
            "we don't deploy on Fridays",
        ):
            self.assertEqual(
                review_mod.infer_classifier(text), ([], []), repr(text)
            )
            td = make_project()
            capture.append_decision(
                td, actor="user", text=text, candidate=False, session_id="s1",
            )
            run_review(td, session_id="s1")
            self.assertEqual([r for r in rules_of(td)], [], repr(text))
            self.assertEqual(
                [p for p in proposals_of(td) if p["kind"] == "add"],
                [],
                repr(text),
            )

    def test_imperative_and_temporal_directives_still_promote(self):
        # Finding #3 (no false negatives): a real directive still promotes
        # and still infers its deny classifier.
        self.assertEqual(
            review_mod.infer_classifier("Never run npm publish"),
            ([], ["npm publish"]),
        )
        td = make_project()
        capture.append_decision(
            td, actor="user", text="Never run npm publish", candidate=False,
        )
        run_review(td, session_id="s1")
        pubs = [r for r in rules_of(td) if "publish" in r.text]
        self.assertEqual(len(pubs), 1)
        self.assertEqual(pubs[0].forbid_text, ["npm publish"])
        self.assertTrue(
            any(p["kind"] == "add" and "publish" in p.get("content", "")
                for p in proposals_of(td))
        )
        # The temporal-opener form stays directive-shaped and worthy.
        self.assertTrue(
            review_mod._rule_worthy({
                "text": "From now on always run the smoke test",
                "actor": "user", "files": [], "candidate": False,
            })
        )

    def test_file_named_directive_with_first_person_aside_keeps_rule(self):
        # Review m2: "Never edit dist/out.js because I would never hand-edit
        # it" is a genuine imperative appended with a first-person reason — the
        # file-named directive must survive (the counterfactual is not the main
        # clause); only the deny classifier is dropped.
        td = make_project()
        full = os.path.join(td, "dist", "out.js")
        os.makedirs(os.path.dirname(full))
        with open(full, "w") as fh:
            fh.write("x\n")
        capture.append_decision(
            td,
            actor="user",
            text="Never edit dist/out.js because I would never hand-edit it",
            files=["dist/out.js"],
            session_id="s1",
        )
        run_review(td, session_id="s1")
        folder = [r for r in rules_of(td) if r.scope == "folder"]
        self.assertEqual(len(folder), 1)
        r = folder[0]
        self.assertEqual(r.paths, ["dist/out.js"])
        # The negated aside may not smuggle in a deny classifier.
        self.assertEqual(r.forbid_tools, [])
        self.assertEqual(r.forbid_text, [])
        self.assertTrue(
            rules_mod.match_path(td, r, os.path.join(td, "dist", "out.js"))
        )


class TestStoredPathIntegrity(unittest.TestCase):
    """Finding #5: a repo-relative path token is never stored as "[redacted]"
    merely because a segment matches a base64/hex run shape — the folder
    scope must survive storage and stay matchable."""

    def test_long_path_folder_rule_survives_storage_and_matches(self):
        td = make_project()
        long_path = "src/components/SomeVeryLongDirectoryNameXyz/file.js"
        full = os.path.join(td, *long_path.split("/"))
        os.makedirs(os.path.dirname(full))
        with open(full, "w") as fh:
            fh.write("x\n")
        capture.append_decision(
            td,
            actor="user",
            text="never edit %s because it is generated" % long_path,
            files=[long_path],
            session_id="s1",
        )
        run_review(td, session_id="s1")
        folder = [r for r in rules_of(td) if long_path in (r.paths or [])]
        self.assertEqual(len(folder), 1)
        r = folder[0]
        self.assertEqual(r.paths, [long_path])
        self.assertEqual(r.refs, [long_path])
        self.assertEqual(r.status, "active")
        self.assertTrue(rules_mod.match_path(td, r, full))


class TestQuarantine(unittest.TestCase):
    """Finding #6 end-to-end: a hand-edited typo in rules.json is preserved
    verbatim in rules.quarantine.json through the next Stop — never silently
    deleted."""

    def test_invalid_hand_edit_survives_next_stop_quarantined(self):
        td = make_project()
        mem = os.path.join(td, ".claude", "project-memory")
        os.makedirs(mem)
        valid = {"id": "r_ok", "text": "run the linter"}
        invalid = {"id": "r_bad", "text": "typo line", "status": "bogus"}
        with open(os.path.join(mem, "rules.json"), "w") as fh:
            json.dump([valid, invalid], fh)
        run_review(td, session_id="s1")
        with open(os.path.join(mem, "rules.json")) as fh:
            saved = json.load(fh)
        self.assertEqual([r["id"] for r in saved], ["r_ok"])
        q = storage.read_json(
            os.path.join(mem, "rules.quarantine.json"), default=[]
        )
        self.assertTrue(any(x.get("id") == "r_bad" for x in q))
        self.assertEqual([r.id for r in rules_mod.load_rules(td)], ["r_ok"])


class TestProposalWritersLock(unittest.TestCase):
    """Minor C: every proposals.json writer takes storage.review_lock, and the
    lock is thread-aware re-entrant, so a mark_proposal that lands during a
    run_review's wholesale rewrite of the file is never reverted."""

    def test_mark_proposal_during_review_survives(self):
        td = make_project()
        a = proposals.new_proposal(
            target="CLAUDE.md", kind="add", content="- a\n", review_count=1
        )
        # Never expire mid-run: only the mark/review race may touch A.
        a["expires_after_sessions"] = 10 ** 6
        proposals.append_proposal(td, a)

        # Force the clobber window open deterministically: pause run_review in
        # its wholesale proposals save (its only save_proposals call, after it
        # has already read its snapshot) and run mark_proposal there. run_review
        # holds review_lock across the whole body, so with the lock fix the
        # marker BLOCKS until the review's write lands, then re-applies on the
        # post-review file; without the lock the marker's in-window write is
        # clobbered by the review's snapshot rewrite (the original 30-iteration
        # race only caught that probabilisticially).
        entered = threading.Event()
        release = threading.Event()
        orig_save = proposals.save_proposals
        save_calls = {"n": 0}

        def slow_save(root, items):
            save_calls["n"] += 1
            if save_calls["n"] == 1:
                # The review's post-read wholesale write: hold it in flight.
                entered.set()
                if not release.wait(timeout=5):
                    raise AssertionError("timed out waiting for release")
            orig_save(root, items)

        marker_started = threading.Event()
        marker_done = threading.Event()

        def marker_worker():
            marker_started.set()
            try:
                proposals.mark_proposal(td, a["id"], "applied")
            finally:
                marker_done.set()

        def review_worker():
            try:
                run_review(td, session_id="s1")
            finally:
                release.set()  # never leave the reviewer wedged on a failure

        with mock.patch.object(proposals, "save_proposals", slow_save):
            tr = threading.Thread(target=review_worker)
            tm = threading.Thread(target=marker_worker)
            tr.start()
            self.assertTrue(entered.wait(timeout=5),
                            "review never reached its wholesale save")
            tm.start()
            self.assertTrue(marker_started.wait(timeout=5))
            # Deterministic guard: with the lock, the marker cannot complete
            # while the reviewer is mid-save (it blocks on review_lock); a
            # regression that unlocks mark_proposal completes here and is
            # caught, because its write would be clobbered.
            self.assertFalse(
                marker_done.is_set(),
                "mark_proposal completed during the review's in-flight "
                "write — it would be reverted by the snapshot rewrite",
            )
            release.set()
            tm.join(timeout=5)
            tr.join(timeout=5)
        self.assertFalse(tm.is_alive() or tr.is_alive())
        projs = proposals_of(td)
        by_id = {p["id"]: p for p in projs}
        self.assertIn(a["id"], by_id)
        self.assertEqual(by_id[a["id"]]["state"], "applied")


if __name__ == "__main__":
    unittest.main()
