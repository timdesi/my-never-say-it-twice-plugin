import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 6 — capture heuristics and redacted appends."""
import os
import tempfile
import unittest

from lib import capture


def s(prefix, body, suffix=""):
    return "".join((prefix, body, suffix))


class TestLooksLikeDecision(unittest.TestCase):
    def test_true_positives(self):
        for text in [
            "Let's remember to run the docs build",
            "We agreed to split on Fridays",
            "From now on, use the API layer",
            "Always regenerate before commit",
            "Never run npm publish",
            "Keep this until the migration lands",
            "I prefer yarn over npm for installs",
        ]:
            self.assertTrue(capture.looks_like_decision(text), text)

    def test_false_negatives(self):
        for text in [
            "Could you check the output?",
            "What line is broken?",
            "Let me look at the api folder",
            "thanks, that works",
        ]:
            self.assertFalse(capture.looks_like_decision(text), text)


class TestParseMemoryMarkers(unittest.TestCase):
    def test_parses_marker_lines(self):
        msg = "Done.\nMEMORY: Regenerate types before editing dist\nMore.\nMEMORY: Use tabs"
        self.assertEqual(
            capture.parse_memory_markers(msg),
            ["Regenerate types before editing dist", "Use tabs"],
        )

    def test_marker_line_missing(self):
        self.assertEqual(capture.parse_memory_markers("no markers here"), [])

    def test_marker_inline_not_counted(self):
        self.assertEqual(capture.parse_memory_markers("a MEMORY: is not a line here"), [])


class TestReasonHint(unittest.TestCase):
    def test_extracts_after_because(self):
        self.assertIn(
            "dist is generated",
            capture.reason_hint("Always use gen because dist is generated"),
        )

    def test_extracts_after_so_that(self):
        self.assertEqual(
            capture.reason_hint("Use the script so that reviews stay green"),
            "reviews stay green",
        )

    def test_extracts_after_until(self):
        self.assertEqual(
            capture.reason_hint("Keep this until the migration lands"),
            "the migration lands",
        )

    def test_no_reason(self):
        self.assertEqual(capture.reason_hint("Always run the tests"), "")


class TestPossibleAgreement(unittest.TestCase):
    def test_durable_phrase_without_marker(self):
        self.assertTrue(
            capture.looks_like_possible_agreement(
                "From now on I'll keep the API layer thin."
            )
        )
        self.assertTrue(
            capture.looks_like_possible_agreement("Let's never edit generated files.")
        )

    def test_no_durable_phrase(self):
        self.assertFalse(
            capture.looks_like_possible_agreement("Let me just check that build.")
        )

    def test_marker_present_suppresses(self):
        self.assertFalse(
            capture.looks_like_possible_agreement(
                "MEMORY: Always run tests\nfrom now on we keep it green"
            )
        )

    def test_empty_message(self):
        self.assertFalse(capture.looks_like_possible_agreement(""))


class TestFailureSignature(unittest.TestCase):
    def test_stable_and_distinct(self):
        a1 = capture.failure_signature("Bash", "npm test", "Error: 1 test failed")
        a2 = capture.failure_signature("Bash", "npm test", "Error: 1 test failed")
        b = capture.failure_signature("Bash", "npm test", "Timeout: 30s exceeded")
        c = capture.failure_signature("Write", "npm test", "Error: 1 test failed")
        self.assertEqual(a1, a2)
        self.assertNotEqual(a1, b)
        self.assertNotEqual(a1, c)
        self.assertEqual(len(a1), 16)

    def test_signature_ignores_token_value(self):
        secret = s("ace", "t")  # not a real token, just extra text
        _ = secret
        sig1 = capture.failure_signature("Bash", "run --token " + "a" * 30, "Error: boom")
        sig2 = capture.failure_signature("Bash", "run --token " + "b" * 30, "Error: boom")
        # Normalization redacts the token so both normalize identically.
        self.assertEqual(sig1, sig2)


class TestExtractUntil(unittest.TestCase):
    def test_date_phrase(self):
        self.assertEqual(
            capture.extract_until("keep this until 2027-03-01"), ("date", "2027-03-01")
        )

    def test_file_phrase_with_path(self):
        self.assertEqual(
            capture.extract_until("use this until packages/legacy.js is gone"),
            ("file", "packages/legacy.js"),
        )

    def test_existing_file_phrase(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "redesign.md"), "w") as fh:
                fh.write("x")
            # Path-shaped target resolves to a file.
            self.assertEqual(
                capture.extract_until("until redesign.md is merged", root=td),
                ("file", "redesign.md"),
            )
            # A bare target that exists as a repo file resolves to a file too.
            with open(os.path.join(td, "api"), "w") as fh:
                fh.write("x")
            self.assertEqual(
                capture.extract_until("until api is merged", root=td),
                ("file", "api"),
            )

    def test_identifier_phrase(self):
        self.assertEqual(
            capture.extract_until("keep until generateTypes ships"),
            ("symbol", "generateTypes"),
        )

    def test_unmappable_phrase_no_merge_event(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(capture.extract_until("until next friday", root=td))

    def test_merge_event_unmappable_target_no_until(self):
        # PR #1: an unresolvable merge-style target must NOT be fabricated into
        # a missing file:/symbol: target that is vacuously satisfied (which
        # retires the rule in the same Stop that created it).
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(
                capture.extract_until("until the api migration is merged", root=td)
            )

    def test_hyphenated_merge_target_no_until(self):
        # A hyphenated token is not a scannable identifier: capture must not
        # emit a symbol: target staleness.symbol_mentioned refuses to scan
        # (one "is this a code identifier" shape with staleness.py).
        with tempfile.TemporaryDirectory() as td:
            self.assertIsNone(
                capture.extract_until("until feature-A is merged", root=td)
            )

    def test_empty(self):
        self.assertIsNone(capture.extract_until(""))


class TestAppendDecision(unittest.TestCase):
    def test_redacts_and_truncates(self):
        with tempfile.TemporaryDirectory() as td:
            secret = s("s", "k") + "-" + "tok" * 12  # sk- style token
            capture.append_decision(
                td,
                text="remember the token " + secret + " is rotated",
                actor="user",
                session_id="s1",
            )
            data = _read_decision_file(td)
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["id"].startswith("d_"), True)
            self.assertEqual(data[0]["actor"], "user")
            self.assertEqual(data[0]["session_id"], "s1")
            self.assertNotIn(secret, data[0]["text"])
            self.assertNotIn("tok" * 4, data[0]["text"])
            self.assertLessEqual(len(data[0]["text"]), 400)

    def test_key_equals_value_redacted(self):
        with tempfile.TemporaryDirectory() as td:
            value = "a" * 40
            capture.append_decision(
                td,
                text="the api" + "key=" + value + " lives in the vault",
                actor="user",
                session_id="s1b",
            )
            data = _read_decision_file(td)
            self.assertNotIn(value, data[0]["text"])

    def test_reason_and_files_and_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "a.py"), "w") as fh:
                fh.write("x")
            capture.append_decision(
                td,
                text="prefer a.py over direct calls because it stays clean",
                reason="it stays clean",
                files=["a.py"],
                candidate=False,
                session_id="s2",
            )
            rows = _read_decision_file(td)
            self.assertEqual(rows[0]["files"], ["a.py"])
            self.assertEqual(rows[0]["reason_hint"], "it stays clean")
            self.assertFalse(rows[0]["candidate"])


class TestAppendFailure(unittest.TestCase):
    def test_token_and_home_path_redacted(self):
        with tempfile.TemporaryDirectory() as td:
            token = s("v", "x" * 40)
            home = "/".join(("/home", "bob", "proj"))
            cmd = "npm test --token %s --path %s" % (token, home)
            capture.append_failure(
                td,
                tool_name="Bash",
                command=cmd,
                error="Error:\n  first line\n  detail",
                file_path="/".join(("/home", "bob", "proj", "src", "x.py")),
                session_id="s3",
            )
            rows = _read_failure_file(td)
            self.assertEqual(len(rows), 1)
            self.assertNotIn(token, rows[0]["command"])
            self.assertNotIn("/home/bob", rows[0]["command"])
            self.assertNotIn("/home/bob", rows[0]["file_path"])
            self.assertNotIn("first line\n  detail", rows[0]["error"])
            self.assertEqual(len(rows[0]["signature"]), 16)

    def test_redacted_values_normalize_stably(self):
        with tempfile.TemporaryDirectory() as td:
            t1 = s("a", "1" * 40)
            t2 = s("b", "2" * 40)
            capture.append_failure(
                td, tool_name="Bash", command="run --t " + t1, error="err", session_id="s"
            )
            capture.append_failure(
                td, tool_name="Bash", command="run --t " + t2, error="err", session_id="s"
            )
            rows = _read_failure_file(td)
            self.assertEqual(rows[0]["signature"], rows[1]["signature"])


class TestLooksLikeDirective(unittest.TestCase):
    """Finding #3: the shared directive-shape gate. A keyword-bearing prompt
    is treated as a decision only when it is directive-shaped and not a
    question; counterfactuals, never-mind idioms and past/agreement
    statements are not directives."""

    def test_question_keyword_prompt_is_not_a_directive(self):
        # Round-3 review major: the finding-#3 gate must also reject the
        # ?-less forms — a wh-question without "?" ("why do you never run npm
        # publish"), a third-person statement ("they never run npm publish")
        # and a bare first-person negation ("I never run npm publish") are
        # declarative, not directives, even though they contain "never X".
        for text in (
            "why do you never mention the api?",
            "never mind, let me check the api",
            "I would never run npm publish",
            "we agreed to split on Fridays",
            "we decided to keep the old endpoint",
            "why do you never run npm publish",
            "they never run npm publish",
            "they never publish to npm",
            "I never run npm publish",
            "we never run npm publish",
            "the docs say they never run npm publish",
            "they will never run npm publish",
            "why would you never run npm publish",
            # Round-3 review m1: ?-less infinitive wh-questions and impersonal
            # subject-aux question inversions are questions too, even though
            # they carry a "never X" verb phrase and no "?" — they must never
            # auto-enforce a project-wide deny.
            "how to never run npm publish",
            "what to never run npm publish",
            "when to never run npm publish",
            "where to never run npm publish",
            "why to never run npm publish",
            "whether to never run npm publish",
            "is there a way to never run npm publish",
            "are there times you should never run npm publish",
            "do you ever never run npm publish",
            "how do i stop never publishing to npm",
            "",
            "?",
        ):
            self.assertFalse(capture.looks_like_directive(text), repr(text))

    def test_directive_shapes_are_recognized(self):
        for text in (
            "Never run npm publish",
            "From now on always run the smoke test",
            "please deploy after review",
            "remember: run the tests",
            "until the migration merges, use the old endpoint",
            "we should prefer the api layer",
            "make sure the tests pass",
            "  > always regenerate before commit",
            "let's keep the api layer thin",
            "I'd like to always run the smoke test",
        ):
            self.assertTrue(capture.looks_like_directive(text), repr(text))

    def test_imperative_phrase_with_implied_subject_stays_a_directive(self):
        # The imperative-verb-phrase signal keeps firing for a directive whose
        # subject is implied (a path-named rule: "src/gen.js is generated,
        # never edit it" is the M1 recovery shape), and the phrase survives a
        # vocative/conditional lead-in that carries no explicit subject.
        for text in (
            "src/gen.js is generated, never edit it",
            "when you see an error, never edit dist/out.js",
            "hey you, never edit dist/out.js",
        ):
            self.assertTrue(capture.looks_like_directive(text), repr(text))


class TestExtractFiles(unittest.TestCase):
    def test_basic_repo_relative_extraction(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "dist"))
            with open(os.path.join(td, "dist", "out.js"), "w") as fh:
                fh.write("x")
            self.assertEqual(
                capture.extract_files("never edit dist/out.js", td),
                ["dist/out.js"],
            )

    def test_trailing_sentence_punctuation_stripped(self):
        # Finding #3: a sentence-final path must not absorb the punctuation
        # into the stored token. The '.' absorbs into _FILE_TOKEN_RE; ',', ';'
        # and ':' are stripped for uniformity. All four yield the clean ref.
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "dist"))
            with open(os.path.join(td, "dist", "out.js"), "w") as fh:
                fh.write("x")
            for suffix in (".", ",", ";", ":"):
                self.assertEqual(
                    capture.extract_files("never edit dist/out.js%s" % suffix, td),
                    ["dist/out.js"],
                    repr(suffix),
                )
            # A ..-containing token is still rejected.
            self.assertEqual(
                capture.extract_files("never edit ../secret/x.py", td), []
            )
            # extract_files only ever sees regex-extracted path segments: a
            # bare URL/absolute path is decomposed by the regex itself (its
            # scheme prefix is not part of any token), so an http/absolute
            # input never yields a scheme-prefixed or root-absolute token —
            # the existing behaviour this finding leaves untouched.
            tokens = capture.extract_files("see http://x/y.js or /etc/passwd", td)
            self.assertEqual(tokens, ["x/y.js", "etc/passwd"])
            self.assertFalse(any(t.startswith("/") for t in tokens))

    def test_clean_path_token_is_idempotent(self):
        for token in (
            "dist/out.js.",
            ".\\dist\\out.js,",
            "./dist/out.js;",
            "a\\b\\c.js",
        ):
            once = capture.clean_path_token(token)
            twice = capture.clean_path_token(once)
            self.assertEqual(once, twice, token)
            self.assertFalse(once.endswith((".,", ";", ":")))

    def test_clean_path_token_strips_only_leading_dot_slash(self):
        # A parent-relative token survives clean (the ../ guard lives in
        # extract_files), and an absolute/URL token is untouched by cleaning.
        self.assertEqual(capture.clean_path_token("../src/x.py"), "../src/x.py")
        self.assertEqual(capture.clean_path_token("https://x/y.js"), "https://x/y.js")

    def test_clean_path_token_rejects_degenerate_directory_tokens(self):
        # Review M4: a token that cleans to the bare "/" (or a trailing "/")
        # would scope a folder rule to the repo root — inert in
        # rules.match_path (the pattern strips to "" and is skipped), so it
        # never denies and staleness never retires it: it would live forever in
        # memory.md. Such tokens are rejected to "" and never stored.
        for token in ("", "/", ".//", "./", "src/", "a//b/", "\\\\"):
            self.assertEqual(capture.clean_path_token(token), "", repr(token))
        # Normal repo-relative tokens are untouched by the rejection.
        self.assertEqual(capture.clean_path_token("dist/out.js"), "dist/out.js")
        self.assertEqual(capture.clean_path_token("src/gen.js"), "src/gen.js")
        # extract_files never stores a bare-slash or trailing-slash token.
        td = tempfile.mkdtemp()
        self.assertEqual(capture.extract_files("never edit .//", td), [])
        self.assertEqual(capture.extract_files("never edit src/", td), [])


def _read_decision_file(td):
    p = os.path.join(td, ".claude", "project-memory", "raw", "decisions.jsonl")
    from lib import storage

    return storage.read_jsonl(p)


def _read_failure_file(td):
    p = os.path.join(td, ".claude", "project-memory", "raw", "failures.jsonl")
    from lib import storage

    return storage.read_jsonl(p)


if __name__ == "__main__":
    unittest.main()
