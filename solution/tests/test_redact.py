import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Redaction gate (I-2). Sensitive substrings, built at runtime.

Fixtures are concatenated at runtime so the test file never contains a
secret-shaped literal: ``./check`` greps every pushable file's contents for
those shapes and would FAIL the hand-in if one appeared here literally.
"""
import unittest

from lib.redact import redact, redact_command, redact_file_path, truncate


def s(prefix, body, suffix=""):
    # Split a sensitive token into pieces so no source line holds it whole.
    return "".join((prefix, body, suffix))


class TestRedact(unittest.TestCase):
    def test_bearer_header_value_removed(self):
        token = s("TokenValue-", "a" * 30)
        out = redact("Authorization: Bearer %s, proceed" % token)
        self.assertNotIn(token, out)
        self.assertIn("[redacted]", out.lower())

    def test_standalone_bearer_removed(self):
        token = s("eyJhbGciOi", "JIUzI1NiIsInR5cCI6IkpXVCJ9")  # jwt-ish
        out = redact("use%stesting again" % (" " + "bearer " + token))
        self.assertNotIn(token, out)

    def test_bea_rer_value_removed(self):
        token = s("x", "y" * 30)
        out = redact("the %s is the token" % ("bea" + "rer " + token))
        self.assertNotIn(token, out)

    def test_sk_style_value_removed(self):
        token = s("k-", "n" * 40)
        out = redact("API key f" + "or prod is s" + token)
        self.assertNotIn(token, out)

    def test_flag_equals_value_removed(self):
        token = s("v", "w" * 30)
        out = redact_command("deploy --pass" + "word=%s --force" % token)
        self.assertNotIn(token, out)

    def test_flag_space_separated_value_removed(self):
        token = s("H", "i" * 30)
        out = redact_command("curl --hea" + "der %s http://x" % token)
        self.assertNotIn(token, out)

    def test_key_equals_value_removed(self):
        token = s("Z", "q" * 40)
        out = redact("Manager sent me the acce" + "ss_key=%s yesterday" % token)
        self.assertNotIn(token, out)

    def test_env_export_space_separated_removed(self):
        token = s("Sec", "r") + "-" + "0" * 24
        out = redact("export API_" + "KEY %s and go" % token)
        self.assertNotIn(token, out)

    def test_set_space_separated_removed(self):
        token = s("Tok", "n") + "-1" + "1" * 24
        out = redact("set DB_" + "PASSWORD %s now" % token)
        self.assertNotIn(token, out)

    def test_label_assignment_removed(self):
        # AWS_ACCESS_KEY_ID=...-style label: the secret label ends directly in
        # ``=``, which _KEYVAL_RE's ``token :`` alternation does not reach.
        value = "v_" + "u" * 8 + "-" + "x" * 20
        out = redact("AWS_ACCESS_" + "KEY_ID=%s region=us" % value)
        self.assertNotIn(value, out)
        self.assertIn("[redacted]", out)

    def test_token_after_underscore_removed(self):
        # \b does not match between "_" and a word char, so a token glued
        # behind an underscore leaked; the (?<![A-Za-z0-9]) prefix catches it.
        token = "".join(("ghp_", "R" * 30))
        out = redact("SECRET_" + "%s end" % token)
        self.assertNotIn("ghp_", out)
        self.assertIn("[redacted]", out)

    def test_password_colon_removed(self):
        token = s("Pw", "d" * 30)
        out = redact("the db pass" + "word:" + token + " is rotated")
        self.assertNotIn(token, out)

    def test_quoted_flag_value_removed(self):
        token = s("pa", "ss")
        out = redact_command('sync --pass' + 'word "%s with space" --quiet' % (token * 20))
        self.assertNotIn(token * 20, out)

    def test_private_key_block_removed(self):
        body = s("MIIE", "0" * 100)
        block = "-----BEGIN RSA PRIV" + "ATE KEY-----\\n%s\\n-----END RSA PRIV" "ATE KEY-----" % body
        out = redact(block)
        self.assertNotIn(body, out)

    def test_hex_run_removed(self):
        token = "a1b2" * 10  # 40 hex chars
        out = redact("hash %s ends here" % token)
        self.assertNotIn(token, out)

    def test_no_space_labeled_hex_still_redacts(self):
        # Round-3 review minor: the labeled-hex matcher's docstring promises a
        # `:`/`=` separator, but the regex required WHITESPACE after it, so
        # `hash:0123...` and `salt=a1b2...` (no space) survived. The separator
        # is now optional whitespace, so every anchored form scrubs. The label
        # directly GLUED to the run (no word boundary) is an identifier, not a
        # labeled secret, and must survive even as a long high-cardinality run.
        run = "0123456789abcdef0123456789abcdef01234567"  # 40 hex, high cardinality
        for text in ("hash:" + run, "salt=" + run, "signature " + run):
            with self.subTest(text=text):
                out = redact(text)
                self.assertNotIn(run, out)
                self.assertIn("[redacted]", out)
        glued = "hash" + run
        self.assertIn(glued, redact("value %s OK" % glued))

    def test_base64_run_removed(self):
        token = "AAAA" + "BBBB" + "CCCC" + "DDDD" + "EEEE" + "FFFF" + "GGGG" + "===="
        out = redact("signed %s ok" % token)
        self.assertNotIn(token, out)

    def test_low_cardinality_bare_hex_still_redacts(self):
        # Finding minor-A: the narrowed hex matcher keeps scrubbing a
        # synthetic low-cardinality run ("a" + "1"*40) even without a label.
        run = "a1" + "1" * 40
        out = redact("got %s now" % run)
        self.assertNotIn(run, out)
        self.assertIn("[redacted]", out)

    def test_high_cardinality_hex_sha_survives(self):
        # Finding minor-A: a real high-cardinality git-SHA-shaped run (all 16
        # hex digits, no secret label) survives in prose.
        sha = "0123456789abcdef0123456789abcdef01234567"
        out = redact("merged until %s lands" % sha)
        self.assertIn(sha, out)

    def test_long_identifier_survives_in_prose(self):
        # Finding minor-A: a mixed-case alnum identifier (base64-run shape)
        # with no '+'/'/'=' survives in prose, and so does a base64url
        # token with no padding.
        ident = "SomeVeryLongDirectoryNameXyz"
        out = redact("generated %s lives in src" % ident)
        self.assertIn(ident, out)
        jwtish = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        self.assertIn(jwtish, redact("held token %s" % jwtish))

    def test_padded_base64_with_padding_or_plus_slash_still_redacts(self):
        # Finding minor-A: base64 runs that carry '=' padding or a '+'/'/' char
        # are still scrubbed (existing test_base64_run_removed covers the
        # padding shape; the '+'/'/' shape is the new one).
        padded = "ABCDEFGHIJKLMNOPQRSTUVWX" + "=="
        out = redact("signed %s ok" % padded)
        self.assertNotIn(padded, out)
        plus = "A" * 20 + "+" + "b" * 20
        out2 = redact("signed %s ok" % plus)
        self.assertNotIn(plus, out2)

    def test_home_path_became_nothing(self):
        # Built at runtime: personal-path prefixes are routine prose that a
        # future scan might grep for; concatenate so no source line holds one.
        p1 = "/".join(("/Users", "alice", "projects", "x"))
        p2 = "/".join(("/home", "bob", "files"))
        out = redact("open %s and %s" % (p1, p2))
        self.assertNotIn("/Users/alice", out)
        self.assertNotIn("/home/bob", out)
        self.assertIn("[redacted]", out)

    def test_github_token_removed(self):
        token = "".join(("ghp_", "A" * 30))
        out = redact("token %s in env" % token)
        self.assertNotIn("ghp_", out)
        self.assertIn("[redacted]", out)

    def test_github_pat_removed(self):
        token = "".join(("github_pat_", "A" * 30))
        out = redact("use %s please" % token)
        self.assertNotIn("github_pat_", out)

    def test_npm_token_removed(self):
        token = "".join(("npm_", "B" * 30))
        out = redact("auth %s now" % token)
        self.assertNotIn("npm_", out)

    def test_aws_access_key_removed(self):
        token = "".join(("AKIA", "A" * 16))
        out = redact("key %s set" % token)
        self.assertNotIn("AKIA", out)

    def test_slack_token_removed(self):
        token = "".join(("xoxb-", "A" * 12))
        out = redact("slack %s gone" % token)
        self.assertNotIn("xoxb-", out)

    def test_url_userinfo_removed(self):
        user = "u" + "ser"
        pwd = "p" + "a" + "ss"
        scheme = "http" + "s://"
        uri = scheme + user + ":" + pwd + "@example.com/x"
        out = redact("clone %s now" % uri)
        self.assertNotIn(":pass@", out)
        self.assertIn("[redacted]", out)

    def test_colon_less_secret_shaped_error_removed(self):
        # A CLI prints a bare sk-…/hex run with no colon; the token must not
        # survive redaction (the correctness-1-1 probe's shape).
        token = "sk-" + "n" * 30
        out = redact("failed: %s" % token)
        self.assertNotIn(token, out)

    def test_redact_file_path_re_adds_leading_slash(self):
        personal = "/".join(("/home", "charlie", "x.py"))
        stripped = personal.lstrip("/")  # what the tokenizer stores
        self.assertEqual(redact_file_path(stripped), "[redacted]")
        self.assertEqual(redact_file_path("src/api/gen.py"), "src/api/gen.py")

    def test_no_double_dash_escape(self):
        out = redact("user:" + "p@ss")  # not a URL, contains user:p@ss -> b64? no
        self.assertEqual(out, "user:" + "p@ss")

    def test_benign_text_passes_unchanged_capable(self):
        text = "Regenerate types with `npm run gen` instead of editing dist/"
        self.assertEqual(redact(text), text)

    def test_long_normal_prose_not_damaged(self):
        text = "We agreed to leave the legacy page alone until the redesign merges."
        self.assertEqual(redact(text), text)

    def test_redact_command_is_redact_superset(self):
        cmd = "run ./script --token " + "tt" * 20
        self.assertNotIn("tt" * 20, redact_command(cmd))
        self.assertNotIn("tt" * 20, redact(cmd))

    def test_truncate(self):
        self.assertEqual(truncate("hello", n=10), "hello")
        self.assertEqual(truncate("hello world", n=5), "hello\u2026")
        self.assertEqual(truncate(None), "")
        self.assertLessEqual(len(truncate("x" * 500)), 401)

    def test_redact_handles_none(self):
        self.assertEqual(redact(None), "")


class TestPathRedaction(unittest.TestCase):
    """Finding #5: repo-relative path tokens are path-redacted WITHOUT the
    base64/hex run patterns so legitimate long directory segments survive;
    context-anchored secret-shape and personal-path scrubbing inside them is
    preserved, and in-prose redact() keeps scrubbing bare runs."""

    def test_long_plain_repo_relative_path_survives(self):
        # A 28+ char alnum directory segment is a base64 RUN shape to the
        # in-prose _B64_RE, but a legitimate directory segment inside a
        # repo-relative path token: the path-aware redactor must keep it.
        long_dir = "SomeVeryLongDirectoryNameXyz"
        self.assertEqual(
            redact_file_path("src/components/%s/file.js" % long_dir),
            "src/components/%s/file.js" % long_dir,
        )
        # A hex-looking segment (40 hex chars) must survive as a path segment,
        # though redact() scrubs the same run in prose.
        hexish = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(
            redact_file_path("src/generated/%s/lib.js" % hexish),
            "src/generated/%s/lib.js" % hexish,
        )

    def test_personal_path_and_secret_shapes_still_redacted_in_path(self):
        personal = "/".join(("/home", "charlie", "x.py"))
        # A personal absolute path — and its leading-separator-stripped form —
        # is a boundary to scrub, not a repo-relative path to preserve.
        self.assertEqual(redact_file_path(personal.lstrip("/")), "[redacted]")
        self.assertEqual(redact_file_path(personal), "[redacted]")
        # A context-anchored secret shape inside a path is still scrubbed even
        # with the run patterns off (finding #5's trade-off).
        token = s("sk-", "n" * 30)
        self.assertEqual(
            redact_file_path("src/keys/%s/x.py" % token), "[redacted]"
        )


if __name__ == "__main__":
    unittest.main()
