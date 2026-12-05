import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Step 4 — scoping: paths globs, task keywords, status/until gates."""
import os
import tempfile
import unittest

from lib import rules
from lib.rules import Rule


def rule(**kw):
    base = dict(id="r_x", text="a scoped rule", scope="folder", paths=["**/api/**"])
    base.update(kw)
    return Rule(**base)


class TestPathMatching(unittest.TestCase):
    def test_folder_glob_matches_only_its_subtree(self):
        root = "/p"
        r = rule(paths=["packages/api/**"])
        self.assertTrue(rules.match_path(root, r, "/p/packages/api/gen.js"))
        self.assertTrue(rules.match_path(root, r, "/p/packages/api"))
        self.assertFalse(rules.match_path(root, r, "/p/packages/web/index.js"))
        self.assertFalse(rules.match_path(root, r, "/p/packages/apix/y.js"))
        self.assertFalse(rules.match_path(root, r, "/p/other/api/y.js"))

    def test_aliased_spellings(self):
        root = "/p"
        r = rule(paths=["packages\\api\\**"])
        self.assertTrue(rules.match_path(root, r, "/p/packages/api/gen.js"))
        r2 = rule(paths=["packages/api/**"])
        self.assertTrue(rules.match_path(root, r2, "/p/packages/api/gen.js"))

    def test_plain_dir_pattern_matches_itself(self):
        root = "/p"
        r = rule(paths=["packages/api"])
        self.assertTrue(rules.match_path(root, r, "/p/packages/api"))
        self.assertFalse(rules.match_path(root, r, "/p/packages/api/x.js"))

    def test_trailing_slash_pattern_matches_tree(self):
        # correctness-2-7: ``packages/api/`` was inert because a file rel never
        # ends in ``/``; it now behaves like ``packages/api/**`` (matches the
        # directory and everything under it, nothing outside it).
        root = "/p"
        r = rule(paths=["packages/api/"])
        self.assertTrue(rules.match_path(root, r, "/p/packages/api"))
        self.assertTrue(rules.match_path(root, r, "/p/packages/api/gen.js"))
        self.assertFalse(rules.match_path(root, r, "/p/packages/apix/y.js"))
        self.assertFalse(rules.match_path(root, r, "/p/other/api/y.js"))

    def test_no_paths_means_no_match(self):
        root = "/p"
        r = rule(scope="task", paths=[], prompt=["deploy"])
        self.assertFalse(rules.match_path(root, r, "/p/anything"))

    def test_wildcard_file_pattern(self):
        root = "/p"
        r = rule(paths=["packages/api/*.py"])
        self.assertTrue(rules.match_path(root, r, "/p/packages/api/run.py"))
        self.assertFalse(rules.match_path(root, r, "/p/packages/api/sub/run.py"))

    def test_double_star_mid_pattern(self):
        root = "/p"
        r = rule(paths=["src/**/gen.js"])
        self.assertTrue(rules.match_path(root, r, "/p/src/gen.js"))
        self.assertTrue(rules.match_path(root, r, "/p/src/tools/gen.js"))
        self.assertFalse(rules.match_path(root, r, "/p/src/tools/other.js"))

    def test_dotdot_pattern_is_ignored_not_an_error(self):
        root = "/p"
        r = rule(paths=["../escape/**"])
        self.assertFalse(rules.match_path(root, r, "/p/x"))
        # The trust check happens at the path level; matching stays in-root.
        self.assertFalse(rules.match_path(root, r, "/etc/passwd"))

    def test_symlinked_root_alias_matches_canonical_candidate(self):
        # M1 regression: match_path anchors BOTH sides canonically
        # (realpath), so a folder rule under a root reached through a symlink
        # alias still matches a candidate inside the real dir. Pre-fix the
        # canonical candidate failed relpath against the lexical alias root
        # (rel starts "..") and the rule was silently skipped. The in-root
        # trust check (out-of-root candidates never match) is preserved.
        with tempfile.TemporaryDirectory() as real, \
                tempfile.TemporaryDirectory() as holder:
            alias = os.path.join(holder, "proj")
            os.symlink(real, alias)
            r = rule(paths=["scripts/**"])
            for candidate in (
                os.path.join(real, "scripts", "out.js"),   # canonical spelling
                os.path.join(alias, "scripts", "out.js"),  # lexical spelling
            ):
                self.assertTrue(rules.match_path(alias, r, candidate), candidate)
            self.assertFalse(rules.match_path(alias, r, "/etc/passwd"))


class TestPromptMatching(unittest.TestCase):
    def test_keyword_match_case_insensitive(self):
        r = rule(scope="task", paths=[], prompt=["deploy", "release"])
        self.assertTrue(rules.match_prompt(r, "let's DEPLOY the api"))
        self.assertTrue(rules.match_prompt(r, "Release today?"))
        self.assertFalse(rules.match_prompt(r, "refactor the build"))

    def test_no_keywords_no_match(self):
        r = rule(scope="project", paths=[], prompt=[])
        self.assertFalse(rules.match_prompt(r, "deploy now"))


class TestSurfaceGates(unittest.TestCase):
    def test_done_stale_disabled_match_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            for status in ("done", "stale", "disabled"):
                r = rule(id="r_" + status, status=status, paths=["**"])
                self.assertFalse(
                    rules.surfaces_on_path(td, r, os.path.join(td, "a.py")),
                    status,
                )
                self.assertFalse(rules.surfaces_on_prompt(td, r, "deploy deploy"), status)

    def test_until_satisfied_matches_nothing_live(self):
        with tempfile.TemporaryDirectory() as td:
            gone = os.path.join(td, "gone.py")
            r = rule(id="r_until", status="active", paths=["**"], until="file:" + "gone.py")
            self.assertFalse(
                rules.surfaces_on_path(td, r, os.path.join(td, "a.py"))
            )
            self.assertFalse(rules.surfaces_on_prompt(td, r, "anything"))

    def test_active_until_unsatisfied_matches(self):
        with tempfile.TemporaryDirectory() as td:
            present = os.path.join(td, "keep.py")
            with open(present, "w") as fh:
                fh.write("x")
            r = rule(id="r_keep", status="active", paths=["**"], until="file:" + "keep.py")
            self.assertTrue(
                rules.surfaces_on_path(td, r, os.path.join(td, "a.py"))
            )

    def test_done_stale_task_rule_surfaces_nothing_on_prompt(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(scope="task", paths=[], prompt=["deploy"], status="done")
            self.assertFalse(rules.surfaces_on_prompt(td, r, "deploy now"))

    def test_folder_rule_does_not_surface_in_prompt(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(paths=["**"], prompt=[])
            self.assertFalse(rules.surfaces_on_prompt(td, r, "anything"))

    def test_task_rule_does_not_surface_in_tool_path(self):
        with tempfile.TemporaryDirectory() as td:
            r = rule(scope="task", paths=[], prompt=["deploy"])
            self.assertFalse(
                rules.surfaces_on_path(td, r, os.path.join(td, "x.py"))
            )


if __name__ == "__main__":
    unittest.main()
