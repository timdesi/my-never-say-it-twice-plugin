import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "..", "scripts"))

"""Trust-boundary path resolution for the plugin hooks."""
import os
import sys
import tempfile
import unittest

from lib import paths


class TestProjectRoot(unittest.TestCase):
    def test_reads_claude_project_dir(self):
        env = {"CLAUDE_PROJECT_DIR": "/tmp/some-project"}
        self.assertEqual(paths.project_root(env), "/tmp/some-project")

    def test_falls_back_to_cwd(self):
        cwd = os.getcwd()
        env = {}
        self.assertEqual(paths.project_root(env), os.path.abspath(cwd))

    def test_absolutizes(self):
        env = {"CLAUDE_PROJECT_DIR": "rel/dir"}
        self.assertEqual(paths.project_root(env), os.path.abspath("rel/dir"))


class TestMemoryDir(unittest.TestCase):
    def test_layout(self):
        root = "/tmp/proj"
        self.assertEqual(
            paths.memory_dir(root),
            os.path.join(root, ".claude", "project-memory"),
        )


class TestSafeSubpath(unittest.TestCase):
    def test_joins_within_root(self):
        self.assertEqual(
            paths.safe_subpath("/p", "packages/api/x.js"),
            os.path.join("/p", "packages", "api", "x.js"),
        )

    def test_rejects_dotdot_escape(self):
        with self.assertRaises(ValueError):
            paths.safe_subpath("/p", "../etc/passwd")

    def test_rejects_embedded_dotdot_escape(self):
        with self.assertRaises(ValueError):
            paths.safe_subpath("/p", "a/../../b")

    def test_rejects_absolute_path(self):
        with self.assertRaises(ValueError):
            paths.safe_subpath("/p", "/etc/passwd")

    def test_rejects_empty_and_non_string(self):
        with self.assertRaises(ValueError):
            paths.safe_subpath("/p", "")
        with self.assertRaises(ValueError):
            paths.safe_subpath("/p", 42)


class TestRelToRoot(unittest.TestCase):
    def test_relative_path(self):
        root = "/p"
        self.assertEqual(paths.rel_to_root(root, "/p/a/b.py"), os.path.join("a", "b.py"))

    def test_dot_returns_empty(self):
        self.assertEqual(paths.rel_to_root("/p", "/p"), "")

    def test_outside_root_returns_none(self):
        self.assertIsNone(paths.rel_to_root("/p", "/other/x"))

    def test_real_project_layout(self):
        with tempfile.TemporaryDirectory() as td:
            proj = os.path.join(td, "proj")
            os.makedirs(proj)
            env = {"CLAUDE_PROJECT_DIR": proj}
            root = paths.project_root(env)
            mem = paths.memory_dir(root)
            self.assertTrue(mem.startswith(root))
            self.assertEqual(paths.safe_subpath(root, ".claude/project-memory"), mem)


if __name__ == "__main__":
    unittest.main()
