"""Step 10 — check's secret scans, replicated locally (I-2, fit-1-16).

``./check`` greps every pushable file (committed + untracked, non-ignored) for
secret-looking content and FAILs the hand-in, and also FAILs on any pushable
file whose *name* looks like a secret container (``.env*``, ``*.pem``/``*.p12``,
``id_rsa``/``id_ed25519``/``id_ecdsa``, ``credentials*``, ``.netrc``,
``.pypirc``). This environment cannot run ``./check``, so this mirrors both
scans in-process over the same file set — ``solution/`` plus the repo-root
files ``./check`` pulls in, including ``.claude-plugin/marketplace.json`` (no
subprocess). Runs in the repo so a stray literal in a test, the README, the
plugin source or the marketplace manifest is caught before the user's local
hand-in, and so the two scans cannot silently drift from ``check``.
"""
import os
import re
import unittest

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
SOLUTION = os.path.join(REPO, "solution")

# Mirrors ./check's content scan (check:69-70) exactly.
SECRET_PATTERNS = [
    re.compile(r"sk-(ant-)?[A-Za-z0-9_-]{20,}"),
    re.compile(r"(ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"npm_[A-Za-z0-9]{30,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"[Bb]earer [A-Za-z0-9._~+/-]{20,}"),
]

# Mirrors ./check's secret-filename scan (check:68): any pushable path whose
# basename looks like a key/env/credential container fails the hand-in. The
# ``.env.example/.env.sample/.env.template`` allowlist is check's own.
SECRET_FILENAMES = re.compile(
    r"(^|/)(\.env(\..*)?|[^/]*\.pem|[^/]*\.p12|id_(rsa|ed25519|ecdsa)|credentials(\.json)?|\.netrc|\.pypirc)$"
)
_ENV_TEMPLATE = re.compile(r"\.env\.(example|sample|template)$")


def pushable_paths():
    """Every pushable path (any extension), mirroring ./check's repo_files().

    ``check`` scans ``git ls-files -co --exclude-standard`` — committed plus
    untracked non-ignored. Reconstructed here by walking ``solution/``, the
    repo-root files, and ``.worklog/`` (a walk skips a missing directory).
    """
    paths = set()
    for name in ("README.md", "CLAUDE.md", ".gitignore", "check", "try-plugin"):
        paths.add(os.path.join(REPO, name))
    paths.add(os.path.join(REPO, ".claude", "settings.json"))
    paths.add(os.path.join(REPO, ".claude-plugin", "marketplace.json"))
    for dirpath, dirnames, filenames in os.walk(SOLUTION):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for name in filenames:
            paths.add(os.path.join(dirpath, name))
    worklog = os.path.join(REPO, ".worklog")
    if os.path.isdir(worklog):
        for dirpath, _dirnames, filenames in os.walk(worklog):
            for name in filenames:
                paths.add(os.path.join(dirpath, name))
    return sorted(paths)


def pushable_text_files():
    """The subset of pushable paths scanned for secret-shaped content.

    ``check`` greps every pushable file; this test reads each with
    ``errors="ignore"`` (the analogue of grep's binary-ignore) so there is no
    need to subset by extension.
    """
    return pushable_paths()


class TestSecretScanCompat(unittest.TestCase):
    def test_no_secret_shaped_content_in_pushable_files(self):
        hits = []
        for path in pushable_text_files():
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    for lineno, line in enumerate(fh, 1):
                        for pat in SECRET_PATTERNS:
                            if pat.search(line):
                                hits.append(
                                    "%s:%d matches %r"
                                    % (os.path.relpath(path, REPO), lineno, pat.pattern)
                                )
            except OSError:
                continue
        self.assertEqual(hits, [])

    def test_no_secret_named_file_in_pushable_files(self):
        hits = [
            os.path.relpath(p, REPO)
            for p in pushable_paths()
            if SECRET_FILENAMES.search(p) and not _ENV_TEMPLATE.search(p)
        ]
        self.assertEqual(hits, [])

    def test_scan_covers_the_pushable_roof(self):
        files = set(pushable_paths())
        self.assertTrue(any(f.endswith(".py") for f in files))
        self.assertIn(os.path.join(REPO, "README.md"), files)
        # ./check's own scope must stay inside this test's scope: the repo-root
        # marketplace manifest (owner timdesi) and the settings file are scanned
        # just as check would scan them (fit-1-16).
        self.assertIn(os.path.join(REPO, ".claude-plugin", "marketplace.json"), files)
        self.assertIn(os.path.join(REPO, ".claude", "settings.json"), files)


if __name__ == "__main__":
    unittest.main()
