#!/usr/bin/env python3
"""InstructionsLoaded hook: count in-session rule re-loads (telemetry).

Only load reasons ``path_glob_match`` and ``nested_traversal`` count — those
signal a rule being repeatedly loaded mid-session, which drives the
native-enforcement proposal in review. The session-start load is the normal
case and is deliberately not counted.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import storage  # noqa: E402
from lib.paths import project_root, rel_to_root  # noqa: E402

COUNTED_REASONS = ("path_glob_match", "nested_traversal")


def _count_key(root, path):
    """Store keys as repo-relative paths; never a personal absolute path.

    An ``instruction_path`` can arrive as an absolute path under the user's
    home directory; persisting that verbatim would embed a personal path in
    meta.json (security-1-5). Make it repo-relative when it is inside the
    project, else keep just the basename (redacted).
    """
    norm = os.path.normpath(path)
    if os.path.isabs(norm):
        rel = rel_to_root(root, norm)
        if rel:
            return rel.replace(os.sep, "/")
        from lib.redact import redact
        return redact(os.path.basename(norm))
    return norm.replace(os.sep, "/")


def handle(root, data):
    if not data:
        return None
    reason = str(data.get("reason") or data.get("load_reason") or "")
    if reason not in COUNTED_REASONS:
        return None
    path = str(data.get("instruction_path") or data.get("path") or "")
    if not path:
        return None
    key = _count_key(root, path)

    # Locked read-modify-write (PR review minor-2): a concurrent hook's counter
    # bump must not be lost by a plain unlocked read-increment-write of
    # meta.json. The mutator runs under .meta.lock with the latest meta.
    def _bump(meta):
        counters = meta.setdefault("rule_loaded", {})
        counters[key] = counters.get(key, 0) + 1

    storage.update_meta(root, _bump)
    return None


def main():
    raw = sys.stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        data = {}
    try:
        handle(project_root(), data)
    except Exception as exc:
        print("rule_loaded error: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
