#!/usr/bin/env python3
"""SessionEnd hook: bounded housekeeping (job 5) within the ~1.5 s budget.

Per the hooks reference, SessionEnd hooks share ~1.5 s and a plugin-set
timeout does NOT raise that budget, so this only does small-file work: raw-log
rollover caps plus one compacted meta.json. It never blocks and stays far
under the budget.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import capture, storage  # noqa: E402
from lib.paths import memory_dir, project_root  # noqa: E402

RAW_DECISIONS_MAX_LINES = 5000
RAW_DECISIONS_MAX_BYTES = 2_000_000
RAW_FAILURES_MAX_LINES = 3000
RAW_FAILURES_MAX_BYTES = 1_000_000


def handle(root, data=None):
    data = data or {}
    storage.enforce_caps(
        os.path.join(memory_dir(root), *capture.DECISIONS_FILE.split("/")),
        max_lines=RAW_DECISIONS_MAX_LINES,
        max_bytes=RAW_DECISIONS_MAX_BYTES,
    )
    storage.enforce_caps(
        os.path.join(memory_dir(root), *capture.FAILURES_FILE.split("/")),
        max_lines=RAW_FAILURES_MAX_LINES,
        max_bytes=RAW_FAILURES_MAX_BYTES,
    )

    meta = storage.read_meta(root)
    if not meta:
        return None
    session_id = str(data.get("session_id") or "")

    # Compact per-session markers and reset re-load telemetry in one locked
    # read-modify-write (PR review minor-2): a concurrent hook's meta update
    # must not be clobbered by an unlocked snapshot write.
    def _compact(meta):
        for key in ("remind_shown", "proposals_shown"):
            markers = meta.get(key)
            if isinstance(markers, dict) and session_id:
                stale = [sid for sid in markers if sid != session_id]
                for sid in stale:
                    del markers[sid]
        # Re-load telemetry counts in-session re-loads only: drop it at the
        # session boundary so cumulative one-off loads can never trip the
        # native-enforcement proposal threshold (fit-1-2).
        if "rule_loaded" in meta:
            meta["rule_loaded"] = {}

    storage.update_meta(root, _compact)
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
        print("session_end error: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
