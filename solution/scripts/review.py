#!/usr/bin/env python3
"""Stop hook: run the review (capture, distill, dedup, propose, curate).

Emits a short factual ``additionalContext`` at most once per session when
there are fresh pending proposals, and never emits a ``decision`` key. On any
error it exits 1 with no output (fail-open, non-blocking).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import review as review_mod  # noqa: E402
from lib.paths import project_root  # noqa: E402


def handle(root, data):
    if not data:
        return None
    last_message = str(data.get("last_assistant_message") or "")
    session_id = str(data.get("session_id") or "")
    stop_hook_active = bool(data.get("stop_hook_active"))
    result = review_mod.run_review(
        root,
        session_id=session_id,
        prompt_id="",
        last_assistant_message=last_message,
        stop_hook_active=stop_hook_active,
    )
    ctx = result.get("additional_context")
    if not ctx:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "Stop",
            "additionalContext": ctx,
        }
    }


def main():
    raw = sys.stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        data = {}
    try:
        result = handle(project_root(), data)
    except Exception as exc:
        print("review error: %s" % exc, file=sys.stderr)
        return 1
    if result:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
