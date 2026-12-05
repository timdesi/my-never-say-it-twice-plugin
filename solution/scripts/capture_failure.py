#!/usr/bin/env python3
"""PostToolUseFailure hook: record a redacted failure signature (job 4)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import capture  # noqa: E402
from lib.paths import project_root  # noqa: E402


def handle(root, data):
    if not data:
        return None
    if data.get("is_interrupt"):
        return None
    tool_name = str(data.get("tool_name") or "")
    if not tool_name:
        return None
    tool_input = data.get("tool_input") or {}
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    file_path = tool_input.get("file_path") if isinstance(tool_input, dict) else None
    if isinstance(file_path, list):
        file_path = ",".join(str(x) for x in file_path)
    capture.append_failure(
        root,
        tool_name=tool_name,
        command=str(command or ""),
        error=data.get("error") or "",
        file_path=str(file_path or ""),
        session_id=str(data.get("session_id") or ""),
    )
    return None


def main():
    raw = sys.stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        data = {}
    try:
        handle(project_root(), data)
    except Exception as exc:  # fail-open: capture failures must never block
        print("capture_failure error: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
