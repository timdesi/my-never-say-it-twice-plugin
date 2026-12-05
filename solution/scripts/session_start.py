#!/usr/bin/env python3
"""SessionStart hook: surface memory.md as plain stdout (added to context).

Prints nothing when the store is empty. Never blocks.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib.paths import memory_dir, project_root  # noqa: E402


def handle(root, data=None):
    path = os.path.join(memory_dir(root), "memory.md")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read().strip()
    except FileNotFoundError:
        return None
    return text or None


def main():
    raw = sys.stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        data = {}
    try:
        text = handle(project_root(), data)
    except Exception as exc:
        print("session_start error: %s" % exc, file=sys.stderr)
        return 1
    if text:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
