#!/usr/bin/env python3
"""UserPromptSubmit hook: surface active task rules + capture decisions.

Only prints when a task rule's keywords match (and the rule is active with no
satisfied ``until``), or when the prompt records a decision-like row. Never
blocks; a broken script exits 1 with no output.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import capture, rules, storage  # noqa: E402
from lib.paths import project_root  # noqa: E402
from lib.redact import redact  # noqa: E402


def handle(root, data):
    if not data:
        return None
    prompt = str(data.get("prompt") or data.get("prompt_text") or "")
    session_id = str(data.get("session_id") or "")
    prompt_id = str(data.get("prompt_id") or "")
    if not prompt:
        return None

    # Side effect: decision-like user prompts are captured (job 1). Finding
    # #3: a keyword-bearing QUESTION or a first-person counterfactual is NOT a
    # directive and is never stored as a durable decision row — only a
    # directive-shaped prompt promotes downstream.
    if capture.looks_like_decision(prompt) and capture.looks_like_directive(prompt):
        capture.append_decision(
            root,
            text=prompt,
            actor="user",
            session_id=session_id,
            prompt_id=prompt_id,
            reason=capture.reason_hint(prompt),
            files=capture.extract_files(prompt, root),
            candidate=False,
        )

    # Surface active task-keyword rules whose scope the prompt matches.
    surfaced = []
    for rule in rules.load_rules(root):
        if rules.surfaces_on_prompt(root, rule, prompt):
            surfaced.append("- %s (task) %s" % (rule.id, " ".join(redact(rule.text).split())))
    if not surfaced:
        return None
    return {
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "additionalContext": "\n".join(surfaced),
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
        print("prompt_context error: %s" % exc, file=sys.stderr)
        return 1
    if result:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
