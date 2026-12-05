#!/usr/bin/env python3
"""PreToolUse hook: scoped remind / violation-counter deny (jobs 3 & 6).

Fail-open by contract (I-5): on any error we exit 1 with no decision on
stdout, so a broken script can never impersonate a deny. A deny is ONLY the
JSON ``permissionDecision: "deny"`` output on stdout with exit 0, emitted only
when an explicit threshold hit on a violating action.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import rules, storage, violations  # noqa: E402
from lib.paths import confine_to_root, project_root  # noqa: E402
from lib.redact import redact  # noqa: E402

# Path-like tokens in a command: relative or absolute paths (with a separator)
# and bare file names carrying an extension, e.g. ``src/x.js``, ``/p/src/x.js``
# and ``out.js`` from ``cat out.js`` (correctness-1-5).
_PATH_TOKEN_RE = re.compile(
    r"(?:/?(?:[\w@.%+-]+[/\\])+[\w@.%+-]+(?:\.[A-Za-z0-9]+)?)"
    r"|(?:[\w@.%+-]+\.[A-Za-z0-9]{1,8})"
)


def _path_tokens(command):
    return _PATH_TOKEN_RE.findall(command or "")


def _file_paths(tool_input):
    if not isinstance(tool_input, dict):
        return []
    fp = tool_input.get("file_path")
    if fp is None:
        return []
    if isinstance(fp, list):
        return [str(x) for x in fp if x]
    return [str(fp)]


def _deny(rule):
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": " ".join(redact(rule.text).split()),
        }
    }


def _remind(texts):
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": "\n".join(texts),
        }
    }


def _mark_reminded(session_id, rule_ids):
    """Mutator for storage.update_meta: set the once-per-session remind marker.

    The marker write is a locked read-modify-write (PR review minor-2) so a
    concurrent hook's meta.json fields are never clobbered by a wholesale
    snapshot write.
    """
    def _mutate(meta):
        shown = meta.setdefault("remind_shown", {}).setdefault(session_id, {})
        for rid in rule_ids:
            shown[rid] = True

    return _mutate


def handle(root, data):
    """Process one PreToolUse event; return output dict or None (silent)."""
    tool = str(data.get("tool_name") or "")
    tool_input = data.get("tool_input") or {}
    session_id = str(data.get("session_id") or "")
    if not tool:
        return None

    rules_list = rules.load_rules(root)
    active = [r for r in rules_list if r.status == "active"]
    if not active:
        return None

    # Fast path: cheap status + path/keyword match FIRST. A rule pays for an
    # ``until: symbol:`` project scan only when it is scoped AND could act on
    # this call (correctness-1-13 / fit-1-5).
    if tool in ("Bash", "PowerShell"):
        command = str(tool_input.get("command") or "")
        path_tokens = _path_tokens(command)
        # Confine a hook-supplied cwd to the project root: a crafted
        # out-of-root cwd must not push relative path resolution outside the
        # root (which would silently skip folder-scoped enforcement); a bad
        # cwd falls back to root, fail-open (PR #5).
        cwd = confine_to_root(root, str(tool_input.get("cwd") or root) or root)
    else:
        command = ""
        path_tokens = _file_paths(tool_input)
        cwd = root

    # D7: counters idle for reset_days (default 7) are dropped so a dormant
    # violating rule does not keep blocking on its next violation; no-op when
    # no counters exist (correctness-1-3 / fit-1-1).
    if violations.read_violations(root):
        violations.expire_old(root)

    meta = storage.read_meta(root)
    remind_shown = meta.setdefault("remind_shown", {}).setdefault(session_id, {})
    remind_texts = []
    reminded_ids = []

    for rule in active:
        # Each active rule enforces independently with its OWN violations
        # counter. While a replace proposal is pending/expired (finding #1),
        # the superseded rule and its candidate may both be active, so a
        # command matching both can be denied after up to twice as many
        # violating calls as before. Bounded and mostly theoretical (the
        # candidate's forbid_text is a short command tail that seldom matches;
        # pre_tool short-circuits so a single call never double-denies) — this
        # is the price of "the old rule survives until the replace is applied".
        if rule.paths:
            scoped = False
            for tok in path_tokens:
                tok = str(tok).replace("\\", "/")
                if tok.startswith("/"):
                    candidate = tok
                else:
                    # Strip only a leading "./"; a "../" token must survive so
                    # it resolves outside the root and match_path rejects it
                    # (never remap a parent-relative path into the root —
                    # correctness-2-6).
                    candidate = os.path.join(cwd, re.sub(r"^\./", "", tok))
                if rules.match_path(root, rule, candidate):
                    scoped = True
                    break
        elif rule.prompt:
            # Task rules surface via UserPromptSubmit, never deny here.
            scoped = False
        else:
            # Project-scoped rule: applies project-wide for enforcement.
            scoped = True
        if not scoped:
            continue

        violates = bool(tool in rule.forbid_tools)
        if not violates and tool in ("Bash", "PowerShell") and rule.forbid_text:
            lowered = command.lower()
            violates = any(f.lower() in lowered for f in rule.forbid_text)

        already_reminded = bool(remind_shown.get(rule.id))
        if not violates and already_reminded:
            continue  # nothing this call could do; skip until-gating entirely
        if not rules.is_active_without_until(root, rule):
            continue  # satisfied until: surfaces nothing

        if not violates or not rule.can_enforce():
            # Non-violating scoped action: at most one remind per rule/session.
            if not already_reminded:
                reminded_ids.append(rule.id)
                remind_texts.append(" ".join(redact(rule.text).split()))
            continue

        mode, _count = violations.check(root, rule, True, tool=tool)
        if mode == "block":
            if reminded_ids:
                storage.update_meta(root, _mark_reminded(session_id, reminded_ids))
            return _deny(rule)
        remind_texts.append(" ".join(redact(rule.text).split()))

    if reminded_ids:
        storage.update_meta(root, _mark_reminded(session_id, reminded_ids))
    if remind_texts:
        return _remind(remind_texts)
    return None


def main():
    raw = sys.stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        data = {}
    try:
        result = handle(project_root(), data)
    except Exception as exc:  # fail-open: never block, never fake a decision
        print("pre_tool error: %s" % exc, file=sys.stderr)
        return 1
    if result:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
