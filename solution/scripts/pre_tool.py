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

# Shell control operators that delimit distinct commands within one Bash
# invocation (separated out on both sides so a segment never starts with one).
_BASH_CONTROL_RE = re.compile(r"\s*(?:&&|\|\||;|\||\n)\s*")

# Leading wrappers that do not change the command being invoked: ``sudo npm
# publish`` must still count the invoked command ``npm publish``.
_BASH_WRAPPERS = {
    "sudo", "env", "npx", "nohup", "command", "exec", "xargs", "nice",
    "timeout", "noglob",
}

# Wrapper-consumed argument shapes after a leading wrapper, so ``sudo -u www
# npm publish``, ``env FOO=1 npm publish``, ``npx --yes npm publish`` and
# ``timeout 10 npm publish`` all still match ``npm publish`` (round-3 review
# minor #2). ``NAME=value`` is an env assignment; ``-x/--x/--x=v`` are
# options; a bare number/``5s`` is the `timeout` duration (or a `nice`
# adjustment). A short option that takes a separate value (``-u www``,
# ``--package pkg``, ``--kill-after 5s``, ``-n 4``) consumes the next token
# too; the real command must NOT be consumed (`npx --yes npm publish`).
_WRAPPER_ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WRAPPER_OPTION_RE = re.compile(
    r"^-[A-Za-z0-9?](?:[A-Za-z0-9@.%+=/?-]*)$"
    r"|^--(?:[A-Za-z0-9.-]+(?:=[^=]+)?)?$"
)
_WRAPPER_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?(?:ms|[smhd])?$", re.IGNORECASE)
# Short/long options of the listed wrappers that consume the immediately
# following token as their value, so ``sudo -u www npm publish`` skips ``www``
# while ``npx --yes npm publish`` does not swallow ``npm``.
_WRAPPER_OPTION_TAKES_ARG = {
    "sudo": {"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
             "-C", "--close-from", "-T", "--timeout", "-R", "--chdir"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "npx": {"-p", "--package", "-c", "--call", "-n", "--node-arg", "--prefix",
            "-r", "--registry"},
    "nice": {"-n", "--adjustment"},
    "xargs": {"-n", "--max-args", "-P", "--max-procs", "-I", "--replace",
              "-E", "--eof", "-s", "--max-chars", "-L", "--max-lines",
              "-d", "--delimiter"},
    "timeout": {"-k", "--kill-after", "-s", "--signal"},
    "nohup": {"-p"},
    "command": {"-a"},
    "exec": {"-c", "-a"},
}
# Value-taking options whose VALUE is the command string itself: ``npx -c "npm
# publish"`` and ``env -S 'npm publish'`` invoke the value as a command, so the
# value becomes the new command token list instead of being discarded as a
# wrapper arg (round-3 review minor m2-2 — the old substring matcher saw the
# invoked command, the tokenizer must too).
_CMD_STRING_OPTS = {
    "npx": {"-c", "--call"},
    "env": {"-S", "--split-string"},
}
# The command is lowercased before matching, so a canonical option such as
# ``env -S`` arrives as ``-s``; all option lookups are therefore done against
# lowercased option sets (round-3 review minor m2-2 — ``env -S 'npm publish'``
# otherwise loses its value-as-command match).
_WRAPPER_OPTION_TAKES_ARG_LOWER = {
    w: frozenset(o.lower() for o in opts)
    for w, opts in _WRAPPER_OPTION_TAKES_ARG.items()
}
_CMD_STRING_OPTS_LOWER = {
    w: frozenset(o.lower() for o in opts)
    for w, opts in _CMD_STRING_OPTS.items()
}


def _unquote(text):
    """Strip one pair of matching outer quotes (``'`` or ``"``), if present."""
    text = (text or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    return text


def _strip_shell_comment(line):
    """Drop a shell comment from ``line``: from the first ``#`` that STARTS a
    comment (start-of-line or whitespace-preceded AND outside quotes) to
    end-of-line. Quote-aware, so a quoted ``#`` (``echo "part #1" && npm
    publish``) never truncates the rest of the line and hides a same-line real
    command (round-3 review minor m2-4)."""
    quote = None
    n = len(line)
    i = 0
    while i < n:
        c = line[i]
        if quote:
            if quote == '"' and c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            i += 1
            continue
        if c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
        i += 1
    return line


# A leading shell ``-c`` / ``eval`` invocation runs the trailing value AS a
# command: ``bash -c "npm publish"``, ``sh -c 'npm publish'``, ``bash -lc
# "..."``, ``eval 'npm publish'``. The (unquoted) value is the command to
# match — the old substring matcher counted these, the tokenizer must too
# (round-3 review minor m2-1). A plain ``bash setup.sh`` (a script-file
# argument, no ``-c``) is NOT a command string and is left alone.
_SHELL_C_RE = re.compile(
    r"^(?:bash|sh|zsh|dash|ksh)\b[ \t]+-[A-Za-z0-9]*c\b[ \t]+(.*)$"
)
_EVAL_C_RE = re.compile(r"^eval\b[ \t]+(.*)$")


def _unwrap_command_string(seg):
    """Rewrite a segment that invokes a ``-c``/``eval`` command string to the
    command itself; return ``seg`` unchanged otherwise."""
    m = _SHELL_C_RE.match(seg)
    if m:
        return _unquote(m.group(1))
    m = _EVAL_C_RE.match(seg)
    if m:
        return _unquote(m.group(1))
    return seg


def _join_value(tokens, i):
    """Reconstruct a command-string option value that may be a QUOTED
    multi-word string. ``npx -c "npm publish"`` splits after whitespace
    ``split()`` into the tokens ``'"npm'`` and ``'publish"'``; rejoin from
    ``i`` through the token that closes the opening quote (a single-token
    quoted value, or an unquoted one-token value, is returned as-is)."""
    value = tokens[i]
    opener = value[0] if value and value[0] in ("'", '"') else None
    if opener is None:
        return value
    if value.endswith(opener):
        return value
    parts = [value]
    j = i + 1
    while j < len(tokens) and not tokens[j].endswith(opener):
        parts.append(tokens[j])
        j += 1
    if j < len(tokens):
        parts.append(tokens[j])
    return " ".join(parts)


def _skip_wrapper_args(tokens, wrapper):
    """Consume the option/env/duration tail ``wrapper`` takes before the real
    command (see module comment). Mutates ``tokens`` in place, leaving the
    leading tokens of the invoked command. Stops at the first token that is
    not a wrapper arg — that token IS the invoked command — so any run of
    value-taking option pairs is consumed (``sudo -u a -g b -h c -p d npm
    publish`` still matches; round-3 review minor m2-3). A command-string
    option (``npx -c "npm publish"``, ``env -S 'npm publish'``) consumes its
    value AS the new command token list, and any leading env assignments
    inside that value are then skipped too (``env -S 'FOO=1 npm publish'``;
    round-3 review minor m2-2)."""
    while True:
        n = len(tokens)
        i = 0
        cmd_string = None
        while i < n:
            tok = tokens[i]
            if _WRAPPER_ENV_RE.match(tok):
                i += 1
                continue
            if _WRAPPER_OPTION_RE.match(tok):
                i += 1
                # A known value-taking option consumes the next token as its
                # value ("-u www", "--package pkg"); a bare option ("--yes")
                # or one with an attached "--unset=NAME" value does not.
                if "=" in tok:
                    continue
                opt = tok
                takes_arg = _WRAPPER_OPTION_TAKES_ARG_LOWER.get(wrapper, ())
                if opt in takes_arg:
                    if i < n and not (
                        _WRAPPER_OPTION_RE.match(tokens[i])
                        or _WRAPPER_ENV_RE.match(tokens[i])
                        or _WRAPPER_DURATION_RE.match(tokens[i])
                    ):
                        if opt in _CMD_STRING_OPTS_LOWER.get(wrapper, ()):
                            cmd_string = _join_value(tokens, i)
                        i += 1
                continue
            if _WRAPPER_DURATION_RE.match(tok):
                # `timeout 10 npm publish` / `timeout 5s ...` — the bare
                # duration.
                i += 1
                continue
            break
        del tokens[:i]
        if cmd_string is None:
            return
        tokens[:] = _unquote(cmd_string).split()
        # env -S 'FOO=1 npm publish': loop again to strip the env prefix that
        # now leads the substituted command string.

# A leading ``cd <dir>`` (before any control operator) that resolves strictly
# inside the root, usable as an extra folder-scope candidate. Targets that
# need shell expansion (``~``/``~user``, leading ``$``, ``-`` = previous dir)
# or quoting are NOT resolvable lexically: bash may land outside the project,
# so they are rejected before any path is built (round-3 review major).
_LEADING_CD_RE = re.compile(r"^cd\s+(\S+)")
_CD_EXPAND_PREFIXES = ("~", "$", "-", "'", '"')


def _bash_mentions_forbid(command, forbid_phrases):
    """True when ``command`` actually INVOKES one of ``forbid_phrases``.

    A forbid phrase only counts as the leading whole words of an
    operator-delimited command segment — whole-token equality gives word
    boundaries by construction, so ``echo "npm publish"``, ``grep -n "npm
    publish"`` and comment mentions never match. Shell comments are stripped
    quote-aware (a quoted ``#`` is never a comment) and a fixed leading wrapper
    set is skipped so the invoked command is still seen (``sudo npm
    publish``); wrapper args (``sudo -u www npm publish``, ``env FOO=1 npm
    publish``, ``npx --yes npm publish``, ``timeout 10 npm publish``,
    ``xargs -0 npm publish``) are consumed before matching. A
    ``-c``/``eval`` command-string wrapper (``bash -c "npm publish"``,
    ``eval 'npm publish'``, ``npx -c "npm publish"``, ``env -S 'npm
    publish'``) is matched by the command it invokes (round-3 review minor
    m2-1..4 — the old substring matcher saw these genuine invocations).
    """
    text = (command or "").lower()
    lines = [_strip_shell_comment(line) for line in text.splitlines()]
    text = "\n".join(lines)
    for seg in _BASH_CONTROL_RE.split(text):
        seg = seg.strip()
        if not seg:
            continue
        seg = _unwrap_command_string(seg).strip()
        if not seg:
            continue
        tokens = seg.split()
        while tokens:
            if tokens[0] in _BASH_WRAPPERS:
                wrapper = tokens.pop(0)
                _skip_wrapper_args(tokens, wrapper)
                continue
            break
        for phrase in forbid_phrases or []:
            pt = phrase.lower().split()
            if pt and tokens[: len(pt)] == pt:
                return True
    return False


def _cd_scope_candidate(command, cwd, root):
    """Resolve a leading ``cd`` chain into a canonical in-root scope candidate.

    Only a *clean* chain of one or more consecutive ``cd <one target>``
    segments (before the first non-``cd`` command) counts, resolved step by
    step to the FINAL directory — ``cd scripts && cd api && npm publish`` is
    scoped by ``<root>/scripts/api``, not by the leading ``scripts``. A
    candidate is returned only when every step is a REAL existing in-root
    directory (``os.path.isdir``): bash would only run the trailing command
    there, so a nonexistent or escaping target never scopes. Targets that
    need shell expansion are rejected up front (``~``/``~user``, leading
    ``$``, ``-`` = previous dir, and quotes — ``cd "$HOME"``), so an escaping
    ``cd ~ && npm publish`` or ``cd scripts && cd ../.. && npm publish`` can
    never scope a ``paths=["**"]`` rule into a brand-new project-wide deny
    (round-3 review major / Risk R2). A target that resolves to the root
    itself or outside it is dropped too — the confined mock of an escaping
    ``cd ..``/``cd /etc`` must not scope either.
    """
    rroot = os.path.realpath(root)
    current = cwd
    cd_seen = False
    for seg in _BASH_CONTROL_RE.split(command or ""):
        seg = seg.strip()
        if not seg:
            continue
        m = _LEADING_CD_RE.match(seg)
        if not m:
            break
        # A clean cd segment is exactly ``cd <one target>``; ``cd a b``
        # (invalid in bash) or a trailing option never yields a candidate.
        if seg[len(m.group(0)):].strip():
            return None
        target = m.group(1)
        if target.startswith(_CD_EXPAND_PREFIXES):
            return None
        current = os.path.realpath(os.path.join(current, target))
        if current == rroot or not current.startswith(rroot + os.sep):
            return None
        if not os.path.isdir(current):
            return None
        cd_seen = True
    return current if cd_seen else None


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
        # cwd falls back to root, fail-open (PR #5). The PreToolUse event
        # carries ``cwd`` at the TOP level (``data["cwd"]``); a
        # ``tool_input.cwd`` is tolerated as a legacy fallback. This is a
        # strict superset of the old inline-only read and can never regress
        # an in-root cwd (test_in_root_tool_input_cwd_same_behavior).
        payload_cwd = str(data.get("cwd") or tool_input.get("cwd") or root) or root
        cwd = confine_to_root(root, payload_cwd)
        cd_candidate = _cd_scope_candidate(command, cwd, root)
    else:
        command = ""
        path_tokens = _file_paths(tool_input)
        cwd = root
        cd_candidate = None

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
            if not scoped and cd_candidate is not None:
                # Minor B: ``cd scripts && npm publish`` carries no path token
                # in its own command, but the resolved in-root cd target is a
                # real folder scope for the rule.
                if rules.match_path(root, rule, cd_candidate):
                    scoped = True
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
            # Finding #1: a forbid phrase matches only an actual invocation
            # (the leading whole words of an operator-delimited segment), so a
            # quoted/comment mention can never count toward the deny counter.
            violates = _bash_mentions_forbid(command, rule.forbid_text)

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
