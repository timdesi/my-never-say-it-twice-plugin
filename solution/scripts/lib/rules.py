"""Rule model, validation, scoping and index rendering (D5, job 3).

The rule object in ``rules.json`` is the source of truth for every hook. This
module loads/validates rules, decides which surfaces a rule is allowed on
(``is_active_without_until``), matches folder paths and task keywords, and
renders the curated ``memory.md`` index under its hard caps.
"""
import json
import os
import re
import sys
from dataclasses import dataclass, field

from .paths import memory_dir
from .redact import redact


VALID_STATUS = {"active", "stale", "done", "disabled"}
VALID_SCOPE = {"project", "folder", "task"}
# kind is informational (fit-1-14): agreement/learning/native are produced;
# the old 'note' kind is produced by nothing and has been dropped.
VALID_KINDS = {"agreement", "learning", "native"}
VALID_SOURCES = {"capture", "native", "manual"}

NSIT_START = "<!-- nsit:start -->"
NSIT_END = "<!-- nsit:end -->"

INDEX_PREAMBLE = [
    "# Project memory",
    "Automated session memory kept by the never-say-it-twice plugin.",
    "Ask the never-say-it-twice:memory skill for the full record (reasons,",
    "provenance, pending proposals) behind these one-liners.",
]


def _coerce_block_after(value):
    """Return a positive integer for ``block_after`` (default 3).

    rules.json is hand-editable per the plan, so a malformed value must not
    corrupt the locked enforcement increment: booleans, negatives, zero and
    non-ints all collapse to the default 3 (security-1-6 / fit-1-13). A rule
    can deny only when it carries a classifier AND a sane ``block_after``.
    """
    if isinstance(value, bool):
        return 3
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return 3
    return n if n > 0 else 3


@dataclass
class Rule:
    id: str
    text: str
    why: str = ""
    status: str = "active"
    kind: str = "agreement"
    source: list = field(default_factory=list)
    scope: str = "project"
    paths: list = field(default_factory=list)
    prompt: list = field(default_factory=list)
    refs: list = field(default_factory=list)
    symbols: list = field(default_factory=list)
    until: str = ""
    forbid_tools: list = field(default_factory=list)
    forbid_text: list = field(default_factory=list)
    block_after: int = 3
    source_ids: list = field(default_factory=list)
    created: str = ""
    last_surfaced: str = ""

    def to_dict(self):
        return {
            "id": self.id,
            "text": self.text,
            "why": self.why,
            "status": self.status,
            "kind": self.kind,
            "source": list(self.source),
            "scope": self.scope,
            "paths": list(self.paths),
            "prompt": list(self.prompt),
            "refs": list(self.refs),
            "symbols": list(self.symbols),
            "until": self.until,
            "forbid_tools": list(self.forbid_tools),
            "forbid_text": list(self.forbid_text),
            "block_after": self.block_after,
            "source_ids": list(self.source_ids),
            "created": self.created,
            "last_surfaced": self.last_surfaced,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            id=data.get("id", ""),
            text=data.get("text", ""),
            why=data.get("why", "") or "",
            status=data.get("status") or "active",
            kind=data.get("kind") or "agreement",
            source=[s for s in data.get("source", []) if isinstance(s, str)],
            scope=data.get("scope") or "project",
            paths=[p for p in data.get("paths", []) if isinstance(p, str)],
            prompt=[p for p in data.get("prompt", []) if isinstance(p, str)],
            refs=[r for r in data.get("refs", []) if isinstance(r, str)],
            symbols=[s for s in data.get("symbols", []) if isinstance(s, str)],
            until=data.get("until", "") or "",
            forbid_tools=[t for t in data.get("forbid_tools", []) if isinstance(t, str)],
            forbid_text=[t for t in data.get("forbid_text", []) if isinstance(t, str)],
            block_after=_coerce_block_after(data.get("block_after", 3)),
            source_ids=[s for s in data.get("source_ids", []) if isinstance(s, str)],
            created=data.get("created", "") or "",
            last_surfaced=data.get("last_surfaced", "") or "",
        )

    def can_enforce(self):
        """A rule denies only when it carries a classifier (D7)."""
        return bool(self.forbid_tools or self.forbid_text)


def is_valid_rule(data):
    return (
        isinstance(data, dict)
        and isinstance(data.get("id"), str)
        and bool(data.get("id"))
        and isinstance(data.get("text"), str)
        and len(data.get("text", "").strip()) > 0
        and (data.get("status", "active") in VALID_STATUS)
        and (data.get("scope", "project") in VALID_SCOPE)
    )


def quarantine_path(root):
    """Path of the side-file invalid rules.json entries are preserved in."""
    return os.path.join(memory_dir(root), "rules.quarantine.json")


def _quarantine(root, entries):
    """Preserve invalid rules.json entries verbatim in the quarantine side-file.

    Appends each entry whose ``json.dumps(..., sort_keys=True)`` form is not
    already present (dedup: the read-only ``load_rules`` callers prompt_context
    and pre_tool run every Stop, so the same invalid entry must not stack),
    then atomically writes the file. Emits one warning to **stderr only** —
    never stdout, which hooks use for their JSON response. Returns the number
    of entries newly preserved.
    """
    from .storage import read_json, write_json_atomic

    path = quarantine_path(root)
    items = read_json(path, default=[])
    if not isinstance(items, list):
        items = []
    present = {json.dumps(item, sort_keys=True) for item in items}
    added = 0
    for entry in entries:
        key = json.dumps(entry, sort_keys=True)
        if key not in present:
            items.append(entry)
            present.add(key)
            added += 1
    if added:
        write_json_atomic(path, items)
        noun = "entry" if added == 1 else "entries"
        print(
            "never-say-it-twice: preserved %d invalid rules.json %s to %s; "
            "fix or remove them" % (added, noun, path),
            file=sys.stderr,
        )
    return added


def load_rules(root):
    """Load and schema-validate rules.json; quarantine (never silently drop)
    invalid or unparseable content while returning only valid rules (finding
    #6, review m3).

    rules.json is hand-editable, so a typo'd entry (bad ``status``/``scope``)
    or a whole-file syntax error (stray comma / unbalanced brace) used to be
    silently deleted on the next Stop's save. Now invalid raw entries are
    copied verbatim to ``rules.quarantine.json`` with a stderr warning —
    recoverable and fixable by hand — before ``save_rules`` writes the valid
    subset. An unparseable whole file is preserved as its raw text; a non-list
    top-level document (object, or the literal ``null``) is quarantined whole.
    """
    path = os.path.join(root, ".claude", "project-memory", "rules.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw_text = fh.read()
    except (FileNotFoundError, OSError):
        return []
    if not raw_text.strip():
        return []
    try:
        raw = json.loads(raw_text)
    except ValueError:
        # Unparseable whole-file JSON: the next Stop's save_rules would
        # overwrite every hand-edited rule with []. Preserve the raw text
        # verbatim in the quarantine side-file and warn instead of silently
        # deleting it (review m3).
        _quarantine(root, [raw_text])
        return []
    if raw is None or not isinstance(raw, list):
        # A non-list top-level document — an object, or the literal null — is
        # quarantined whole (finding #6 / review m3).
        _quarantine(root, [raw])
        return []
    if not raw:
        return []
    rules = []
    invalid = []
    for entry in raw:
        if is_valid_rule(entry):
            rules.append(Rule.from_dict(entry))
        else:
            invalid.append(entry)
    if invalid:
        _quarantine(root, invalid)
    return rules


def save_rules(root, rules):
    from .storage import write_json_atomic

    path = os.path.join(root, ".claude", "project-memory", "rules.json")
    write_json_atomic(path, [r.to_dict() for r in rules])


def status_filter(rules, include=None):
    include = {"active"} if include is None else set(include)
    return [r for r in rules if r.status in include]


def normalize_text(text):
    """Comparable form of a rule/instruction: strip bullets, collapse space, lower."""
    t = (text or "").strip()
    t = re.sub(r"^[-*]+", "", t).strip()
    t = re.sub(r"\s+", " ", t)
    return t.lower()


def _clip(text, n):
    if len(text) <= n:
        return text
    return text[: n - 1] + "\u2026"


def _managed_line_set(claude_md_text):
    """Normalized set of the line texts already inside the managed block."""
    out = set()
    m = re.search(
        re.escape(NSIT_START) + "(.*?)" + re.escape(NSIT_END),
        claude_md_text or "",
        re.DOTALL,
    )
    if not m:
        return out
    for line in m.group(1).splitlines():
        line = line.strip()
        if not line:
            continue
        out.add(normalize_text(line.lstrip("-*").strip()))
    return out


def text_reaches_managed_block(rule_text, managed_line_set):
    """True when an identical normalized rule text already sits in the block."""
    return normalize_text(rule_text) in managed_line_set


def is_active_without_until(root, rule):
    """Decides live surfacing: active status and no satisfied until clause.

    ``refs``-based staleness is Stop-eventual (lands at the next review), so
    live surfaces gate only on status and a satisfied ``until:`` immediate
    gate. Stale/done status itself (written by the next Stop) also gates.
    """
    if rule.status != "active":
        return False
    if not rule.until:
        return True
    from .staleness import until_satisfied

    return not until_satisfied(root, rule)


def match_path(root, rule, abs_path):
    """True when ``abs_path`` falls under one of the rule's ``paths`` globs.

    Both sides are anchored canonically (``realpath``): a project root reached
    through a symlink alias (macOS ``/tmp`` -> ``/private/tmp``, symlinked
    project/home dirs, Dropbox/OneDrive) still matches a folder-scoped rule,
    instead of the canonical candidate failing ``relpath`` against the lexical
    root and silently skipping enforcement (review M1). The out-of-root guard
    below compares canonical against canonical, so a candidate that resolves
    outside the root never matches either.
    """
    if not rule.paths:
        return False
    try:
        rel = os.path.relpath(
            os.path.realpath(os.path.abspath(abs_path)),
            os.path.realpath(root),
        )
    except ValueError:
        return False
    if rel == ".." or rel.startswith(".." + os.sep):
        return False
    rel = rel.replace(os.sep, "/")
    for pattern in rule.paths:
        pat = str(pattern).replace(os.sep, "/").replace("\\", "/")
        # Strip only a leading "./" (never ".."): a "../" pattern must keep
        # its ".." so the reachability guard below rejects it instead of
        # matching project-wide (correctness-2-6).
        pat = re.sub(r"^\./", "", pat)
        pat = pat.lstrip("/")
        if pat == "" or pat == ".." or pat.startswith("../"):
            continue
        if pat.endswith("/"):
            # ``dir/`` means the directory and everything under it, like
            # ``dir/**``: normalize the trailing slash so the pattern is not
            # inert against file rels (which never end in ``/``)
            # (correctness-2-7).
            pat = pat.rstrip("/") + "/**"
        if _glob_match(pat, rel):
            return True
    return False


def _glob_match(pattern, rel):
    """Glob match with ``**`` crossing directory separators (no fs access).

    ``**`` means zero or more path segments: trailing ``dir/**`` matches
    ``dir`` and everything under it; mid-pattern ``**/`` matches any depth.
    Matching is byte-for-byte case-sensitive, matching a glob on a
    case-sensitive filesystem (correctness-2-7).
    """
    i, n = 0, len(pattern)
    out = []
    while i < n:
        c = pattern[i]
        if c == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                j = i + 2
                if j < n and pattern[j] == "/":
                    j += 1
                if j >= n:
                    # trailing ** : zero or more path segments
                    if not out:
                        out.append(".*")
                    elif out[-1] == re.escape("/"):
                        out.pop()
                        out.append("(?:/.*)?")
                    else:
                        out.append(".*")
                else:
                    out.append("(?:[^/]+/)*")
                i = j
            else:
                out.append("[^/]*")
                i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            if j < n and pattern[j] in "!^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(c))
                i += 1
            else:
                stuff = pattern[i + 1 : j]
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                out.append("[" + stuff + "]")
                i = j + 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.fullmatch("".join(out), rel) is not None


def match_prompt(rule, text):
    """True when any task keyword is a case-insensitive substring of ``text``."""
    if not rule.prompt:
        return False
    t = (text or "").lower()
    return any(k.lower() in t for k in rule.prompt)


def surfaces_on_prompt(root, rule, prompt):
    """Prompt surface gate (UserPromptSubmit): active + keyword match.

    Cheap task-keyword match runs FIRST, the ``until:`` gate (which may scan
    the project for a ``symbol:`` clause) only afterwards, so a prompt that
    does not match a task rule never pays for a scan (correctness-2-4) —
    mirroring the pre_tool path-scoped fast path.
    """
    if not bool(rule.prompt) or not match_prompt(rule, prompt):
        return False
    return is_active_without_until(root, rule)


def surfaces_on_path(root, rule, path):
    """Tool surface gate (PreToolUse): active + path under a folder glob.

    Cheap path match runs FIRST, the ``until:`` gate afterwards, so a path
    outside the folder never pays for a ``symbol:`` scan (correctness-2-4).
    """
    if not bool(rule.paths) or not match_path(root, rule, path):
        return False
    return is_active_without_until(root, rule)


def render_index(rules, claude_md_text="", max_lines=200, max_chars=10000):
    """Render the curated memory.md under the hard caps (I-7, job 5).

    - project-scoped rules carry their short text (+ reason when short);
    - folder/task-scoped rules appear only as a bare <= 60-char title;
    - rules whose text already sits in the CLAUDE.md managed block are omitted
      (job 5, no double-surfacing);
    - caps are enforced by dropping the OLDEST rules first, deterministically.
    """
    managed = _managed_line_set(claude_md_text)
    candidates = []
    for rule in rules:
        if rule.status != "active":
            continue
        if text_reaches_managed_block(rule.text, managed):
            continue
        candidates.append(rule)

    candidates.sort(key=lambda r: (r.created or "", r.id))
    lines = []
    for rule in candidates:
        # Collapse whitespace and re-redact so no stored/stale secret or an
        # embedded newline can break the one-line-per-rule index form or the
        # 200-line cap (fit-1-4, security-1-7, security-1-8).
        text = " ".join(redact(rule.text).split())
        if rule.scope == "project":
            one = text
            why = " ".join(redact(rule.why).split()) if rule.why else ""
            if why and len(why) <= 80:
                one = "%s (%s)" % (text, why)
            line = "- %s (project) %s" % (rule.id, one)
        else:
            line = "- %s (%s) %s" % (rule.id, rule.scope, _clip(text, 60))
        lines.append(line)

    if not lines:
        # Nothing active and un-blocked to show: a preamble-only index is
        # noise in every session (fit-1-15); surface nothing instead.
        return ""

    body_slots = max(0, max_lines - len(INDEX_PREAMBLE))
    lines = lines[:body_slots]

    def total_chars():
        return sum(len(l) + 1 for l in lines) + sum(len(l) + 1 for l in INDEX_PREAMBLE)

    while lines and (len(INDEX_PREAMBLE) + len(lines) > max_lines or total_chars() > max_chars):
        lines.pop(0)

    out = "\n".join(INDEX_PREAMBLE + lines)
    return out + "\n"
