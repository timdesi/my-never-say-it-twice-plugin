"""Capture heuristics: decision detection, MEMORY: markers, reason hints,
possible-agreement candidates, failure signatures, ``until:`` mapping, and
redacted appends to the raw logs (D4, D10, jobs 1/2/4).
"""
import datetime
import hashlib
import os
import re
import uuid

from .paths import memory_dir, safe_subpath
from .redact import redact, redact_file_path, truncate
from .storage import append_jsonl


DECISIONS_FILE = os.path.join("raw", "decisions.jsonl")
FAILURES_FILE = os.path.join("raw", "failures.jsonl")

_DECISION_RE = re.compile(
    r"\b(remember\b|\bagreed\b|\bfrom now on\b|\balways\b|\bnever\b|"
    r"\buntil\b|prefer\b[^.\n]{0,80}\bover\b)",
    re.IGNORECASE,
)

_POSSIBLE_AGREEMENT_RE = re.compile(
    r"\b(from now on|going forward|as a rule|always|never|remember)\b",
    re.IGNORECASE,
)

_REASON_RE = re.compile(
    r"\b(because|so that|since|until|when)\b[:,]?\s+([^\n.!?]{2,140})",
    re.IGNORECASE,
)

_MEMORY_MARKER = "MEMORY:"

_FILE_TOKEN_RE = re.compile(
    r"(?:[\w.-]+[/\\])+[\w@.-]+(?:\.\w{1,8})?"
    r"|[\w.-]+\.(?:py|js|ts|jsx|tsx|go|rs|java|rb|php|md|rst|json|ya?ml|sh|"
    r"zsh|bash|c|h|cpp|hpp|css|html?|txt|toml|ini|cfg)$",
    re.IGNORECASE,
)

_UNTIL_RE = re.compile(
    r"\b(?:until|once)\s+(?:the\s+|this\s+|that\s+|a\s+|an\s+)?(.+?)(?:[.;!?,](?=\s|$)|\s*$)",
    re.IGNORECASE,
)
_UNTIL_TAIL_RE = re.compile(
    r"\s+(?:(?:is|gets|get|are|was|were|has|have|had)\s+)?"
    r"(?:merged|merging|merges|shipped|shipping|ships|done|released|closed|"
    r"deleted|removed|gone|fixed|resolves|resolved|complete|completed|ready|"
    r"passes|pass|lands|landed)\s*$",
    re.IGNORECASE,
)
_IS_MERGED_RE = re.compile(
    r"\b(.+?)\s+(?:is|gets|get|was|are)\s+"
    r"(?:merged|merging|shipped|shipping|done|released|closed|deleted|"
    r"removed|gone|fixed|resolved|complete|ready|landed)\b",
    re.IGNORECASE,
)
_ARTICLE_RE = re.compile(r"^(?:the|this|that|a|an)\s+", re.IGNORECASE)
_COMMON_WORDS = {
    "the", "a", "an", "it", "this", "that", "them", "these", "those", "they",
    "we", "you", "your", "our", "i", "all", "any", "each", "every", "some",
    "next", "last", "other", "then", "there", "here", "one", "two", "so",
    "just", "very", "more", "most", "also", "now", "today", "tomorrow",
}

_EXT_RE = re.compile(r"\.(py|js|ts|jsx|tsx|go|rs|java|rb|php|md|rst|json|ya?ml|sh|zsh|bash|c|h|cpp|hpp|css|html?|txt|toml|ini|cfg)$", re.IGNORECASE)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def new_id(prefix):
    """Deterministic-shaped unique id: ``d_20261205_ab12cd``."""
    stamp = utc_now().strftime("%Y%m%d")
    return "%s_%s_%s" % (prefix, stamp, uuid.uuid4().hex[:6])


def looks_like_decision(text):
    return bool(text and _DECISION_RE.search(text))


def parse_memory_markers(last_message):
    out = []
    for line in (last_message or "").splitlines():
        line = line.strip()
        if line.startswith(_MEMORY_MARKER):
            out.append(line[len(_MEMORY_MARKER):].strip())
    return out


def reason_hint(text):
    m = _REASON_RE.search(text or "")
    if not m:
        return ""
    return m.group(2).strip()


def looks_like_possible_agreement(last_message):
    if not last_message:
        return False
    if _MEMORY_MARKER in last_message:
        return False
    return bool(_POSSIBLE_AGREEMENT_RE.search(last_message))


def normalize_command(command):
    """Redact + collapse for signatures and stored failure commands."""
    return re.sub(r"\s+", " ", redact(command).strip().lower())


def error_class(error):
    """The stable, redacted identity of an error's first line.

    Redaction happens *before* classification and storage: a secret-shaped
    string in an error (including a colon-less ``sk-…``/token/hex run) is
    scrubbed so it can never reach ``failures.jsonl`` or a learning rule
    (security-1-1 / R-qa-8).
    """
    line = (error or "").strip().splitlines()
    first = line[0].strip().split(":", 1)[0].strip() if line else ""
    first = redact(first)
    return re.sub(r"\s+", " ", first.lower())[:120]


def failure_signature(tool, command, error):
    digest = hashlib.sha1()
    digest.update(str(tool or "").encode("utf-8"))
    digest.update(b"\x00")
    digest.update((normalize_command(command) or "").encode("utf-8"))
    digest.update(b"\x00")
    digest.update((error_class(error) or "").encode("utf-8"))
    return digest.hexdigest()[:16]


def clean_path_token(token):
    """Normalize one path token for storage: backslash -> slash, strip trailing
    sentence punctuation and a leading ``./``.

    Idempotent (each step is stable under repetition) so applying it anywhere
    later cannot double-mangle a stored token. Trailing ``. , ; :`` are
    sentence punctuation — a sentence-final ``"dist/out.js."`` must be stored
    as ``"dist/out.js"``, or the trailing dot never matches ``rules.match_path``
    and reads as a missing ref to staleness (finding #3). A real file that
    genuinely ends in one of these is vanishingly rare; the sentence-punctuation
    case dominates. Does NOT touch ``..`` / ``../`` (the ``extract_files`` and
    ``_TOOL_TARGET_RE`` guards keep rejecting those) and never widens a trust
    boundary.

    A cleaned token that is empty, the bare ``"/"``, or ends in ``/`` is
    rejected to ``""`` (review M4): ``"/"`` is inert in ``rules.match_path``
    (the pattern strips to ``""`` and is skipped) so it would live forever as a
    folder ``paths=["/"]`` rule that never denies and is never retired by
    staleness; a trailing-``/`` token is the same degenerate directory shape.
    """
    token = str(token).replace("\\", "/")
    token = token.rstrip(".,;:")
    token = re.sub(r"^\./", "", token)
    if not token or token == "/" or token.endswith("/"):
        return ""
    return token


def extract_files(text, root):
    """Repo-relative path-like tokens mentioned in ``text`` (bounded)."""
    out = []
    for token in _FILE_TOKEN_RE.findall(text or ""):
        token = clean_path_token(token)
        if token.startswith(("http://", "https://", "//")):
            continue
        if not token or ".." in token.split("/") or token.startswith("../"):
            continue
        try:
            full = safe_subpath(root, token)
        except ValueError:
            continue
        valid = os.path.exists(full) or "/" in token
        if valid and token not in out:
            out.append(token)
        if len(out) >= 8:
            break
    return out


def _resolve_until_x(x, root=None):
    """Map a natural-language target to (kind, value) or None.

    Priority per plan: date, then a repo-relative path (shape or presence in
    the project), then an identifier-like symbol. Unmappable -> None.
    """
    x = x.strip(" '\"\u201c\u201d,;:")
    m = re.fullmatch(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", x)
    if m:
        y, mo, d = (int(g) for g in m.groups())
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return ("date", "%04d-%02d-%02d" % (y, mo, d))
    has_ext = bool(_EXT_RE.search(x))
    has_sep = "/" in x or "\\" in x or x.startswith("./")
    if has_sep or has_ext:
        # Strip only a leading "./"; a ".." segment means the target lies
        # outside the project, which must not be silently remapped to a
        # repo-root path (correctness-2-6 same shape).
        v = re.sub(r"^\./", "", x.replace("\\", "/"))
        if v.startswith("../") or ".." in v.split("/"):
            return None
        return ("file", v)
    if root is not None:
        try:
            if os.path.exists(safe_subpath(root, x)):
                v = re.sub(r"^\./", "", x.replace("\\", "/"))
                if v.startswith("../") or ".." in v.split("/"):
                    return None
                return ("file", v)
        except ValueError:
            pass
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", x) and x.lower() not in _COMMON_WORDS:
        # Only map a token that looks like an actual code identifier
        # (camelCase / snake_case / numbered, e.g. ``generateTypes``). The
        # shape must match the identifier guard ``staleness.symbol_mentioned``
        # enforces (no ``-``) so capture never emits a ``symbol:`` target the
        # scanner refuses to scan (one "is this a code identifier" shape). A
        # plain lowercase noun like "friday" or "redesign" is a generic word,
        # not a project symbol; leave it unmapped so the phrase stays in the
        # rule text and the rule retires via the code-moved path or stays
        # until edited (correctness-2-8).
        if x != x.lower() or "_" in x or any(c.isdigit() for c in x):
            return ("symbol", x)
    return None


def extract_until(text, root=None):
    """Map ``until X …`` / ``once X …`` / ``X is merged`` to an until clause.

    Returns ``(kind, value)`` for date|file|symbol or None when unmappable so
    the phrase stays in the rule text (retires via the code-moved path). An
    unresolvable merge-style target yields NO until clause: never synthesize a
    file/symbol target that could be vacuously satisfied (PR #1).
    """
    t = (text or "").strip()
    if not t:
        return None
    x = None

    m2 = _UNTIL_RE.search(t)
    if m2:
        x = m2.group(1).strip()
        x = _ARTICLE_RE.sub("", x).strip()
        x = _UNTIL_TAIL_RE.sub("", x).strip()
    else:
        m = _IS_MERGED_RE.search(t)
        if m:
            x = _ARTICLE_RE.sub("", m.group(1).strip()).strip()
    if not x:
        return None
    return _resolve_until_x(x, root=root)


def _decisions_path(root):
    return os.path.join(memory_dir(root), DECISIONS_FILE.replace("/", os.sep))


def _failures_path(root):
    return os.path.join(memory_dir(root), FAILURES_FILE.replace("/", os.sep))


def append_decision(root, *, text, actor="user", session_id="", prompt_id="", ts=None,
                    reason="", files=None, candidate=False):
    """Redact + truncate, then append one decision row (raw/decisions.jsonl)."""
    when = ts or utc_now().isoformat()
    row = {
        "id": new_id("d"),
        "ts": _iso(when),
        "session_id": session_id,
        "prompt_id": prompt_id,
        "actor": actor,
        "text": truncate(redact(text), 400),
        "files": [truncate(redact_file_path(f), 200) for f in (files or [])],
        "reason_hint": truncate(redact(reason), 200),
        "candidate": bool(candidate),
    }
    append_jsonl(_decisions_path(root), row)
    return row


def append_failure(root, *, tool_name="", command="", error="", session_id="",
                   file_path="", ts=None):
    """Redact + normalize, then append one failure row (raw/failures.jsonl)."""
    when = ts or utc_now().isoformat()
    norm_cmd = truncate(normalize_command(command), 400)
    row = {
        "id": new_id("f"),
        "ts": _iso(when),
        "session_id": session_id,
        # tool_name is free-form in the hook input and flows into learning-rule
        # text; scrub it (correctness-2-5).
        "tool_name": truncate(redact(str(tool_name or "")), 60),
        "command": norm_cmd,
        "error": truncate(redact(error_class(error)), 200),
        # file_path is an absolute path; use the file-aware redactor so a
        # personal path with a stripped leading separator is still scrubbed
        # (correctness-2-5 / fit-1-17).
        "file_path": truncate(redact_file_path(str(file_path or "")), 200),
        "signature": failure_signature(tool_name, command, error),
    }
    append_jsonl(_failures_path(root), row)
    return row


def _iso(when):
    if isinstance(when, datetime.datetime):
        return when.astimezone(datetime.timezone.utc).isoformat()
    return str(when)
