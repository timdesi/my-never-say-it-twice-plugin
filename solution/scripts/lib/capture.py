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

# --- directive-shape gate (finding #3) ---------------------------------------
# Shared by the decision-capture surface (prompt_context), rule-worthiness
# (review._rule_worthy) and the deny classifier (review.infer_classifier): a
# keyword-bearing QUESTION or a first-person counterfactual is never stored,
# promoted, or auto-enforced. ``never mind`` is consistent with
# review._NEVER_MIND_RE (the two must not drift apart).
_NEVER_MIND_RE = re.compile(r"\bnever\s+mind\b", re.IGNORECASE)

_DIRECTIVE_OPENERS = (
    "always", "never", "please", "remember", "ensure", "make sure", "use",
    "keep", "run", "edit", "write", "prefer", "avoid", "do not", "don't",
    "don t", "stop", "start", "check", "install", "update", "deploy",
    "publish", "delete", "remove", "rename", "commit", "push", "create",
    "move",
)
_TEMPORAL_OPENERS = ("from now on", "going forward", "until", "once", "whenever")
_OPENER_ALTS = "|".join(
    re.escape(o) for o in (_DIRECTIVE_OPENERS + _TEMPORAL_OPENERS)
)
# An opener must be a whole leading word (or phrase), optionally followed by a
# single ':' ("remember: run the tests"), then whitespace or end-of-string.
_OPENER_RE = re.compile(r"^(?:" + _OPENER_ALTS + r")(?::(?=\s|$)|(?=\s|$))", re.IGNORECASE)

_FIRST_PERSON_DIRECTIVE_RE = re.compile(
    r"^(?:we|i)\s+(?:want|need|should|must|will|'ll)\b", re.IGNORECASE
)
_LETS_DIRECTIVE_RE = re.compile(r"^let's\b", re.IGNORECASE)
_WOULD_LIKE_RE = re.compile(r"^(?:i|we)(?:'d\s+like| would like)\b", re.IGNORECASE)

# A genuine imperative verb phrase anywhere in the text ("src/gen.js is
# generated, never edit it", "never edit dist/out.js") is directive-shaped
# even when a path/file is the leading subject — the leading-shape openers
# above miss these (round-2 M1 recovery keeps a verbatim re-assertion of a
# disabled file rule promoting). It must NOT fire inside a first-person
# counterfactual ("I would never run npm publish"), so the counterfactual
# regex below guards it. Group 1 is the trigger word ("never"/"always"/…),
# so :func:`looks_like_directive` can inspect what precedes it.
_IMPERATIVE_PHRASE_RE = re.compile(
    r"\b(never|always|do\s+not|don'?t|stop)\s+"
    r"(?:edit|write|modify|overwrite|delete|remove|rename|run|execute|"
    r"publish|install|deploy|commit|push|type|use|keep|check|start)\b",
    re.IGNORECASE,
)

# A "never/always X" phrase is an IMPERATIVE only when its clause is not
# anchored to an explicit subject. "why do you never run npm publish", "they
# never run npm publish" and "I never run npm publish" are a ?-less question,
# a third-person statement and a first-person declaration — none of them a
# directive (round-3 review major: the finding-#3 leak survives for every
# shape that is not first-person and does not end in "?"; decision #3 item 6:
# negated first-person statements are explicitly NOT directives). Four guards
# (all "leading shape" — a subject that precedes the phrase anchors it as a
# declaration, not a directive):
#   * the sentence must not LEAD with a subject pronoun ("you/they/he/she/it/
#     I/we/...") or with a wh-question + its interrogative auxiliary ("why do
#     you never run ...", "how would they ..."),
#   * it must not LEAD with an infinitive wh-question marker ("how/what/when/
#     where/why/whether to never ..." — the "to" is the infinitive marker, not
#     the interrogative auxiliary of the first guard, so "how to never run npm
#     publish" is a ?-less question, round-3 review m1),
#   * it must not LEAD with a subject–aux question inversion ("is/are/… there/
#     it/a way to never ...", "do you ever never ...", round-3 review m1), and
#   * the matched phrase must not sit right behind a subject pronoun or
#     wh-word ("the docs say THEY never run npm publish", "they WILL never…").
# A conditional directive ("when you see an error, never edit dist/out.js")
# is NOT a question: "when" without an interrogative auxiliary or infinitive
# marker, or a vocative before the phrase, does not trigger the guards.
_IMPERATIVE_SUBJECT_LEAD_RE = re.compile(
    r"^(?:why|what|when|where|who|whom|whose|how)"
    r"\s+(?:do|does|did|are|is|am|was|were|can|could|would|should|will|shall|"
    r"may|might|have|has|had)\b"
    r"|^(?:how|what|when|where|why|whether)\s+to\b"
    r"|^(?:is|are|was|were|do|does|did|can|could|would|should|will|shall|"
    r"may|might)\s+(?:there|it|a|an|the|you|we|they)\b"
    r"|^(?:i|we|you|they|he|she|it|this|that|these|those)\b",
    re.IGNORECASE,
)
_IMPERATIVE_SUBJECT_BEFORE_RE = re.compile(
    r"\b(?:i|we|you|they|he|she|it|who|what)\s+(?:[a-z]+\s+){0,2}?$",
    re.IGNORECASE,
)
# First-person counterfactual / factual declaration ("I would never X",
# "I'd never X", "I had never X", "I do not X") is a speaking-style
# statement, not a directive — the named finding #3 regression. Directive
# modals (should/must/will/'ll) are deliberately NOT excluded here: the plan
# treats "we should/must X" as a first-person directive (its classifier is
# gated separately in review). Mirrors review's counterfactual/negated
# gates; the two must not drift apart.
_COUNTERFACTUAL_RE = re.compile(
    r"\b(?:i|we)(?:\s+(?:would|could|had|have|has|do|does|did)"
    r"|\s*'(?:d|ve))\s+(?:never|not)\b",
    re.IGNORECASE,
)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def new_id(prefix):
    """Deterministic-shaped unique id: ``d_20261205_ab12cd``."""
    stamp = utc_now().strftime("%Y%m%d")
    return "%s_%s_%s" % (prefix, stamp, uuid.uuid4().hex[:6])


def looks_like_decision(text):
    return bool(text and _DECISION_RE.search(text))


def looks_like_directive(text):
    """True when ``text`` is directive-shaped (imperative / first-person
    directive / temporal opener) and is not a question.

    The directive gate (finding #3) is shared by the decision-capture surface
    (``prompt_context``), rule-worthiness (``review._rule_worthy``) and the
    deny classifier (``review.infer_classifier``): a keyword-bearing QUESTION
    ("why do you never run npm publish?") or a first-person counterfactual
    ("I would never ...") is never stored, promoted, or auto-enforced. The
    keyword detector (:func:`looks_like_decision`) is unchanged; this is the
    stricter shape check applied on top of it.
    """
    t = str(text or "").strip()
    if not t:
        return False
    if t.endswith("?"):
        return False
    if _NEVER_MIND_RE.search(t):
        return False
    t = re.sub("^[\\s*>\\-\\\"'\\u201c\\u201d]+", "", t)
    if not t:
        return False
    if _FIRST_PERSON_DIRECTIVE_RE.match(t):
        return True
    if _LETS_DIRECTIVE_RE.match(t):
        return True
    if _WOULD_LIKE_RE.match(t):
        return True
    # A first-person counterfactual is never a directive.
    if _COUNTERFACTUAL_RE.search(t):
        return False
    if _OPENER_RE.match(t):
        return True
    # A genuine imperative verb phrase anywhere counts (a path-named rule such
    # as "src/gen.js is generated, never edit it" is a directive) — but only
    # when the clause is not anchored to an explicit subject: a ?-less wh-
    # question ("why do you never run npm publish" / the infinitive "how to
    # never run npm publish" / "is there a way to never run npm publish"), a
    # third-person statement ("they never run npm publish") and a bare first-
    # person negation ("I never run npm publish") are declarative, not
    # directives (round-3 review major m1; decision #3 item 6). The
    # counterfactual check above already excludes "I/we would never …".
    m = _IMPERATIVE_PHRASE_RE.search(t)
    if not m:
        return False
    if _IMPERATIVE_SUBJECT_LEAD_RE.match(t):
        return False
    if _IMPERATIVE_SUBJECT_BEFORE_RE.search(t[: m.start(1)]):
        return False
    return True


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
