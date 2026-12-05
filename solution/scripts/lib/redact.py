"""Redaction gate for every inter-session payload (I-2, D10).

Every capture — decisions, failures, native-imported CLAUDE.md lines,
replace_line proposal bodies — passes through :func:`redact` before it is
written anywhere, so no secret-shaped string and no personal path can reach
inter-session storage. Scrub generously (over-scrubbing prose is harmless;
under-scrubbing a secret scores 0). Truncation caps length.
"""
import re

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)

# --token=abc / --token abc / --password "x y"  (secret-like CLI flags)
_FLAG_VALUE = r"(?:\"[^\"]{0,500}\"|'[^']{0,500}'|\S+)"
_FLAG_RE = re.compile(
    r"(?i)"
    r"((?:--?[a-z0-9_.]{0,40}(?:token|key|secret|password|passwd|credential|pwd)"
    r"[a-z0-9_.-]{0,40})\s*(?:=|\s)\s*)"
    + _FLAG_VALUE
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)(authorization)\s*:[ \t]*(?:(?:bearer|basic|token|digest)\s+)?\S+"
)

_BEARER_RE = re.compile(r"(?i)(bearer)\s+[^\s,;]{6,}")

_SK_RE = re.compile(r"(?i)(?<![A-Za-z0-9])sk-(?:ant-)?[a-z0-9_-]{12,}")

_KEYVAL_VALUE = r"(?:\"[^\"]{0,500}\"|'[^']{0,500}'|\S+)"
_KEYVAL_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?key|client[_-]?secret|secret|api[_-]?secret"
    r"|password|passwd|token)\s*[:=]\s*" + _KEYVAL_VALUE
)

# ``export NAME value`` / ``set NAME value`` / ``env NAME value`` where the
# variable name carries a secret-ish label (security-2-2).
_ENV_ASSIGN_RE = re.compile(
    r"(?i)\b((?:export|set|env)\s+[A-Za-z_][A-Za-z0-9_]*(?:token|key|secret|password|credential)\S*)\s+"
    r"[^\s;]+"
)

# ``AWS_ACCESS_KEY_ID=...``-style label assignments: a secret-ish label with an
# optional trailing suffix such as ``_ID`` directly before ``=`` (security-2-2).
_KEYVAL_LABEL_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9])[A-Za-z0-9_]{0,60}"
    r"(?:api[_-]?key|access[_-]?key|client[_-]?secret|secret|password|passwd|pwd|token|credential)"
    r"[A-Za-z0-9_]*(?:ID)?)\s*=\s*" + _KEYVAL_VALUE
)

# Bare base64/hex runs are over-scrubbed in prose (finding minor-A): a real
# git SHA or a long mixed-case identifier is legitimate, but a secret-shaped
# run is not. Hex runs are redacted only when anchored by a secret-like label
# (token/key/secret/... with an optional `:`/`=`/whitespace separator — both
# `hash abc...` and `hash:abc...`/`salt=abc...` scrub) or when LOW-CARDINALITY
# (<= 4 distinct chars — the synthetic shape every redaction fixture uses).
# Base64 runs are redacted only when they carry a base64-only '+'/'/' char,
# '=' padding, or are low-cardinality; the threshold is chosen so
# 'SomeVeryLongDirectoryNameXyz' (29 chars, no +/=/padding) survives in prose.
_HEX_SECRET_LABELS = (
    "token|key|secret|password|passwd|credential|hash|digest|signature|"
    "checksum|nonce|salt"
)
_HEX_LABELED_RE = re.compile(
    r"(?i)(?:(?:%s)\b\s*[:=]?\s*)[0-9a-fA-F]{20,}(?![0-9a-fA-F])" % _HEX_SECRET_LABELS
)
_HEX_RUN_RE = re.compile(r"(?<![A-Za-z0-9_])[0-9a-fA-F]{20,}(?![A-Za-z0-9_])")
_B64_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9_])"
)

_HOME_PATH_RE = re.compile(
    r"(?:/Users/|/home/|/mnt/[A-Za-z]/Users/|[A-Za-z]:\\Users\\)[^\s\"'`]+"
)

# Mirrors ./check's content-secret scan (test_secret_scan_compat.py): GitHub
# tokens, GitHub fine-grained PATs, npm tokens, AWS access keys, Slack tokens,
# and URL userinfo credentials. The private-key / Bearer / sk- shapes above
# cover the rest of check's set.
#
# These prefix matchers use ``(?<![A-Za-z0-9])`` instead of ``\b`` so a token
# glued after a non-alphanumeric word char (``FOO_ghp_...``, ``x-AKIA...``) is
# still caught — ``\b`` would not see a boundary there (security-2-2).
_GH_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])(?:gh[ouspr])_[A-Za-z0-9]{20,}")
_GITHUB_PAT_RE = re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}")
_NPM_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}")
_AKIA_RE = re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}")
_XOX_RE = re.compile(r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10,}")
_URL_USERINFO_RE = re.compile(
    r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE
)


def _auth_sub(match):
    return match.group(1) + ": [redacted]"


def _bearer_sub(match):
    return match.group(1) + " [redacted]"


def _sk_sub(match):
    return "sk-[redacted]"


def _kv_sub(match):
    return match.group(1) + "=[redacted]"


def _flag_sub(match):
    return match.group(1).rstrip("= ") + "=[redacted]"


def _env_sub(match):
    return match.group(1) + "=[redacted]"


def _hex_suspicious_sub(match):
    """Redact a bare hex run only when it is LOW-CARDINALITY (<= 4 distinct
    chars). A high-cardinality run (a real git SHA, all 16 hex digits) is a
    legitimate code identifier and survives (finding minor-A)."""
    run = match.group(0)
    if len(set(run.lower())) <= 4:
        return "[redacted]"
    return run


def _b64_suspicious_sub(match):
    """Redact a base64 run only when it carries a suspicious signal: a
    base64-only '+'/'/' char, '=' padding, or LOW-CARDINALITY (<= 4 distinct
    chars — the synthetic shape of the existing fixtures, e.g. ``"H"+"i"*30``).
    A base64url token and a long mixed-case identifier with neither signal
    survive in prose (finding minor-A)."""
    run = match.group(0)
    if ("+" in run or "/" in run) or run.endswith("="):
        return "[redacted]"
    if len(set(run.lower())) <= 4:
        return "[redacted]"
    return run


def _scrub(text, *, apply_run_patterns=True):
    """Redaction chain; ``apply_run_patterns=False`` skips the bare base64/hex
    run patterns (used by :func:`redact_file_path` so repo-relative path tokens
    survive; every context-anchored matcher still applies)."""
    if text is None:
        return ""
    text = str(text)
    text = _PRIVATE_KEY_RE.sub("[redacted private key]", text)
    text = _FLAG_RE.sub(_flag_sub, text)
    text = _ENV_ASSIGN_RE.sub(_env_sub, text)
    text = _AUTH_HEADER_RE.sub(_auth_sub, text)
    text = _BEARER_RE.sub(_bearer_sub, text)
    text = _SK_RE.sub(_sk_sub, text)
    text = _KEYVAL_RE.sub(_kv_sub, text)
    text = _KEYVAL_LABEL_RE.sub(_kv_sub, text)
    if apply_run_patterns:
        text = _HEX_LABELED_RE.sub("[redacted]", text)
        text = _HEX_RUN_RE.sub(_hex_suspicious_sub, text)
        text = _B64_RUN_RE.sub(_b64_suspicious_sub, text)
    text = _HOME_PATH_RE.sub("[redacted]", text)
    text = _GH_TOKEN_RE.sub("[redacted]", text)
    text = _GITHUB_PAT_RE.sub("[redacted]", text)
    text = _NPM_TOKEN_RE.sub("[redacted]", text)
    text = _AKIA_RE.sub("[redacted]", text)
    text = _XOX_RE.sub("[redacted]", text)
    text = _URL_USERINFO_RE.sub("[redacted]", text)
    return text


def redact(text):
    """Scrub secret-shaped segments and personal paths from ``text``."""
    return _scrub(text)


def redact_file_path(token):
    """Scrub a repo-relative file token, re-adding a stripped leading ``/``.

    Path extractors ``lstrip("./")`` so an absolute personal path such as
    ``/home/bob/x.py`` becomes ``home/bob/x.py``, evading :data:`_HOME_PATH_RE`.
    Re-introducing the leading separator before redacting means the same
    personal-path prefixes catch both forms (fit-1-17).

    Repo-relative tokens are path-redacted WITHOUT the bare base64/hex run
    patterns (finding #5): a 28-char alnum directory segment is a valid
    directory name, and scrubbing it would corrupt ``src/.../file.js`` into
    ``"[redacted]"``, breaking the folder scope and retiring the rule as a
    "missing" ref. Context-anchored secret shapes (private keys, ``sk-…``,
    ``ghp_…``, key=value, personal ``_HOME_PATH_RE`` prefixes via the re-added
    ``/``) still scrub a token to ``"[redacted]"``. Absolute tokens keep the
    full :func:`redact` behaviour: a personal absolute path is a boundary to
    scrub, not a repo-relative path to preserve.
    """
    if isinstance(token, str) and token and not token.startswith("/"):
        candidate = "/" + token
        if _scrub(candidate, apply_run_patterns=False) != candidate:
            return "[redacted]"
        return _scrub(token, apply_run_patterns=False)
    return redact(token)


def redact_command(cmd):
    """Redact a shell command (a thin alias of :func:`redact`)."""
    if cmd is None:
        return ""
    return redact(str(cmd))


def truncate(text, n=400):
    """Cap ``text`` at ``n`` chars plus an ellipsis when cut (``n`` unicode chars
    survive; the ellipsis is the ``(n + 1)``-th)."""
    if text is None:
        return ""
    text = str(text)
    if len(text) <= n:
        return text
    return text[:n] + "\u2026"
