"""Staleness and retirement (D6, job 2).

A rule becomes ``done`` when any of its ``until:`` clauses is satisfied
(``file:`` target gone, ``symbol:`` unmentioned in the project, ``date:``
passed in UTC) and ``stale`` when a referenced file is missing or a recorded
symbol no longer appears anywhere. Status changes are applied at ``Stop`` via
:func:`update_statuses`; live surfaces gate only on a satisfied ``until:``.
"""
import datetime
import os
import re
import stat

from .paths import safe_subpath

_SYMBOL_RE_CACHE = {}


def _utc_date_iso(now):
    if now is None:
        return datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    return (
        datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date().isoformat()
    )


def parse_until(until):
    """Split an ``until:`` clause string into ``(kind, value)`` or None."""
    if not until or not isinstance(until, str):
        return None
    kind, sep, value = until.partition(":")
    if not sep:
        return None
    return (kind, value)


def until_satisfied(root, rule, now=None):
    """True when the rule's ``until:`` clause is met right now."""
    parsed = parse_until(rule.until)
    if parsed is None:
        return False
    kind, value = parsed
    if kind == "date":
        # rules.json is hand-editable: an invalid date value must not be
        # treated as already passed, which would instantly retire the rule
        # (fit-1-6). Invalid dates are unsatisfied.
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            return False
        return _utc_date_iso(now) >= value
    try:
        path = safe_subpath(root, value)
    except ValueError:
        return False
    if kind == "file":
        return not os.path.exists(path)
    if kind == "symbol":
        return symbol_mentioned(root, value) is False
    return False


def symbol_mentioned(root, identifier, max_bytes=2_000_000, max_files=2000):
    """Whether ``identifier`` appears as a word anywhere in the project.

    Returns a tri-state: ``True`` when found, ``False`` when the scan
    completed and it is not present, or ``None`` when the scan budget was
    exhausted before finishing (unknown). ``None`` is deliberately distinct
    from ``False``: a caller must not retire a rule on an *unfinished* scan
    (correctness-2-2) — the symbol may simply live in the unscanned part of a
    large tree.

    Bounded scan (``max_bytes`` / ``max_files``) so a huge tree cannot stall a
    hook. The scan skips hidden/ignored-style dirs and the memory dir itself,
    and skips symlinks and non-regular files so it can neither follow a tree
    out of the project root nor block on a FIFO (correctness-2-3).
    """
    if not identifier or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", identifier or ""):
        return False
    compiled = _SYMBOL_RE_CACHE.get(identifier)
    if compiled is None:
        compiled = re.compile(r"\b" + re.escape(identifier) + r"\b")
        _SYMBOL_RE_CACHE[identifier] = compiled
    root = os.path.abspath(root)
    memory = os.path.join(root, ".claude", "project-memory")
    seen_bytes = 0
    seen_files = 0
    exhausted = False
    SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "dist", "build", ".venv", "venv"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirpath = os.path.abspath(dirpath)
        rel = os.path.relpath(dirpath, root)
        rel = "" if rel == "." else rel
        dirnames[:] = [
            d
            for d in dirnames
            if d not in SKIP_DIRS
            and not d.startswith(".")
            and d != "project-memory"
        ]
        for name in filenames:
            full = os.path.join(dirpath, name)
            if full.startswith(memory + os.sep):
                continue
            # Never follow a symlink out of the root and never block on a
            # FIFO/socket: lstat first, and require an actual regular file.
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            if seen_files >= max_files or seen_bytes >= max_bytes:
                exhausted = True
                break
            if st.st_size > 256_000:
                continue  # skip big/binary blobs
            seen_files += 1
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as fh:
                    chunk = fh.read(65536)
            except OSError:
                continue
            seen_bytes += len(chunk)
            if compiled.search(chunk):
                return True
        if exhausted:
            break
    if exhausted:
        return None
    return False


def evaluate_rule(root, rule, now=None):
    """Return ``(status, reason)``: done | stale | ok."""
    if until_satisfied(root, rule, now=now):
        return ("done", "until satisfied: %s" % rule.until)
    if rule.refs:
        for ref in rule.refs:
            try:
                path = safe_subpath(root, ref)
            except ValueError:
                continue
            if not os.path.exists(path):
                return ("stale", "referenced file missing: %s" % ref)
    if rule.symbols:
        for sym in rule.symbols:
            # Tri-state: a budget-exhausted (None) scan is NOT evidence the
            # symbol is gone, so it must not retire the rule (correctness-2-2).
            if symbol_mentioned(root, sym) is False:
                return ("stale", "symbol no longer mentioned: %s" % sym)
    return ("ok", "")


def update_statuses(root, rules, now=None, *, skip_ids=None):
    """Apply staleness to active rules and persist; return ``[(id, status)]``.

    Called at ``Stop`` (Step 8). Returns the list of rules whose status
    changed, so callers can offer replacement/removal proposals.

    ``skip_ids`` (a set of rule ids) skips staleness evaluation for those
    rules — the one-Review grace for rules created in the same Stop (finding
    #2) — but NEVER removes them from ``rules``: this function persists the
    exact list it is given (its internal ``save_rules`` would silently delete
    a filtered-out rule). Pass the full list and the ids to skip.
    """
    from .rules import save_rules

    changed = []
    for rule in rules:
        if skip_ids and rule.id in skip_ids:
            continue
        if rule.status != "active":
            continue
        status, _reason = evaluate_rule(root, rule, now=now)
        if status != "ok" and rule.status != status:
            rule.status = status
            changed.append((rule.id, status))
    if changed:
        save_rules(root, rules)
    return changed
