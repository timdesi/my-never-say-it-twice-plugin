"""Violation counters and the pinned blocking threshold (D7, job 6).

Exactly one counter per rule (keyed by ``rule_id``; the last violating tool is
kept only for the reminder text), so any violating action increments and the
``(block_after + 1)``-th one denies even when violating tools alternate. The
increment is a locked read-modify-write so concurrent tool calls never lose a
count. A non-violating call returns ``"none"`` without touching the counter.
"""
import datetime
import fcntl
import os

from .paths import memory_dir
from .storage import read_json, write_json_atomic

DEFAULT_BLOCK_AFTER = 3


def _violations_path(root):
    return os.path.join(memory_dir(root), "state", "violations.json")


def _lock_path(root):
    return os.path.join(memory_dir(root), "state", ".violations.lock")


def read_violations(root):
    data = read_json(_violations_path(root), default={})
    return data if isinstance(data, dict) else {}


def save_violations(root, data):
    write_json_atomic(_violations_path(root), data)


def _locked(root, fn):
    os.makedirs(os.path.dirname(_lock_path(root)), exist_ok=True)
    with open(_lock_path(root), "a") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            return fn()
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def check(root, rule, violates, tool="", now=None):
    """Evaluate one violating/non-violating action for ``rule``.

    Returns ``("none"|"remind"|"block", count)``. ``violates=False`` never
    touches the counter; ``violates=True`` increments under lock and returns
    ``"remind"`` while ``count <= block_after`` and ``"block"`` once
    ``count > block_after`` (pinned contract).
    """
    key = rule.id
    if not violates:
        current = read_violations(root).get(key, {}).get("count", 0)
        return ("none", current)

    def _increment():
        data = read_violations(root)
        entry = data.get(key, {})
        count = entry.get("count", 0) + 1
        threshold = int(rule.block_after if rule.block_after not in (None, 0) else DEFAULT_BLOCK_AFTER)
        mode = "block" if count > threshold else "remind"
        data[key] = {
            "count": count,
            "last_ts": _iso(now),
            "last_violating_tool": tool or entry.get("last_violating_tool", ""),
            "mode": mode,
        }
        save_violations(root, data)
        return (mode, count)

    mode, count = _locked(root, _increment)
    return (mode, count)


def reset_rule(root, rule_id):
    """Drop the counter when a rule turns done/stale (retirement)."""
    def _reset():
        data = read_violations(root)
        if rule_id in data:
            del data[rule_id]
            save_violations(root, data)

    _locked(root, _reset)


def expire_old(root, reset_days=7, now=None):
    """Reset counters idle for more than ``reset_days``."""
    cutoff = _iso(now) if now is not None else None

    def _expire():
        # Compare on wall-clock; injected ``now`` drives tests deterministically.
        data = read_violations(root)
        changed = False
        for key in list(data):
            last = data[key].get("last_ts", "")
            if _older_than_days(last, reset_days, now):
                del data[key]
                changed = True
        if changed:
            save_violations(root, data)

    _locked(root, _expire)


def _older_than_days(ts, days, now):
    """True when ``ts`` is more than ``days`` before the reference time.

    Both sides are compared as aware datetimes in UTC so a stored aware
    ISO-8601 timestamp can never raise the aware-minus-naive TypeError
    (fit-1-1); naive stored timestamps are treated as UTC.
    """
    if not ts:
        return False
    try:
        parsed = datetime.datetime.fromisoformat(ts)
        if now is not None:
            ref = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc)
        else:
            ref = datetime.datetime.now(datetime.timezone.utc)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=datetime.timezone.utc)
        return (ref - parsed).total_seconds() > days * 86400
    except (ValueError, TypeError):
        return False


def _iso(now):
    if now is None:
        return datetime.datetime.now(datetime.timezone.utc).isoformat()
    return (
        datetime.datetime.fromtimestamp(now, datetime.timezone.utc).astimezone().isoformat()
    )
