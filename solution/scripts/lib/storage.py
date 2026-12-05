"""Atomic JSON, locked JSONL append, and cap enforcement (I-3, I-7).

All durable state is written with temp+``os.replace`` (a crash leaves the
previous file intact) and all append-only logs use ``O_APPEND`` + a file
lock so concurrent hooks never corrupt a line (Races on the violation
counter / parallel tool calls).
"""
import fcntl
import json
import os
import tempfile

from .paths import memory_dir


def read_json(path, default=None):
    """Read a JSON document; return ``default`` when missing/broken."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, OSError, ValueError):
        return default


def write_json_atomic(path, data):
    """Atomically replace ``path`` with JSON of ``data`` (temp + replace)."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def append_jsonl(path, record):
    """Append one JSON object as a line, serialized across writers."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.seek(0, os.SEEK_END)
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def read_jsonl(path):
    """Read a JSONL file as a list of objects (missing file -> [])."""
    out = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except FileNotFoundError:
        return []
    return out


def enforce_caps(path, max_lines=None, max_bytes=None):
    """Truncate a JSONL file by dropping the OLDEST rows until within caps.

    Rewrites under the same ``flock`` the appenders use, so a concurrent
    ``append_jsonl`` cannot be dropped by the rewrite or race it
    (fit-1-3). Mutates the file only when a cap is exceeded; returns the
    number of lines dropped.
    """
    try:
        fh = open(path, "r+", encoding="utf-8")
    except FileNotFoundError:
        return 0
    with fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            lines = fh.readlines()
            total = sum(len(line.encode("utf-8")) for line in lines)
            dropped = 0
            while (
                (max_lines is not None and len(lines) > max_lines)
                or (max_bytes is not None and total > max_bytes)
            ) and lines:
                victim = lines.pop(0)
                total -= len(victim.encode("utf-8"))
                dropped += 1
            if dropped:
                fh.seek(0)
                fh.truncate()
                fh.writelines(lines)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return dropped


# --- shared state/meta access (state/meta.json: last_review_ts, markers) ---

def meta_path(root):
    return os.path.join(memory_dir(root), "state", "meta.json")


def read_meta(root):
    return read_json(meta_path(root), default={})


def write_meta(root, meta):
    write_json_atomic(meta_path(root), meta)


def _meta_lock_path(root):
    return os.path.join(memory_dir(root), "state", ".meta.lock")


def update_meta(root, fn):
    """Read-modify-write ``meta.json`` atomically under a file lock.

    Two concurrent hooks (for example two Stop reviews in shared worktrees)
    must not both read the same ``proposals_shown`` state and both win the
    once-per-session reminder (correctness-1-11 / fit-1-12); ``fn`` runs with
    the latest meta and every write it makes is persisted before the lock
    releases.
    """
    lock_path = _meta_lock_path(root)
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    with open(lock_path, "a") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            meta = read_meta(root)
            fn(meta)
            write_meta(root, meta)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def review_lock(root):
    """Serialize one review's write section across concurrent hooks.

    Returns a context manager. Two sessions sharing ``.claude/project-memory/``
    (plan D1: in-project, shared by worktrees) can Stop near-simultaneously;
    without a lock the later review could overwrite the earlier one's
    freshly-pending proposals and regress ``last_review_ts`` (fit-1-12). The
    lock is held only around the ``proposals.json``/``meta.json`` read-modify-
    writes so the window stays as small as the guarantee needs; ``update_meta``
    (which takes the separate ``.meta.lock``) may nest inside it safely because
    nothing acquires those locks in the reverse order.
    """
    lock_path = os.path.join(memory_dir(root), "state", ".review.lock")
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)

    class _ReviewLock:
        def __enter__(self):
            self._file = open(lock_path, "a")
            fcntl.flock(self._file.fileno(), fcntl.LOCK_EX)
            return self

        def __exit__(self, exc_type, exc, tb):
            fcntl.flock(self._file.fileno(), fcntl.LOCK_UN)
            self._file.close()
            return False

    return _ReviewLock()
