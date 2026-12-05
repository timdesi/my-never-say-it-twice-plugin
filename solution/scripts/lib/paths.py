"""Project/memory path resolution and the subpath trust boundary.

Everything the plugin writes lives under the *target project*'s
``.claude/project-memory/`` (D1). These helpers resolve that location and
guard every rule/ref/glob that resolves against the project root.
"""
import os


def project_root(env=None):
    """Return the project root: ``CLAUDE_PROJECT_DIR`` if set, else CWD."""
    env = os.environ if env is None else env
    root = env.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    return os.path.abspath(root)


def memory_dir(root):
    """The durable memory directory for a project root."""
    return os.path.join(root, ".claude", "project-memory")


def _is_escape(rel):
    """True when ``rel`` could take a path outside the project root."""
    if not isinstance(rel, str) or rel == "":
        return True
    norm = os.path.normpath(rel)
    if os.path.isabs(norm):
        return True
    return norm == ".." or norm.startswith(".." + os.sep)


def safe_subpath(root, rel):
    """Join ``rel`` under ``root``, rejecting ``..``/absolute/symlink escapes.

    Trust boundary: rules, refs, globs and until-targets resolve only under
    the project root. ``..``/absolute forms raise ValueError here and,
    additionally, a planted symlink under the root that resolves outside it
    is rejected by comparing ``realpath`` ancestors (security-1-9). The
    returned path is the lexical join (callers read/write via the OS's own
    symlink resolution), but nothing outside the root can be reached.
    """
    if _is_escape(rel):
        raise ValueError("path escapes project root: %r" % (rel,))
    joined = os.path.join(root, os.path.normpath(rel))
    real_root = os.path.realpath(root)
    real_joined = os.path.realpath(joined)
    if real_joined != real_root and not real_joined.startswith(real_root + os.sep):
        raise ValueError("path escapes project root via symlink: %r" % (rel,))
    return joined


def rel_to_root(root, abs_path):
    """Return ``abs_path`` as a repo-relative path, or None when outside root."""
    try:
        rel = os.path.relpath(os.path.normpath(os.path.abspath(abs_path)), root)
    except ValueError:
        return None
    if rel == ".":
        return ""
    if rel == ".." or rel.startswith(".." + os.sep):
        return None
    return rel


def confine_to_root(root, abs_path):
    """Resolve ``abs_path`` to a real path that stays inside ``root``.

    Use the same realpath-ancestor idiom as :func:`safe_subpath`: return the
    realpath when it equals ``root`` or lies under it, else return the realpath
    of ``root`` (fail-open: a hostile/out-of-root cwd is ignored, never a deny
    trigger — PR #5).
    """
    rroot = os.path.realpath(root)
    try:
        s = str(abs_path)
    except (TypeError, ValueError):
        return rroot
    if not s:
        return rroot
    real = os.path.realpath(s)
    if real == rroot or real.startswith(rroot + os.sep):
        return real
    return rroot
