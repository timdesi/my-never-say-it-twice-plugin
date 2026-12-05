"""Proposal store and managed-block diff builders (D8, I-8).

Every CLAUDE.md / .claude/rules/*.md change the plugin could apply is a
proposal the user accepts; the plugin itself never edits those files.
``apply_proposal`` is the *spec* of what the accept path does (tests pin it,
the memory skill tells Claude to do exactly that) but the plugin never runs it
on its own.
"""
import os

from .capture import new_id, utc_now
from .paths import memory_dir
from .redact import redact
from .rules import NSIT_END, NSIT_START, normalize_text
from .storage import read_json, review_lock, write_json_atomic


def proposals_path(root):
    return os.path.join(memory_dir(root), "state", "proposals.json")


def read_proposals(root):
    data = read_json(proposals_path(root), default=[])
    return data if isinstance(data, list) else []


def save_proposals(root, proposals):
    # Every proposals.json WRITE is under review_lock (PR review minor-finding
    # C): run_review rewrites the whole file under this lock, so a concurrent
    # mark/append/expire must serialize against it or its read-modify-write
    # would be clobbered by a stale-snapshot rewrite. read_proposals stays
    # unlocked (atomic replace means a consistent snapshot either way).
    with review_lock(root):
        write_json_atomic(proposals_path(root), proposals)


def new_proposal(*, target, kind, section="", target_line="", content="",
                 replace_id="", review_count=0, state="pending"):
    return {
        "id": new_id("p"),
        "ts": utc_now().isoformat(),
        "target": target,
        "kind": kind,
        "section": section,
        "target_line": target_line,
        "content": content,
        "replace_id": replace_id,
        "state": state,
        "created": utc_now().isoformat(),
        "expires_after_sessions": 2,
        "created_review": review_count,
    }


def append_proposal(root, proposal):
    # The read-mutate-save is one atomic critical section under review_lock
    # (which re-enters on the nested save_proposals call).
    with review_lock(root):
        items = read_proposals(root)
        items.append(proposal)
        save_proposals(root, items)


def mark_proposal(root, proposal_id, state):
    with review_lock(root):
        items = read_proposals(root)
        for p in items:
            if p.get("id") == proposal_id:
                p["state"] = state
        save_proposals(root, items)


def expire_proposals(root, review_count):
    """Mark pending/shown proposals expired after ``expires_after_sessions``."""
    with review_lock(root):
        items = read_proposals(root)
        changed = False
        for p in items:
            if p.get("state") in ("pending", "shown"):
                created_at = p.get("created_review", review_count)
                budget = int(p.get("expires_after_sessions", 2))
                if review_count - created_at >= budget:
                    p["state"] = "expired"
                    changed = True
        if changed:
            save_proposals(root, items)


def managed_block(content):
    """Split content at the nsit markers.

    Returns ``(prefix, inner, suffix)`` where ``prefix`` ends with the start
    marker and ``suffix`` begins with the end marker, or None when the markers
    are absent.
    """
    si = content.find(NSIT_START)
    if si < 0:
        return None
    ei = content.find(NSIT_END, si)
    if ei < 0:
        return None
    prefix = content[: si + len(NSIT_START)]
    inner = content[si + len(NSIT_START): ei]
    suffix = content[ei:]
    return (prefix, inner, suffix)


def _replace_line_matches(line, target_line, target_norm):
    """True when a file line's content corresponds to the stored ``target_line``.

    ``target_line`` is stored redacted (security-1-4); at apply time the exact
    line is re-derived by comparing both sides *after* redaction, so a clean
    line matches its own redacted form and a secret-bearing line still matches
    the ``[redacted]`` form without ever persisting the secret.
    """
    text = line.rstrip("\n")
    if text == target_line:
        return True
    return normalize_text(redact(text)) == target_norm


def apply_proposal(target_content, proposal):
    """Render the file content after the proposal's diff is accepted.

    Used by tests to pin that ``add``/``replace`` stay inside the managed
    block and ``replace_line`` replaces exactly one matched line. A
    ``replace_line`` whose target matches more than one line raises
    ValueError — the documented stop-and-ask contract (correctness-1-7).
    """
    kind = proposal.get("kind")
    content = (proposal.get("content") or "")
    if kind == "replace_line":
        target_line = (proposal.get("target_line") or "").rstrip("\n")
        target_norm = normalize_text(target_line)
        lines = target_content.splitlines(keepends=True)
        match_idx = [
            i for i, line in enumerate(lines)
            if _replace_line_matches(line, target_line, target_norm)
        ]
        if len(match_idx) > 1:
            raise ValueError("replace_line target occurs more than once; stop and ask")
        if len(match_idx) == 0:
            return target_content  # already gone / nothing to replace
        i = match_idx[0]
        replaced = lines[:i] + [content] + lines[i + 1:]
        return "".join(replaced)
    if kind in ("add", "replace"):
        mb = managed_block(target_content)
        if mb is None:
            return target_content
        prefix, inner, suffix = mb
        if kind == "replace" and proposal.get("target_line"):
            old = (proposal.get("target_line") or "").rstrip("\n")
            inner_lines = inner.splitlines(keepends=True)
            inner_lines = [
                ln for ln in inner_lines if ln.rstrip("\n") != old
            ]
            new_inner = "".join(inner_lines)
        elif kind == "replace":
            # Replace the line belonging to replace_id's rule? The rule text is
            # not available here; caller passes target_line for the old line.
            return target_content
        else:
            new_inner = inner
        if not new_inner.endswith("\n"):
            new_inner += "\n"
        block = prefix + new_inner + (content if content.endswith("\n") else content + "\n")
        return block + suffix
    if kind == "remove":
        # Delete the superseded rule's line from the managed block
        # (correctness-1-6). Exactly the target_line, never whole-file edits.
        target_line = (proposal.get("target_line") or "").rstrip("\n")
        mb = managed_block(target_content)
        if mb is None:
            return target_content
        prefix, inner, suffix = mb
        inner_lines = [
            ln for ln in inner.splitlines(keepends=True)
            if ln.rstrip("\n") != target_line
        ]
        return prefix + "".join(inner_lines) + suffix
    # enforce is not a file-text diff.
    return target_content
