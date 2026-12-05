"""Review/Stop logic (D4, D6, D8): distill, dedup, propose, curate.

``run_review`` is the Stop side effect. It captures agent decisions, distills
raw decisions/failures into candidate rules, imports native CLAUDE.md rules,
dedups/merges, applies staleness, writes proposals and the memory index, and
returns a short factual reminder at most once per session. The plugin never
writes CLAUDE.md / .claude/rules/* — only ``.claude/project-memory/``.
"""
import hashlib
import os
import re

from . import capture, proposals, rules, staleness, storage, violations
from .capture import utc_now
from .redact import redact, truncate
from .rules import (
    NSIT_END,
    NSIT_START,
    Rule,
    load_rules,
    normalize_text,
    render_index,
    save_rules,
)
from .storage import read_meta

CLAUDE_MD = "CLAUDE.md"

_NATIVE_VERBS = (
    r"always|never|do\s+not|don'?t|always\s+use|use|keep|run|prefer|avoid|"
    r"ensure|make\s+sure|remember|before|after"
)
_RULE_LIKE_RE = re.compile(
    r"^[-*]?\s*((?:%s)\b)[^\n]{12,}$" % _NATIVE_VERBS, re.IGNORECASE
)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

# Explicit never/do-not + editing verbs -> forbid Write/Edit.
_NEVER_TOOLS_RE = re.compile(
    r"\b(?:never|do\s+not|don'?t|stop)\s+(?:edit|write|modify|overwrite|delete|remove|rename)\b",
    re.IGNORECASE,
)
_TOOL_TARGET_RE = re.compile(
    r"\b(?:edit|write|modify|overwrite|delete|remove)\s+([\w./\-]+(?:\.\w{1,8})?)",
    re.IGNORECASE,
)
# Explicit never/do-not + a command verb -> forbid that command substring.
_NEVER_CMD_RE = re.compile(
    r"\b(?:never|do\s+not|don'?t|stop)\s+"
    r"(run|execute|publish|install|deploy|commit|push|type)\b"
    r"([^\n.!?]{0,60})",
    re.IGNORECASE,
)

# Finding #4 gates: negated/idiomatic speech must never become a rule and
# never infer a deny classifier — only genuine imperatives and first-person
# intent (directives, "from now on always Z") promote and infer.
_NEVER_MIND_RE = re.compile(r"\bnever\s+mind\b", re.IGNORECASE)
# First-person-singular counterfactual ("I would never X", "I could not X",
# "I'd never X"). Contractions glue the modal to the subject with no
# whitespace, so the `'d`/`'ve` forms attach straight to "i" (finding M1).
_CONDITIONAL_NEVER_RE = re.compile(
    r"\bi(?:\s+(?:would|could|must)|\s*'(?:d|ve))\s+(?:never|not)\b",
    re.IGNORECASE,
)
# Any first-person negated/conditional declaration ("I never X", "we will not
# X", "I don't X", "I'd never X", "We must never X", "we've never X").
# Broader than _CONDITIONAL_NEVER_RE: it gates the deny classifier (stricter
# imperative match), while rule-worthiness uses only the idiom + counterfactual
# so a genuine "we decided to never X" native line stays importable. The modal
# may be a full word separated by whitespace OR an apostrophe contraction glued
# to the subject with no space — both are real speech (finding M1).
_NEGATED_STMT_RE = re.compile(
    r"\b(?:i|we)"
    r"(?:(?:\s+(?:would|will|should|could|must|do|does|did)\s+)"
    r"|\s*'(?:d|ll|ve)\s+|\s+)?"
    r"(?:never|not|don'?t)\b",
    re.IGNORECASE,
)

_STOPWORDS = {
    "the", "a", "an", "and", "or", "but", "to", "of", "for", "in", "on",
    "with", "you", "we", "i", "it", "is", "are", "be", "do", "not", "don't",
    "always", "never", "use", "from", "now", "this", "that", "make", "sure",
    "our", "your", "all", "any", "every", "before", "after", "run",
}
_MAX_SYMBOL_SCAN_FILES = 2000
_NATIVE_ENFORCE_THRESHOLD = 3


def one_line(text):
    """Collapse every whitespace run (incl. newlines/tabs) to one space, strip.

    Display-faithful — must NOT lowercase (unlike ``rules.normalize_text``):
    ``proposals.apply_proposal``'s exact per-line compare needs the case
    intact. Applied to already-redacted text (redaction is idempotent) so the
    redaction gate still holds on every persisted target_line/content (PR #4).
    """
    return re.sub(r"\s+", " ", text or "").strip()


def read_claude_md_cached(root, meta):
    """CLAUDE.md text, re-read each review; meta keeps only mtime+size+sha256.

    The full unredacted text is never persisted in meta.json (security-1-2):
    the meta['claude_md'] record is a digest of the last-seen file so a
    review can notice change, not a copy of user content.
    """
    path = os.path.join(root, CLAUDE_MD)
    try:
        stat = os.stat(path)
    except OSError:
        return "", (None, None, "")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return "", (stat.st_mtime, stat.st_size, "")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return text, (stat.st_mtime, stat.st_size, digest)


def _decisions_path(root):
    return os.path.join(root, ".claude", "project-memory", "raw", "decisions.jsonl")


def _failures_path(root):
    return os.path.join(root, ".claude", "project-memory", "raw", "failures.jsonl")


def decisions_since(root, last_review_ts):
    rows = storage.read_jsonl(_decisions_path(root))
    if not last_review_ts:
        return rows
    return [r for r in rows if (r.get("ts") or "") >= last_review_ts]


def capture_agent_decisions(root, session_id, prompt_id, last_assistant_message):
    """MEMORY: markers (durable) + possible-agreement candidates."""
    markers = capture.parse_memory_markers(last_assistant_message)
    for marker in markers:
        capture.append_decision(
            root,
            text=marker,
            actor="agent",
            session_id=session_id,
            prompt_id=prompt_id,
            reason=capture.reason_hint(marker),
            files=capture.extract_files(marker, root),
            candidate=False,
        )
    if not markers and capture.looks_like_possible_agreement(last_assistant_message):
        capture.append_decision(
            root,
            text=last_assistant_message,
            actor="agent",
            session_id=session_id,
            prompt_id=prompt_id,
            reason=capture.reason_hint(last_assistant_message),
            files=capture.extract_files(last_assistant_message, root),
            candidate=True,
        )
    return len(markers) + (0 if markers else 1 if capture.looks_like_possible_agreement(last_assistant_message) else 0)


def infer_classifier(text):
    """Deterministic forbid_tools/forbid_text inference from rule text."""
    # Finding #3: a deny classifier is inferred only from DIRECTIVE-shaped
    # text. A command-shaped question ("why do you never run npm publish?")
    # and a first-person counterfactual ("I would never ...") never emit a
    # forbid_text/forbid_tools. The keyword-bearing check below then covers
    # the idioms that survive as directives ("We should never deploy on
    # Fridays" is directive-shaped but its first-person negation must not
    # become a deny).
    if not capture.looks_like_directive(text):
        return ([], [])
    # Finding #4: a negated/idiomatic statement can never become a deny — "I
    # would never run npm publish" or "We should never deploy" is a
    # speaking-style declaration, not an imperative instruction. Only genuine
    # imperatives ("Never run npm publish") infer a classifier.
    if _NEVER_MIND_RE.search(text) or _NEGATED_STMT_RE.search(text):
        return ([], [])
    forbid_tools = []
    forbid_text = []
    if _NEVER_TOOLS_RE.search(text):
        forbid_tools = ["Edit", "Write"]
    m = _NEVER_CMD_RE.search(text)
    if m:
        phrase = m.group(2).strip().rstrip(".,;")
        words = phrase.split()
        if words:
            forbid_text = [" ".join(words[:4])]
    return (forbid_tools, forbid_text)


def _rule_worthy(row):
    text = row.get("text") or ""
    # Finding #4: never-mind idioms are not decisions at all — skip before any
    # classifier/files/keyword branch so they never become rules (an explicit
    # durable decision is captured separately). Genuine imperatives ("Never run
    # npm publish"), file-named rules ("never edit dist/out.js…") and
    # first-person *intent* ("From now on, always run the smoke test") are
    # untouched.
    if _NEVER_MIND_RE.search(text):
        return False
    # A first-person negated counterfactual ("I would never", "I'd never")
    # skips rule-worthiness only when it IS the main clause — the sentence
    # starts with it. "Never edit dist/out.js because I would never hand-edit
    # it" is a genuine imperative whose trailing justification is not the
    # counterfactual: the file-named directive must survive, with the deny
    # classifier dropped separately by infer_classifier's negated-statement
    # gate (review M1 / m2).
    if _CONDITIONAL_NEVER_RE.match(text.lstrip()):
        return False
    tools, cmds = infer_classifier(text)
    if row.get("files"):
        return True
    if tools or cmds:
        return True
    if row.get("actor") == "agent" and not row.get("candidate"):
        return True
    # Finding #3: the bare keywords fallback is gone — a durable user row
    # promotes only via the directive shape (imperative / first-person
    # directive / temporal opener), not by merely containing a keyword.
    return capture.looks_like_directive(text)


def candidate_from_decision(root, row):
    """One raw decision row -> a candidate rule dict, or None."""
    # PR #2: a candidate=True row is a possible-agreement reply stored only for
    # provenance (capture_agent_decisions). There is no confirmation flow that
    # ever flips or re-checks it, so it must never become a rule or proposal.
    # Confirmation arrives as a fresh candidate=False row (a later MEMORY:
    # marker or a captured user decision with the same text), which promotes
    # normally and is deduped by dedup_merge.
    if row.get("candidate"):
        return None
    if not _rule_worthy(row):
        return None
    text = row.get("text") or ""
    files = [f for f in (row.get("files") or []) if isinstance(f, str)]
    forbid_tools, forbid_text = infer_classifier(text)
    scope = "project"
    paths, refs = [], []
    if files:
        scope = "folder"
        paths = files
        refs = files
    elif forbid_tools:
        # An inferred editor/writer classifier (e.g. "never edit X") must never
        # deny project-wide on unrelated files (security-1-3). Scope it to the
        # file the text names when that is path-shaped (has a separator or an
        # extension); otherwise drop the classifier so the rule is remind-only.
        target_path = None
        m = _TOOL_TARGET_RE.search(text)
        if m:
            # Same token normalization as capture.extract_files: backslash ->
            # slash, strip trailing sentence punctuation and a leading "./",
            # so "never edit dist/out.js." scopes to "dist/out.js" (finding #3).
            tp = capture.clean_path_token(m.group(1))
            # A parent-relative ("../") target cannot be scoped in-root: treat
            # it like a missing target and drop the classifier (remind-only),
            # never a project-wide or mis-scoped deny (correctness-2-6).
            if not tp.startswith("../") and ".." not in tp.split("/"):
                if "/" in tp or "." in os.path.basename(tp):
                    target_path = tp
        if target_path:
            scope = "folder"
            paths = [target_path]
            refs = [target_path]
        else:
            forbid_tools = []
    cand = {
        "id": capture.new_id("r"),
        "text": one_line(text),
        "why": row.get("reason_hint") or "",
        "status": "active",
        "kind": "agreement",
        "source": ["capture"],
        "scope": scope,
        "paths": paths,
        "refs": refs,
        "prompt": [],
        "symbols": [],
        "until": "",
        "forbid_tools": forbid_tools,
        "forbid_text": forbid_text,
        "block_after": 3,
        "source_ids": [row.get("id", "")],
        "created": row.get("ts") or utc_now().isoformat(),
        "last_surfaced": "",
    }
    extracted = capture.extract_until(text, root=root)
    if extracted:
        cand["until"] = "%s:%s" % extracted
    return cand


def candidate_from_failures(root, rows):
    """Failure rows -> candidate learning rules for signatures seen >= 2 times."""
    grouped = {}
    order = []
    for row in rows:
        sig = row.get("signature")
        if not sig:
            continue
        if sig not in grouped:
            grouped[sig] = []
            order.append(sig)
        grouped[sig].append(row)
    out = []
    for sig in order:
        group = grouped[sig]
        if len(group) < 2:
            continue
        first = group[0]
        cmd = first.get("command") or ""
        err = first.get("error") or ""
        tool = first.get("tool_name") or ""
        # Re-redact/truncate at assembly (not just at capture): the stored
        # fields are already scrubbed, but the learning-rule body is rendered
        # fresh here, so a clean boundary guards against any later field drift
        # (correctness-2-5 / security-2-5).
        cand = {
            "id": capture.new_id("r"),
            "text": one_line("Before rerunning the failed %s command `%s`, "
                             "check the cause: %s" % (
                redact(truncate(str(tool), 40)),
                redact(truncate(cmd, 60)),
                redact(truncate(err, 200)),
            )),
            "why": "learned from repeated identical failures",
            "status": "active",
            "kind": "learning",
            "source": ["capture"],
            "scope": "project",
            "paths": [],
            "refs": [],
            "prompt": [],
            "symbols": [],
            "until": "",
            "forbid_tools": [],
            "forbid_text": [],
            "block_after": 3,
            "source_ids": [g.get("id", "") for g in group],
            "created": group[0].get("ts") or utc_now().isoformat(),
            "last_surfaced": "",
        }
        out.append(cand)
    return out


def looks_rule_like(line):
    t = line.strip()
    if not t or t.startswith(("#", "---", "```", "///")):
        return False
    if len(t) < 15:
        return False
    return bool(_RULE_LIKE_RE.match(t))


def native_rule_lines(claude_text):
    """Imperative rule-like lines in CLAUDE.md, skipping HTML comments."""
    text = _HTML_COMMENT_RE.sub("", claude_text or "")
    lines = []
    for line in text.splitlines():
        if looks_rule_like(line):
            cleaned = line.strip().lstrip("-*").strip()
            if cleaned:
                lines.append(cleaned)
    return lines


def import_native_rules(claude_text, existing):
    """Lines -> redacted candidate native rules, deduped against ``existing``."""
    seen = {normalize_text(r.text) for r in existing}
    out = []
    for line in native_rule_lines(claude_text):
        cleaned = redact(truncate(line, 400))
        norm = normalize_text(cleaned)
        if not cleaned or norm in seen:
            continue
        seen.add(norm)
        out.append(
            {
                "id": capture.new_id("r"),
                "text": cleaned,
                "why": "",
                "status": "active",
                "kind": "native",
                "source": ["native"],
                "scope": "project",
                "paths": [],
                "refs": [],
                "prompt": [],
                "symbols": [],
                "until": "",
                "forbid_tools": [],
                "forbid_text": [],
                "block_after": 3,
                "source_ids": [],
                "created": utc_now().isoformat(),
                "last_surfaced": "",
            }
        )
    return out


def _topic(text):
    words = (normalize_text(text) or "").split()
    return {w for w in words if w not in _STOPWORDS}


def _topics_conflict(a, b):
    ta, tb = _topic(a), _topic(b)
    if not ta or not tb:
        return False
    inter = ta & tb
    return len(inter) / max(1, min(len(ta), len(tb))) >= 0.5


def _managed_line_set(claude_text):
    out = []
    mb = proposals.managed_block(claude_text or "")
    if mb is None:
        return out
    _prefix, inner, _suffix = mb
    for line in inner.splitlines():
        line = line.strip()
        if line:
            out.append(normalize_text(line.lstrip("-*").strip()))
    return out


def _raw_line_for(claude_text, rule):
    """The exact CLAUDE.md line whose text matches ``rule`` (for replace_line)."""
    for line in (claude_text or "").splitlines():
        if normalize_text(line) == normalize_text(rule.text):
            return line.strip()
    return None


def dedup_merge(root, working, new_candidates, claude_text, review_count):
    """Fold captured/native candidates into ``working``; emit proposals.

    Returns ``(working, proposals)``. Dedup on identical normalized text;
    topic conflicts become ``replace`` proposals (into the managed block) or
    ``replace_line`` proposals targeting an exact native line; project rules
    get an ``add`` proposal; folder/task remind-only rules get an ``enforce``
    proposal.
    """
    proposals_out = []
    managed_norms = _managed_line_set(claude_text)

    def _conflict(existing_rule, cand_rule):
        return _topics_conflict(existing_rule.text, cand_rule.text)

    for cand in new_candidates:
        cand_rule = Rule(**cand)
        norm = normalize_text(cand_rule.text)
        # The identical-text merge is status-aware (review M1): a rule that an
        # accepted replace disabled must NOT absorb a verbatim re-assertion of
        # its text — that is the natural recovery act, and swallowing it would
        # leave the user with neither the old rule nor a proposal to restore
        # it. Only active rules are merge targets; a re-assertion of a disabled
        # rule falls through to a fresh append/add proposal.
        identical = [
            r for r in working
            if r.status == "active" and normalize_text(r.text) == norm
        ]
        if identical:
            target = identical[0]
            # Merge captured provenance/classifier onto an otherwise coverless
            # native line so a written rule can be enforced (D8 bridge).
            if "capture" in cand_rule.source and "capture" not in target.source:
                target.source.append("capture")
            if "native" in cand_rule.source and "native" not in target.source:
                target.source.append("native")
            if cand_rule.can_enforce() and not target.can_enforce():
                target.forbid_tools = cand_rule.forbid_tools
                target.forbid_text = cand_rule.forbid_text
                target.block_after = cand_rule.block_after
                # security-2-1: an enforceable captured rule is folder-scoped
                # (it carries the paths/refs it names). Copying only the
                # classifier onto a project-scoped native twin would turn a
                # file-scoped "never edit X" into a project-wide deny on
                # unrelated paths. Carry the candidate's scope/paths/refs too,
                # so a merged enforceable rule denies only in the folder it
                # was captured about. A captured project-scoped classifier
                # (e.g. forbid_text from "never run npm publish") stays as-is.
                if cand_rule.scope == "folder" and cand_rule.paths:
                    target.scope = cand_rule.scope
                    target.paths = list(cand_rule.paths)
                    target.refs = list(cand_rule.refs)
            continue

        if norm in managed_norms:
            continue  # already accepted into the managed block

        conflict = None
        if cand_rule.kind != "learning":
            # Learning candidates (from repeated failures) never enter the
            # conflict branch: they can neither replace nor disable a user
            # rule (finding #1). They flow to the normal append path below.
            conflict = next(
                (r for r in working
                 if r.status == "active" and r.scope == "project" and _conflict(r, cand_rule)),
                None,
            )
        if conflict is not None:
            # Drafting a replace/replace_line for a conflicted rule does NOT
            # disable it here (finding #1). There is no Python accept hook —
            # the memory skill applies the diff and marks the proposal
            # ``state: "applied"`` — so the superseded rule is only disabled
            # at the next Stop by reconcile_applied_replacements when that
            # proposal is actually accepted. A pending/declined/expired
            # replace leaves both rules active: the candidate is the captured
            # decision (noise, not data loss) and the user's rule survives.
            if "native" in conflict.source:
                raw = _raw_line_for(claude_text, conflict)
                proposals_out.append(
                    proposals.new_proposal(
                        target=CLAUDE_MD,
                        kind="replace_line",
                        section="outside block",
                        target_line=one_line(redact(raw or conflict.text)),
                        content="- %s\n" % one_line(cand_rule.text),
                        replace_id=conflict.id,
                        review_count=review_count,
                    )
                )
            else:
                proposals_out.append(
                    proposals.new_proposal(
                        target=CLAUDE_MD,
                        kind="replace",
                        section="managed block",
                        target_line=one_line(redact("- %s" % conflict.text)),
                        content="- %s\n" % one_line(cand_rule.text),
                        replace_id=conflict.id,
                        review_count=review_count,
                    )
                )
            working.append(cand_rule)
            continue

        working.append(cand_rule)
        if cand_rule.scope == "project":
            proposals_out.append(
                proposals.new_proposal(
                    target=CLAUDE_MD,
                    kind="add",
                    section="managed block",
                    content="- %s\n" % one_line(cand_rule.text),
                    review_count=review_count,
                )
            )
        elif not cand_rule.can_enforce():
            proposals_out.append(
                proposals.new_proposal(
                    target="rules.json",
                    kind="enforce",
                    section="new",
                    content="Add block enforcement (a classifier + block_after) "
                            "for the folder/task rule '%s'." % cand_rule.text,
                    replace_id=cand_rule.id,
                    review_count=review_count,
                )
            )
    return working, proposals_out


def enforcement_proposals(root, meta, working, review_count):
    """Propose enforcing native rules that keep being loaded.

    The InstructionsLoaded telemetry is keyed by instruction file path; v1
    imports native rules only from CLAUDE.md, so a high counter on a
    CLAUDE.md-style path proposes enforcement for every non-enforceable native
    rule (the apply decision stays with the user).
    """
    counters = meta.get("rule_loaded") or {}
    hot_paths = [
        os.path.normpath(p)
        for p, count in counters.items()
        if count >= _NATIVE_ENFORCE_THRESHOLD
    ]
    if not hot_paths:
        return []
    relevant = {"CLAUDE.md", "CLAUDE.local.md"}
    if not any(os.path.basename(p) in relevant for p in hot_paths):
        return []
    # PR review minor-3: offer an enforce proposal once per rule while one is
    # pending/shown, mirroring the live_removes dedup in run_review. An expired
    # (>= 2 sessions) enforce is re-offerable via expire_proposals.
    live_enforce = {
        p.get("replace_id")
        for p in proposals.read_proposals(root)
        if p.get("kind") == "enforce" and p.get("state") in ("pending", "shown")
    }
    out = []
    for r in working:
        if r.status != "active" or r.prompt or "native" not in r.source or r.can_enforce():
            # Task-scoped rules are remind-only by design (UserPromptSubmit has
            # no deny concept; PreToolUse never considers them): never offer
            # enforcement for one (correctness-1-4). Non-active rules (disabled
            # by an applied replace, or done/stale) are never offered either —
            # enforcement is a question about an active, enforceable rule
            # (review m4).
            continue
        if r.id in live_enforce:
            continue
        out.append(
            proposals.new_proposal(
                target="rules.json",
                kind="enforce",
                section="existing",
                content="Rule '%s' keeps being loaded; add enforcement "
                        "(block_after + classifier) when you accept." % r.id,
                replace_id=r.id,
                review_count=review_count,
            )
        )
    return out


def _retire_proposals(root, changes, working, review_count):
    out = []
    by_id = {r.id: r for r in working}
    for rid, status in changes:
        violations.reset_rule(root, rid)
        rule = by_id.get(rid)
        target_line = one_line("- %s" % redact(rule.text)) if rule else ""
        out.append(
            proposals.new_proposal(
                target=CLAUDE_MD,
                kind="remove",
                section="managed block",
                target_line=target_line,
                content="",
                replace_id=rid,
                review_count=review_count,
            )
        )
    return out


def reconcile_applied_replacements(root, working):
    """Disable rules superseded by an accepted replace/replace_line proposal.

    There is no Python accept hook: the memory skill has the model apply the
    proposal diff to CLAUDE.md and mark it ``state: "applied"`` in
    proposals.json. The earliest deterministic point the plugin can observe an
    applied replace is the next Stop, so this runs right after ``load_rules``
    and flips the rule named by ``replace_id`` — but only for
    ``replace``/``replace_line`` proposals whose state is ``applied`` — to
    ``disabled`` (finding #1). Idempotent: an already-disabled or missing rule
    is a no-op, and a second review over the same applied proposal finds the
    rule already disabled. ``add``/``remove``/``enforce`` proposals are never
    touched, so an applied add/enforce cannot disable anything. Mutates
    ``working`` in place; persistence happens in ``run_review``.
    """
    by_id = {r.id: r for r in working}
    for p in proposals.read_proposals(root):
        if p.get("kind") not in ("replace", "replace_line"):
            continue
        if p.get("state") != "applied":
            continue
        rid = p.get("replace_id")
        if not rid:
            continue
        rule = by_id.get(rid)
        if rule is not None:
            rule.status = "disabled"


def run_review(root, session_id="", prompt_id="", last_assistant_message="",
               now=None, stop_hook_active=False):
    """The Stop side effect; returns ``{"additional_context": str|None}``."""
    if stop_hook_active:
        return {"additional_context": None}

    # Serialize the whole read-distill-write under one lock. Two concurrent
    # Stop reviews sharing .claude/project-memory/ (plan D1: in-project,
    # shared by worktrees) must not both read the same raw window and rules
    # set and then write: the later writer could drop the earlier one's
    # freshly-committed rules and duplicate distillation (correctness-2-1).
    # Holding review_lock across the entire review means the second review
    # re-reads last_review_ts/rules/raw *after* the first has persisted, so it
    # sees an already-advanced last_review_ts and already-deduped rules and
    # distills only genuinely new raw rows. update_meta nests safely inside:
    # nothing acquires this lock while holding the separate .meta.lock.
    with storage.review_lock(root):
        meta = read_meta(root)
        review_count = int(meta.get("review_count") or 0) + 1
        last_review_ts = meta.get("last_review_ts") or ""
        # Capture the review cutoff BEFORE any raw-log read or capture
        # (PR review minor-1): a decision appended mid-review by a non-locked
        # writer (e.g. the UserPromptSubmit append) has ts >= cutoff, so it is
        # distilled by the NEXT review instead of falling between the read and
        # an end-of-review stamp and being lost forever.
        cutoff = now if now is not None else utc_now().timestamp()
        claude_text, cache = read_claude_md_cached(root, meta)

        capture_agent_decisions(root, session_id, prompt_id, last_assistant_message)

        working = load_rules(root)

        # Accept-path reconciliation (finding #1): a rule superseded by an
        # applied replace/replace_line proposal is disabled now. pre_ids is
        # captured BEFORE this (reconcile only flips status, never ids) so
        # captured_ids in the staleness pass below stays the set of rules
        # created this Stop.
        pre_ids = {r.id for r in working}
        reconcile_applied_replacements(root, working)

        # Newly captured native lines (redacted) imported as active project rules.
        for native in import_native_rules(claude_text, working):
            working.append(Rule(**native))

        # Decide + failure captures -> distilled candidates. Failures are
        # scanned CUMULATIVELY across the whole (bounded) log, not per
        # Stop-window: rows are never consumed, so the ≥2 same-signature gate
        # (candidate_from_failures) can be reached across turns/sessions (PR
        # #3). session_end caps raw/failures.jsonl, so the scan stays bounded.
        new_candidates = []
        for row in decisions_since(root, last_review_ts):
            cand = candidate_from_decision(root, row)
            if cand:
                new_candidates.append(cand)
        new_candidates.extend(
            candidate_from_failures(root, storage.read_jsonl(_failures_path(root)))
        )

        working, proposals_out = dedup_merge(root, working, new_candidates, claude_text, review_count)

        # Staleness: retire done/stale rules and propose their removal. Rules
        # created this Stop (captured decisions, imported natives, dedup-merged
        # candidates) get a one-Review grace: they are never assessed for
        # refs/symbols staleness in the Stop that created them — a "never edit
        # src/new/x.js" naming a not-yet-created file would otherwise retire in
        # the same Stop it appeared (finding #2). The full working list is
        # still handed to update_statuses (it persists exactly that list);
        # skip_ids only skips the evaluation of this Stop's new rules.
        captured_ids = {r.id for r in working if r.id not in pre_ids}
        changes = staleness.update_statuses(root, working, now=cutoff, skip_ids=captured_ids)
        retire_props = _retire_proposals(root, changes, working, review_count)
        proposals_out.extend(retire_props)
        newly_offered_removes = {p.get("replace_id") for p in retire_props}

        # Enforcement proposals for repeatedly-loaded native rules. Re-read the
        # meta under the already-held review_lock so the rule_loaded counters
        # it gates on are current (a concurrently-bumped counter is not lost;
        # PR review minor-2).
        proposals_out.extend(enforcement_proposals(root, read_meta(root), working, review_count))

        # Persist the working rule set (new imports/candidates + retirement).
        save_rules(root, working)

        # Expire stale proposals in place first, THEN re-offer removal for rules
        # that are already done/stale but whose line is still in the managed
        # block (correctness-1-6). Reading the persisted set after expiry means
        # a live remove suppresses the re-offer while an expired one is
        # re-created, so a lingering line can never go silently unproposed.
        # ``retire_props`` from this review are skipped via
        # ``newly_offered_removes`` (they are not persisted when this loop
        # reads the file).
        proposals.expire_proposals(root, review_count)
        live_removes = {
            p.get("replace_id")
            for p in proposals.read_proposals(root)
            if p.get("kind") == "remove" and p.get("state") in ("pending", "shown")
        }
        managed_norms = _managed_line_set(claude_text)
        for r in working:
            if r.status not in ("done", "stale"):
                continue
            if r.id in newly_offered_removes or r.id in live_removes:
                continue
            if normalize_text(r.text) in managed_norms:
                proposals_out.append(
                    proposals.new_proposal(
                        target=CLAUDE_MD,
                        kind="remove",
                        section="managed block",
                        target_line=one_line(redact("- %s" % r.text)),
                        content="",
                        replace_id=r.id,
                        review_count=review_count,
                    )
                )

        pending_proposals = proposals.read_proposals(root)
        for p in proposals_out:
            pending_proposals.append(p)
        proposals.save_proposals(root, pending_proposals)

        # Curate the index under caps and persist state. The final meta write
        # is a locked merge (update_meta): it sets only this review's fields on
        # the CURRENT meta, preserving any field a concurrent hook wrote since
        # the start-of-review snapshot (PR review minor-2).
        memory_md = render_index(working, claude_md_text=claude_text, max_lines=200, max_chars=10000)
        write_memory(root, memory_md)

        def _persist_state(meta):
            meta["last_review_ts"] = _ts_iso(cutoff)
            meta["review_count"] = review_count
            meta["claude_md"] = {"mtime": cache[0], "size": cache[1], "sha256": cache[2]}

        storage.update_meta(root, _persist_state)

        fresh_pending = [p for p in proposals_out if p.get("state") == "pending"]
        additional = None
        if fresh_pending:
            def _mark_pending(meta):
                nonlocal additional
                shown = meta.setdefault("proposals_shown", {})
                if not shown.get(session_id):
                    shown[session_id] = True
                    additional = (
                        "%d pending memory proposals — review with the "
                        "never-say-it-twice:memory skill" % len(fresh_pending)
                    )

            # Locked read-modify-write so a concurrent Stop cannot double-remind
            # (correctness-1-11 / fit-1-12).
            storage.update_meta(root, _mark_pending)
    return {"additional_context": additional}


def write_memory(root, text):
    """Atomically write the rendered memory.md."""
    path = os.path.join(root, ".claude", "project-memory", "memory.md")
    _write_memory_text(path, text)


def _write_memory_text(path, text):
    import tempfile

    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".md")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _ts_iso(now):
    import datetime

    return datetime.datetime.fromtimestamp(now, datetime.timezone.utc).isoformat()
