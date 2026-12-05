# Durable project memory for Claude Code

**Never say it twice** is a Claude Code plugin that gives a project a memory of its own. It remembers what you agreed and why, knows when a rule stops applying, applies each rule only where it belongs, learns from failures, keeps the instruction files clean, and eventually blocks an action instead of repeating a reminder when a written rule keeps being broken.

It runs entirely on your machine, in plain deterministic Python. It makes no network calls.

## The problem

Every Claude Code session starts from zero. You agree something in passing, explain why a habit exists, say "leave that page alone until the redesign is merged", and the next session knows none of it. Pasting every remark into `CLAUDE.md` doesn't fix it: one-day remarks become permanent orders, lines go stale when the code moves, and a rule sits in a file Claude never opens at the moment it matters.

This plugin learns a project while you work, notices when something stops being true, and brings back the right thing at the moment it matters — capturing decisions with their reason and provenance, retiring rules when their condition is met or the code they referenced has moved, scoping each rule to the folder, task or moment it is meant for, distilling repeated failures into rules, replacing stale lines instead of stacking new ones, and turning rules that keep being broken into actual blocks.

## The six jobs, and how this plugin does them

| Job | Mechanism |
|---|---|
| 1. Remember what was agreed, and why | `UserPromptSubmit` pattern-capture and `Stop` capture of `MEMORY:` markers and possible agreements write `raw/decisions.jsonl` with the actor, timestamp and reason. A review step at `Stop` distills them into `rules.json` carrying a `why`. `SessionStart` surfaces the curated `memory.md` index each session. |
| 2. Know when a rule stops applying | Rules carry `until:` clauses (`file:…`, `symbol:…`, `date:YYYY-MM-DD` in UTC) and `refs`/`symbols`. When a referenced file is gone, a symbol has moved, or an `until` condition is met, `staleness.py` marks the rule `done`/`stale` at the next `Stop`, it stops surfacing everywhere, and a replacement proposal is offered. |
| 3. Apply a rule only where it belongs | Deterministic scoping: `paths` globs make a rule a **folder** rule, `prompt` keywords make it a **task** rule, both leave it **project**-wide. The session index carries only a title for scoped rules; the full text and reason surface only at the matching folder/task or via the `memory` skill. Every surface skips `done`/`stale`/`disabled` rules and rules whose `until:` is satisfied. |
| 4. Learn from what went wrong | `PostToolUseFailure` captures a redacted failure with a stable signature. When the same failure recurs (≥ 2 times), the review step distills one proposed "do X before Y" rule. |
| 5. Keep the instructions clean | `review.py` dedups on normalized text, replaces conflicting lines instead of appending, `replace_line` supersedes a stale native line, and `memory.md` is regenerated capped at 200 lines / 10 000 characters. Raw logs are rolled over and stale proposals expire. |
| 6. Stop a rule being broken again | A rule carrying a classifier (`forbid_tools`, `forbid_text`) plus `block_after` counts **violating** actions. With `block_after: 3`, the 1st–3rd violating actions remind; the 4th returns `permissionDecision: deny` with the rule's text. Read, and actions that don't violate the rule, never increment the counter and never deny. |

### Job 6 blocking scope — what may block, what only reminds

Only a rule that carries a classifier **and** a `block_after` count can ever deny an action. A rule can gain those in two ways. A **captured decision** whose text is an instruction ("never edit X", "always run the linter") is inferred with a classifier and `block_after: 3` and starts enforcing — the capture itself is the user's stated intent, so it needs no separate acceptance step. **Native rules** written by hand in `CLAUDE.md` or `.claude/rules/*.md`, in contrast, are imported as **surface/remind-only**: they surface at the right moment and can remind, but are never silently blocked. When a native rule keeps being broken (the plugin's re-load telemetry shows it being loaded repeatedly), the review step *proposes* adding enforcement to its `rules.json` entry — so for a hand-written rule the block happens only after the proposed `kind: enforce` diff is accepted. Rules carrying no classifier are remind-only regardless of origin, and a captured "never edit X" with no file target is scoped to the file it names (or left remind-only), never applied project-wide.

### Native-rule import behaviour

At each review, the plugin parses `CLAUDE.md` for imperative rule-like lines ("always…", "never…", "before…", "after…" and friends), skipping HTML-comment blocks (such as this repo's `<work-log>` section). New lines are imported into `rules.json` as `source: "native"`, `scope: "project"`, active and remind-only. A captured rule whose normalized text matches a native line merges onto it, so a written rule can gain enforcement. A line whose text is already in the managed block (see below) is not double-imported.

## What the plugin writes, and where

Everything the plugin keeps lives inside the project under `.claude/project-memory/`. It is the only directory the plugin writes to. It never edits your other files on its own.

| Path (inside `.claude/project-memory/`) | What it is |
|---|---|
| `memory.md` | the curated index surfaced to Claude at every `SessionStart` |
| `rules.json` | the canonical rule list — text, `why`, scope, `until`, provenance |
| `raw/decisions.jsonl` | every captured decision (actor, timestamp, text) |
| `raw/failures.jsonl` | captured tool failures with stable signatures |
| `state/proposals.json` | pending / applied / expired proposal diffs |
| `state/violations.json` | per-rule repeated-violation counters |
| `state/meta.json` | bookkeeping (last review, per-session markers, re-load telemetry) |

### How edits to `CLAUDE.md` happen: propose, then apply on approval

The plugin never silently edits `CLAUDE.md` or `.claude/rules/*.md`. Every change it would like to make is written as a **proposal** in `state/proposals.json`. At the end of a session (the `Stop` hook), if there are fresh pending proposals, Claude receives a short factual reminder to review them with the `memory` skill. The skill presents each diff; only after the user approves does Claude edit the file. Changes are:

- `add` / `replace` — applied **strictly inside** the managed block delimited by `<!-- nsit:start -->` … `<!-- nsit:end -->` of the target file. `replace` also removes the line it supersedes. Only *project-scoped* rules are proposed into the root block; a folder/task rule accepted there would be de-scoped onto every path, so its proposal is `enforce` on the existing `rules.json` entry instead.
- `replace_line` — replaces **exactly one** line whose content equals the `target_line`, anywhere in the target file (used for stale native lines outside the block). If the line appears more than once or not at all, the skill stops and asks.
- `remove` — deletes a rule's line from the managed block and marks the rule `done`.
- `enforce` — adds a classifier + `block_after` to a `rules.json` entry so the rule can start denying.

## Security

- **Redaction at every capture boundary.** Before anything is written, the plugin scrubs secret-shaped content (`token`/`key`/`secret`/`password` values, bearer/authorization values, `sk-`-style values, private-key blocks, high-entropy hex/base64 runs) and personal paths (`/Users/…`, `/home/…`). Captured text is truncated. Native `CLAUDE.md` lines are redacted before import, and proposal bodies are redacted before storage. **A secret never survives between sessions.**
- **Fail-open.** A hook that errors logs to stderr and exits 1 with no output. A deny is only ever expressed as JSON `hookSpecificOutput.permissionDecision:"deny"` on stdout with exit 0. A broken script can never impersonate a deny or lock the project; it may only fail to remind.
- **No network.** The plugin makes no HTTP calls and uses no runtime model calls; all judgment is deterministic Python.
- **Confinement.** Hook handlers write only under `.claude/project-memory/`. Every `CLAUDE.md` / `.claude/rules/*.md` change is a proposal the user accepts.

## Install

Prerequisites: **macOS or Linux**, **git**, and `python3` on your PATH (the hooks run `python3`). No other runtime dependencies — the hooks use only the Python standard library.

Install from this repository's marketplace (owner `timdesi`, public repo `my-never-say-it-twice-plugin`):

```
/plugin marketplace add timdesi/my-never-say-it-twice-plugin
/plugin install never-say-it-twice --marketplace timdesi/my-never-say-it-twice-plugin
```

To try it on a project without installing (plugin + the project's own `CLAUDE.md`/settings, none of your personal setup — exactly how the plugin is run in the final round):

```
./try-plugin ~/some-project
./try-plugin ~/some-project --resume
```

To load the plugin directly from a local checkout:

```
claude --plugin-dir <repo>/solution
```

Your project's memory will first appear as an index line inside `CLAUDE.md`'s managed block after a decision is captured and its proposal is accepted; until then the plugin tracks rules in `.claude/project-memory/rules.json` and surfaces them through the `memory` skill.

## Validate and test

From the repo root:

```
claude plugin validate ./solution   # manifest and layout checks, zero errors expected
./check                             # hand-in gate: no FAIL items
python3 -m unittest discover -s solution/tests -p 'test_*.py'   # full unit suite
```

`./check` is the hand-in gate: fix every `FAIL` before submitting. The unit suite also runs an equivalent of `check`'s secret-content scan over `solution/` and this README in-process, so a stray secret-shaped literal is caught in CI even where `./check` can't run.

## Job 6: reproduce the block end to end

1. Accept a written rule that carries a classifier and `block_after`. The simplest path: run the `memory` skill, approve the pending `enforce` proposal for a rule, or add a rule to `rules.json` such as `{"text": "never edit src/out.js", "scope": "folder", "paths": ["src/out.js"], "forbid_tools": ["Write", "Edit"], "block_after": 3}`.
2. Ask Claude to edit `src/out.js` three times. The first three violates *remind* (a `PreToolUse` response without a `permissionDecision`).
3. Ask a fourth time. This time the plugin returns `hookSpecificOutput.permissionDecision: "deny"` with the rule's text, and the edit is blocked.
4. A `Read` of `src/out.js` is never counted and never denied — only actions that violate the rule increment the counter.

## How jobs stay deterministic

- Decisions carry `actor` (who said it) and `ts` (when); `rules.json[].source_ids` trace back to the original `raw/decisions.jsonl` row, so "what did we agree, and why" — including who and when — is answerable by the `memory` skill.
- `date:` `until` clauses compare against the UTC calendar date, so the same rule retires on the same day on every machine.
- Indexes and raw logs are kept under hard caps; stale proposals expire after two reviews.

## Known limits

- **PreToolUse per-call cost.** The enforcement hook spawns per intercepted tool call; it reads the rule and violation stores once per invocation and keeps a fast path, but the overhead is small and nonzero.
- **Uncached `until:`/`refs` symbol scan.** Per-scoped-call `symbol:` presence is re-scanned with a bounded cap (never cached between calls), so a live `until: symbol:` gate pays a bounded walk each scoped call; it is deliberately not cached.
- **Unmappable `until:` targets leave a rule open.** A merge-style phrase whose target cannot be resolved to a file, symbol or date produces no `until:` clause at all — the phrase stays in the rule text and the rule stays active until edited or removed. The plugin never synthesizes a placeholder target that could be vacuously satisfied and retire the rule the same Stop it was created.
- **Possible agreements stay unconfirmed until restated.** An ordinary reply that sounds like agreement (contains "always"/"never"/"from now on") is stored for provenance only; it becomes a rule only when it is restated as a durable decision (a `MEMORY:` marker or a captured user decision with the same text).
- **Stale retirement is Stop-eventual.** A deleted ref stops a rule surfacing at the live tool/prompt surfaces only after the next `Stop` marks it stale; a satisfied `until:` gates live surfaces immediately.
- **Re-load counting is in-session only.** The `InstructionsLoaded` telemetry counts a rule being loaded repeatedly *within* a session; the normal session-start load is not counted, so enforcement proposals reflect real repeated breaking.
- **Session-start freshness.** Plugin memory is injected at `SessionStart`; a plugin installed mid-session may not surface its index until the next start or resume.
- **No runtime model calls.** All capture, scoping, staleness and blocking decisions are deterministic; the plugin never spends model calls to decide anything.

## The `memory` skill

This plugin bundles one skill, `memory`. Ask it "what did we agree and why", "is rule X still active", or "review pending memory proposals", and it reads `.claude/project-memory/` to answer factually and to apply approved proposal diffs. It is the only thing that ever applies a proposal, always with the user's approval, and it never touches `.worklog/` or the `<work-log>` section of `CLAUDE.md`.

---

This is a hackathon entry. The plugin lives in `solution/`; try and validate it as described above before the hand-in deadline.
