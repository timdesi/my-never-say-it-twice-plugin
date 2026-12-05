---
name: memory
description: Use for anything about project memory — "what did we agree", "what rules are active", "why did we decide that", "who said it", "review pending memory proposals", or when a Stop reminder mentions pending memory proposals. Reads .claude/project-memory/ and, on approval, applies proposal diffs to CLAUDE.md.
---

# Never Say It Twice — memory

This project has a durable, in-project memory kept by the **never-say-it-twice**
plugin under `.claude/project-memory/`. Use it to answer memory questions
factually and to apply pending memory proposals only with the user's approval.

## What the store is

| File | What it is |
|---|---|
| `.claude/project-memory/memory.md` | the curated session index you already see each session |
| `.claude/project-memory/rules.json` | the canonical rule list — the source of truth (text, `why`, scope, `until`, provenance) |
| `.claude/project-memory/raw/decisions.jsonl` | every captured decision (actor, ts, text) |
| `.claude/project-memory/raw/failures.jsonl` | captured tool failures (signature) |
| `.claude/project-memory/state/proposals.json` | pending / accepted / expired proposal diffs |
| `.claude/project-memory/state/violations.json` | repeated-violation counters |
| `.claude/project-memory/state/meta.json` | bookkeeping (last review, markers) |

## How to answer memory queries

- **"What did we agree?"** Read `rules.json`; for each active rule give its
  short text and its **reason** (`rules.json[].why`).
- **"Why did we decide that?"** Look up the rule's `why`, and trace it to the
  original capture: `rules.json[].source_ids` → `raw/decisions.jsonl` rows
  (`actor`, `ts`, `text`) answer **who said it** and **when**.
- **"What rules are active / where does X apply?"** Rules carry `scope`
  (project / folder / task), `paths`, `prompt`, `status` and `until`. Skip
  `done`/`stale`/`disabled` rules.
- Scoped rules surface only at their moment; use this skill to recall a
  folder/task rule's full body and reason even when it is not on screen.

## Pending proposals — the apply-on-approval contract

When a `Stop` reminder says "N pending memory proposals", or you are asked to
review memory proposals:

1. Read `.claude/project-memory/state/proposals.json`.
2. For each `pending` proposal, present the proposed diff to the user
   (including `replace_line` diffs — show the exact `target_line` being
   replaced). Ask for approval; never apply silently.
3. Only after the user approves:
   - `kind: add` / `kind: replace`: apply the edit **strictly inside** the
     `<!-- nsit:start -->` … `<!-- nsit:end -->` managed block of the target
     file. `replace` also removes the `target_line` it supersedes.
   - `kind: replace_line`: replace **exactly one** line whose content equals
     `target_line` anywhere in the target file (used for stale native lines
     outside the block). If the line occurs more than once or not at all,
     stop and ask.
   - `kind: remove`: delete the rule's line from the managed block and remove
     the rule from `rules.json` (status `done`).
   - `kind: enforce`: adds a classifier + `block_after` to the named
     `rules.json` entry so the rule can deny. Confirm the rule text with the
     user first.
4. Mark the proposal `state: "applied"` in `state/proposals.json` and, if a
   `CLAUDE.md` / `.claude/rules/*.md` file changed, remove any now-duplicated
   rule from `memory.md` perspective (reviews rebuild it).

Hard rules:

- **Never rewrite `CLAUDE.md` or `.claude/rules/*.md` outside the managed
  block** (or outside the single exact `replace_line` target).
- **Never touch `.worklog/`** and never edit the `<work-log>` HTML comment
  block in `CLAUDE.md`.
- **Never write a folder/task-scoped rule into the root managed block** —
  that would de-scope it onto every path. Folder/task rules stay hook-managed
  in `rules.json` (their enforcement is a separate `enforce` proposal).
- Hooks never apply proposals themselves; only you, with user approval, do.

## Helping the plugin remember

When a durable decision is made in conversation (a rule, a preference, a "from
now on"):
- End the decision with one or more lines like:

  ```
  MEMORY: <the rule, including the reason>
  ```

This lets the plugin capture it deterministically at the next Stop, so the
next session sees it with its reason and provenance.
