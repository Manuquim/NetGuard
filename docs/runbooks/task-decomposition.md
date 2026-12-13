# Runbook — Micro-task decomposition (self-evaluating and self-testing)

How any coding agent (Codex, Claude Code, Cursor, Gemini CLI, OpenCode or any other
harness that reads `AGENTS.md`) works in this project. Based on the practice of
breaking work into small tasks that **self-evaluate and self-test before being
integrated into the general code**.

## Why

Large changes fail late and are expensive to review. Small units fail early, are
cheap to undo and each one arrives at the shared code already verified.

## Protocol

1. **Divide** the change into micro-tasks. One micro-task = one testable unit
   (a function, a route, a component, a migration). If it needs more than one
   file and one test to be verifiable, split it again.
2. **Develop each micro-task in a closed cycle**:
   - Design: write the acceptance criterion (what proves it works) before coding.
   - Implement the minimum that satisfies the criterion.
   - **Self-evaluate**: review your own diff against the criterion with this checklist:
     - [ ] The acceptance criterion is met.
     - [ ] The new or affected tests pass locally.
     - [ ] No regression: related suite runs without new failures.
     - [ ] No secrets, no debug leftovers, no out-of-scope changes.
     - [ ] Documentation updated if a rule, command or interface changes.
   - **Self-test**: run the affected test suite (backend: `cd backend && uv run --no-sync --offline --no-python-downloads python -m pytest`; frontend: `cd frontend && npm test`). Fix until green.
   - Only when the checklist and the tests are green, **integrate the micro-task
     into the general code** (commit or fold into the working branch).
3. **Integration gate**: after several micro-tasks or before closing, run the full
   suite and review the whole diff using `REVIEW.md`.
4. **Three-attempt limit**: if a micro-task fails self-correction three times,
   stop. Write down in one sentence what blocks it, what was tried and what human
   decision is missing. Escalate to a person; do not keep iterating.
5. **Ledger**: for multi-session work, keep a short task list (pending / in
   progress / integrated) in this file or in the session notes, so any agent can
   resume without re-reading everything.

## For agents without an orchestrator

If the harness has no subagent orchestration, apply the same cycle inline: each
micro-task is still implemented, self-evaluated and self-tested before touching
the next one. Never accumulate several unverified micro-tasks and integrate them
all at once.
