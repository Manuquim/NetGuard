# NetGuard 0.6.0-rc1 · instalación administrada

**[Guía del servidor y los clientes](../02-DOCS/instalacion-06.md)**. Rama en revisión. Usar solo en laboratorio. El instalador administrado es `scripts/install-server.sh`. El cliente de escritorio es `client/install.py` o la aplicación web instalable por HTTPS. El cliente nunca inicializa usuarios.

---

## Referencia histórica de la versión 0.3

Las instrucciones siguientes son del modo anterior de demostración o de usuario único. No deben combinarse con el servidor administrado.

# Project context — NetGuard

[Guía de utilidades y conocimientos de NetGuard](../02-DOCS/wiki/netguard.md) · Módulos, diagnóstico, decisiones y pruebas.

This is the shared, agent-agnostic source of truth for anyone changing this project,
human or AI agent. `AGENTS.md` and `CLAUDE.md` only point here; keep rules in this file
so every agent follows the same ones. The primary development agent chosen at
generation time is **Codex**.

## Stack

- Resolved modules: `core`, `sqlite`.
- SQLite para muestras y eventos locales por origen. Windows de solo lectura y adaptador Linux independiente.
- Runtime Python estándar en backend/, interfaz en frontend/. Ver README.md.

## Where things live

```text
README.md                      # Project overview
```

`README.md` describes installation, running and the API in detail.

## Rules

- Safety first, then robustness, maintainability and speed.
- Never commit secrets. `.env` is ignored; document variables in `.env.example` only.
- Every behaviour change comes with tests. Run the relevant test suites and make them
  pass before considering a change finished.
- Do not add dependencies without a clear reason; keep them declared in the project
  files (the relevant manifest).
- Do not overwrite or discard existing work you did not create; ask when in doubt.

## Workflow for non-trivial changes

Divide the change into micro-tasks, and develop each one in a closed cycle:
implement → self-evaluate against its acceptance criterion → self-test (affected
suite green) → and only then integrate it into the general code. A micro-task
that fails self-correction three times escalates to a person. The full protocol,
including the self-evaluation checklist, lives in
[`docs/runbooks/task-decomposition.md`](runbooks/task-decomposition.md).

After integrating: analyse → ask when something is ambiguous → plan → implement →
run tests → review the diff using `REVIEW.md` → update this file and `README.md`
when a rule or command changes.
