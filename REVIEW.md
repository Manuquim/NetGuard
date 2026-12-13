# Review criteria

Starting point of this project. Adapt it; keep it short.

## Risk by change

The level depends on the change, not on who writes it (human or agent).
Start strict and relax with evidence.

| Level | What it is | Review |
|---|---|---|
| Low | Documentation, copy, style without functional effect | Quick pass; automated check is enough |
| Medium | Application code, configuration, dependencies | Standard review with the full checklist |
| High | Secrets, data, authentication, permissions, payments, CI, deployment | Deep review and approval of a person |

## What to review

- Contrast the change with its specification or request. Flag anything added out of scope.
- Demand real evidence: commands executed and their output.
- Verify serious findings before blocking.
- After 2-3 review rounds on the same area, review only the new diff.

## Severity

- **Blocking:** data loss, exposed secrets, broken start/stop, contradicts a requirement.
- **Recommended:** contained defect.
- **Preference:** style without functional impact.

## Who decides

No agent approval replaces the person's authorization to merge or deploy.
These levels are review criteria; they only become technical control when branch
protection and code owners are enabled on the hosting platform.

## Learn from failures

When a review lets a failure through, ask what context the reviewer was missing.
Add the answer to this file, to `AGENTS.md` or to an automated check.
