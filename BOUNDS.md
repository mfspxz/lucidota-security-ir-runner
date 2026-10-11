# BOUNDS — ir-runner (sec-011)

**Date:** 2026-10-10 (brutal-audit R-2). Executable incident-response
playbooks against a simulated environment.

## What this crate catches

- Playbook step failures in simulation: first failed action or verification
  aborts the drill, `contained=false`, failure named (fail-closed drill).
- Playbooks that don't verify their own steps: `verify` closures are
  mandatory per step.

## What it does NOT catch (documented residuals)

- **Reality.** `SimEnv` is simulated infrastructure. A green drill proves the
  playbook *runs*, not that the real systems will cooperate. The map is not
  the territory — declared, not hidden.
- **Playbook completeness:** missing steps, wrong order, or absent playbooks
  for real incident classes are not detected. The crate runs playbooks; it
  doesn't audit the incident taxonomy.
- **Step quality:** a `verify` closure that always returns Ok passes. The
  crate cannot judge whether a verification is meaningful.

## UNKNOWN (R-11)

- Whether the shipped playbooks (device-stolen, secret-compromise,
  IR-4 malicious worker) match real incident needs: unvalidated against
  real incidents.
