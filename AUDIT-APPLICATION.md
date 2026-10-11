# AUDIT-APPLICATION — ir-runner (sec-011)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo. (Drill reports say
"contained" for the simulated run, not PROVEN for reality — see R-2.)

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches playbook step failures in
simulation (fail-closed drill); does NOT catch reality (SimEnv ≠ production),
playbook completeness, or step quality. "The map is not the territory —
declared, not hidden."

## R-3 (out-of-band head)
N/A — no hash-chained log (`StepReceipt`s are a report, not a chain).
Marker in `oob-heads/ir-runner.json`.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Backlog empty.

## R-5 (signature games best-effort)
N/A — no signature/denylist/strip logic.

## R-6 (detector + consumer + gate)
**Applied (verified, not changed).** The drill IS the gate: first failed
action/verification aborts with `contained=false` and a named failure. The
consumer is the incident process reading the `DrillReport`. No advisory-only
checks.

## R-7 (property vs change-detection tests)
**Partially applied.** Policy in `TEST-POLICY.md`. This repo's 6 tests run
the shipped playbooks against SimEnv. Classification: behavioral
(change-detection-ish: they pin the playbooks' current step structure).
Individual labeling is a LOW backlog item; no expectation rewritten.

## R-8 (honest signing / unsigned provenance)
N/A — drill receipts make no authenticity claims.

## R-9 (frozen schemas)
N/A — `DrillReport`/`StepReceipt` are report structs, not claim logs; no
verdict vocabulary to freeze (`contained: bool` is already closed).

## R-10 (record in the same motion)
**Applied (verified).** `StepReceipt`s are pushed as each step verifies;
failures return immediately with the failure named — the report cannot lag
the drill.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: shipped playbooks unvalidated against real incidents.

## R-12 (no unsourced footnotes)
**Applied.** The "executable playbook" framing is now explicitly bounded
(simulation, not reality). No oral footnotes.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p ir-runner`: 9 passed, 0 failed (6 lib + 3 organelle)

## Wont-fix list (R-4)
None. No standing findings.

## BRUTAL-AUDIT ROLLOUT ROUND 2 — LANE 1 (2026-10-10)

**Scope:** resolve organelle-host/hmac build collision + CallOk API fallout.
**Pin strategy:** hmac 0.12.1 estate-wide — see `~/workspace/dogfood/audit/rollout/HMAC-PIN-STRATEGY.md`.

**This repo:**
- Commit(s): eb8d449
- Tests: 9/9
- Change: CallOk API: X[".."] => X.output[".."].
- Method: mechanical, test-only, zero behavior change. Selective staging; lane WIP (if any) left untouched.
