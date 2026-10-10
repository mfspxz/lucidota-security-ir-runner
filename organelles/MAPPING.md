# ir-runner (sec-011) — organelle mapping decisions

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 336 lines)

| Unit | Source | Organelle op(s) | Decision |
|---|---|---|---|
| Playbook registry: three executable incident-response playbooks (IR-1 secret-compromise, IR-2 device-stolen, IR-4 malicious-worker), each a list of steps with action + verify closures | `playbook_secret_compromise`, `playbook_device_stolen`, `playbook_ir4_malicious_worker` | `playbooks` | **Bespoke** (`ir`). Justification: the registry is executable runbooks with step-level verify closures — not a document store, not a model call. No ref organelle runs playbooks. |
| Drill execution: run a playbook's steps against a `SimEnv`, fail-closed (first failed action OR verification aborts; `contained` only if every step verifies), producing a `DrillReport` receipt log | `drill`, `SimEnv`, `Step`, `DrillReport` | `drill` | **Bespoke** (`ir`). Justification: the fail-closed step→verify→receipt ordering over simulated infrastructure is this crate's whole point. `ref-model-call` is the only execution-shaped ref and it calls LLMs — no overlap. |

## Why one organelle, not two

`playbooks` (inventory) and `drill` (execution) share the same playbook
registry and the same `SimEnv` semantics. The drill op runs each playbook
in a FRESH `SimEnv` per call — the mutation is confined to the per-call
simulation, which is why the organelle stays ReadOnly despite "executing"
steps. Splitting inventory from execution would duplicate the registry.
One organelle (`ir`), two ops.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-model-call`: calls LLMs; drills are deterministic closures. No overlap.
- `ref-ledger-append`: drills PRODUCE receipt logs, but the capability is
  executing playbooks, not appending to a ledger. No overlap.
- `ref-json-validate`, `ref-kv-store`, `ref-text-transform`, `ref-hash-seal`,
  `ref-file-cas`, `ref-notify`, `ref-time-oracle`, `ref-geo-point`,
  `ref-http-fetch`, `ref-scrape-extract`: no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Deliberate exclusions

- `SimEnv`'s internal flag/log mutation is subsumed by the `drill` op's
  `DrillReport` output — it is not independently callable. Recorded so the
  omission is visible.
- The playbook STEP closures are code, not data: no op offers "run an
  arbitrary step" — only the three registered playbooks by id/alias. This
  is the same boundary principle as the vault's `with_secret`.

## Execution facts

- ReadOnly (per-call fresh SimEnv; nothing outside the process is touched),
  Candidate valence — "drills simulate; not production-verified" (honest:
  the steps' verify closures are canned, the value is the fail-closed
  ordering, not live infrastructure proof).
- No fs, no network, no secrets. Per-call ephemeral state: suspend = no-op,
  kill = drop in-flight.
- Envelope: 1 cpu / 128 MB / 60 s wall-time.
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
  The `DrillReport` itself is a receipt-shaped log (step receipts with
  verified flags) — the organelle's host receipts wrap it.
