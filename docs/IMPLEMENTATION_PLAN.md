# Reference core implementation plan

Goal: executable local evidence/precision/recovery demonstration with honest measurements.
Spec: `ARCHITECTURE.md`. Stack: Python >=3.11, standard library. Execute inline.

## Slice 1 — codecs and budget allocator

Files: `eqee/codec.py`, `tests/test_core.py`.
Interface: `encode(values, mode) -> Packet`, `decode(packet) -> list`, `allocate(blocks, importance, budget) -> dict[str, Packet]`.
Write tests for exact large integers, numeric error bounds, illegal inputs and infeasible budgets. Run `python -m unittest discover -s tests -v` to establish failures, then implement four numeric codecs and exact uint64 transport. Include packet headers in budget calculations. Validate allocator on a tiny exhaustive reference case where feasible.

## Slice 2 — evidence gate and quorum

Files: `eqee/evidence.py`, same invariant test module.
Interface: `Capsule`, `Gate.admit(capsule, now) -> bool`, `quorum(capsules, min_nodes, cap, tau) -> dict`.
Test replay, wrong digests, stale/future timestamps, mismatched challenge, zero-quality evidence, missing diversity, influence domination, and legitimate heterogeneous private values. Check normalized influence after scoring. Quorum outcome includes abstain reason.

## Slice 3 — reversible state changes

Files: `eqee/recovery.py`, same test module.
Interface: `Ledger.apply(key, replacement, action_id)`, `Ledger.undo(action_id)`, `Ledger.verify()`.
Test exact restoration, duplicate idempotency keys, incompatible reuse, conflict on intervening updates and chain tampering. Implement version checks before inverse mutations. No persistence claim.

## Slice 4 — reproducible demonstration

Files: `eqee/demo.py`, `configs/smoke.json`, `tests/test_demo.py`.
Run full, uniform FP16 and coupled interval-refinement modes on identical generated client states. Use at least 20 clients and five seeds. Return raw rows, resolved config, environment, source hash, ledger and result summaries. Record all application messages; recovery must count toward a hard budget. Test reproducibility excluding timing and refusal to overwrite result directories. Save actual smoke results under `evidence/`; leave research claims open.

## Verification and integration

Run tests, smoke CLI, JSON/CSV checks and `git diff --check`. Commit with an explicitly tool-labeled identity. Fast-forward main only after successful verification. Update task statuses from evidence, not intended behavior. No external publication.
