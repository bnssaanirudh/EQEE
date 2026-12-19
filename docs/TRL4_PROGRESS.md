# TRL 4 progress — 2026-09-18

## Status: not yet achieved

This update implements and tests engineering foundations from the red-team plan. It does not substitute synthetic fixtures for the project's specified real-workload maturity gate.

## Implemented

- Canonical immutable decision contracts bind tenant, epoch, model, dataset, preprocessing, schema, threshold and population. Versioned receipts expose population and uncertainty.
- The contract/controller adapter requires signatures by default, validates registered per-node support, and abstains when missing-population bounds overlap the threshold. Legacy synthetic calls remain explicitly unsigned research fixtures.
- Ingestion bounds report count, total payload plus valid capsule metadata, string/witness size and numeric metadata. Required authentication precedes payload hashing/decoding.
- A versioned contribution tree performs path-local replacement, rejects stale versions and applies updates atomically. A 1,000-replacement test compares it to batch aggregation. It is a standalone component, not yet the controller's aggregation backend; the explicit numerical certificate currently covers loss sums only.
- A deterministic planner checks uncertainty cause, source version, bytes, CPU and deadline estimates. It cannot guarantee actual execution cost; durable dispatch integration remains open.
- A SQLite round store atomically writes report versions, budget reservations and outgoing actions. A real child-process exit between reservation and commit verifies rollback on restart. The new DurableRound adapter integrates authenticated ingestion, sequence-bound replacements, byte reservations, immutable runtime context and terminal receipts. Retention, remote action execution, cumulative hard CPU limits and the complete selective-recovery loop remain open.
- Both acceptable and unacceptable synthetic cases are now included. The UI has two additional rejection scenarios. The independent oracle uses original examples and rational arithmetic; its archived experiment exercises actual codec/transport/controller code.

## Measured evidence and limits

The 48-case boundary experiment includes both true decisions, f16/f64 and deliberately infeasible budgets. It is a deterministic regression corpus, not independent statistical evidence of a low error rate. Abstentions and negative compression findings are retained. Final local verification and archived-source hashes are recorded in `evidence/trl4-progress/` and the versioned decision-oracle bundles.

## Gate checklist

| Required evidence | Status |
|---|---|
| Real Flower framework integration executed | Open; dependency installation blocked locally |
| Three specified real workloads (FEMNIST, CIFAR-10, Shakespeare) | Open; not replaced by three synthetic cases |
| At least 100 clients in real-framework lab runs | Open; existing logical-client simulations are separate |
| Complete required compression/aggregation baselines and ablations | Partial; historical proxy baselines remain explicitly labeled |
| Integrated process-crash/restart recovery | Partial; authenticated 100-client lab rounds pass four real process-crash boundaries; remote selective-action orchestration remains open |
| Reproducible figure bundles and held-out matched-cost study | Open; JSON/source-hashed regression bundles are not that study |
| All prerequisite TRL 3 semantic/witness/inverse requirements | Partial; original checklist remains authoritative |

## Environment blocker

Python's virtual-environment bootstrap failed at `ensurepip`. Installing Flower 1.22.0 and qualification dependencies then failed with `[Errno 13] Permission denied` writing pip wheel metadata, both in the default temporary area and the approved project-local installation temporary directory. Dependencies were not installed, and no real-framework run is claimed. Local Git metadata restrictions also remain; publication uses the authorized GitHub connector.

Resume framework work in an environment where normal Python package installation succeeds. The remaining implementation tasks are detailed in [the plan](superpowers/plans/2026-09-17-eqee-enhancement-plan.md). Paid compute or alternate datasets are not silently substituted. A wider service rollout remains gated on evidence that the mechanism improves the intended decision task.

## 18 September integration and verification

- `eqee/orchestrator.py` binds signed sequence numbers to durable versions. Invalid signatures do not consume budget. Identical retries do not double-spend; stale or conflicting reports are rejected.
- Round context cannot change across restart. Finalization checks the contribution versions within its transaction and persists an immutable receipt. Closing a round prevents new dispatchable outbox work.
- Reports are deliberately rechecked against the 30-second freshness policy on finalization. A delayed recovery can abstain; an already finalized receipt remains a historical result, not a fresh assertion about a changed model.
- `experiments/durable_recovery_study.py` executed 100 signed synthetic clients through four actual child-process exits: reserved, versioned, outbox and committed. Each case recovered to the expected decision, spent exactly 111,980 application bytes and returned the identical saved receipt after another restart. These are logical clients on one computer, not 100 independent hosts or a Flower workload.
- The console accepts `--ledger` for a read-only, bounded view of saved receipt summaries. Browser verification displayed the saved registered-population result for 1,600/1,600 examples. No filesystem path is accepted from HTTP query parameters.
- 165 local tests passed; 329 archived evidence hashes verified. The CI workflow now also executes the 100-client crash experiment on both supported operating systems/Python versions.
- Flower installation was retried under the newly granted session permissions and failed again on pip metadata writes. No real-framework results are asserted.

### Reproduce

```powershell
python experiments/durable_recovery_study.py --clients 100 --out runs/my-new-recovery-run
python experiments/decision_frontier.py --clients 10 --out runs/my-new-frontier-run
python -m eqee.web --port 8767 --ledger runs/my-new-recovery-run/committed.db
```

Choose a new output directory for every run. Evidence with exact source snapshots and public-key-only fixtures: `evidence/durable-recovery-v1/`. CPU limits in the synchronous adapter are soft per-evaluation checks; this is not a cumulative hard-budget service. The original TRL 4 workload/baseline criteria remain open.

## 19 December integration and Gate A pilot

- `eqee/incremental.py` now propagates outward-rounded codec error bounds alongside exact counts and binary64 sums, with metric-specific rounding bounds for `accuracy`, `mean_loss`, `brier_score`, and `expected_calibration_error`.
- `eqee/round_store.py` adds O(1) `contribution()` lookups, additive `round_meta` and `action_meta` tables (backwards-compatible with v1 ledgers), `schedule_action()`, `complete_action_report()` (reconciling/refunding unused reserved bytes atomically), `cancel_round()`, and two new crash-rollback checkpoints (`action_reserved`, `action_completed`).
- `eqee/orchestrator.py` (`DurableRound`) now hydrates and updates `ContributionTree`, replaces O(N) per-ingest DB scans with O(1) lookup, integrates `planner.choose()` and `FailureLocalityGraph` via `plan_recovery()` / `apply_recovery_response()`, quarantines witness mismatches when opted in, and records `DECIDED`/`ABSTAINED`/`CANCELLED` lifecycle states. Remote worker transport remains open.
- `eqee/receipt_view.py` and `eqee/static/app.js` surface tenant/round/epoch, round state, exclusion count, separate uncertainty components, CPU seconds, and recovery action counts read-only.
- Research Gate A CPU-local pilot (`evidence/decision-frontier-v1/`, bundled BSD-3-Clause `scikit-learn` `breast_cancer` and `digits`, 300 trials, 5 seeds, IID + Dirichlet α=0.3, zero network download) recorded:
  - Zero false accepts and zero false rejects across `full_f64_zlib`, `fixed_f16_uniform`, and `eqee_selective`.
  - Overall mean total bytes: `full_f64_zlib` `11,691.18`, `eqee_selective` `12,690.69` (**+8.55%** vs `f64`), `fixed_f16_uniform` `13,328.25` (**-4.78%** for `eqee_selective`).
  - Near-threshold (`near_accept` / `near_reject`): `eqee_selective` saved **26.3%** / **20.1%** bytes vs `fixed_f16_uniform` (`0.6` / `0.55` vs `5.0` / `3.5` upgrades) yet spent **+4.4%** / **+4.1%** more than `full_f64_zlib` because per-action JSON/Ed25519 framing exceeded scalar `f16` vs `f64` savings.
  - Runtime fault (`good_runtime_fault`): `eqee_selective` recovered `20/20` (`100%` coverage, `2.0` `REEVALUATE_FIELDS` actions, `14,427.1` B) while both non-recovering baselines abstained `20/20` (`0%` coverage).
  - **Decision interpretation:** For small-state scalar evaluation, witness-coupled recovery improves availability while precision switching alone does not beat compressed `f64` after framing costs. Testing larger lossy state payloads or batched delta recovery without full-capsule resends is a justified next experiment before claiming bandwidth savings over `full_f64_zlib`.
- `173` tests passed (`34.279 s`), `373` archived evidence hashes verified, and `experiments/durable_recovery_study.py --clients 100` passed all four crash boundaries (`0.57–0.83 s` each, `111,980` B). `flwr` is not installed in this environment; TRL 4 remains **not yet achieved**.
