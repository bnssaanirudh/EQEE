# TRL 4 progress — 2026-09-17

## Status: not yet achieved

This update implements and tests engineering foundations from the red-team plan. It does not substitute synthetic fixtures for the project's specified real-workload maturity gate.

## Implemented

- Canonical immutable decision contracts bind tenant, epoch, model, dataset, preprocessing, schema, threshold and population. Versioned receipts expose population and uncertainty.
- The contract/controller adapter requires signatures by default, validates registered per-node support, and abstains when missing-population bounds overlap the threshold. Legacy synthetic calls remain explicitly unsigned research fixtures.
- Ingestion bounds report count, total payload plus valid capsule metadata, string/witness size and numeric metadata. Required authentication precedes payload hashing/decoding.
- A versioned contribution tree performs path-local replacement, rejects stale versions and applies updates atomically. A 1,000-replacement test compares it to batch aggregation. It is a standalone component, not yet the controller's aggregation backend; the explicit numerical certificate currently covers loss sums only.
- A deterministic planner checks uncertainty cause, source version, bytes, CPU and deadline estimates. It cannot guarantee actual execution cost; durable dispatch integration remains open.
- A SQLite round store atomically writes report versions, budget reservations and outgoing actions. A real child-process exit between reservation and commit verifies rollback on restart. It remains a component, not the full orchestration service; retention, all crash boundaries and authenticated end-to-end recovery remain open.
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
| Integrated process-crash/restart recovery | Partial; new transactional component tested, complete controller integration open |
| Reproducible figure bundles and held-out matched-cost study | Open; JSON/source-hashed regression bundles are not that study |
| All prerequisite TRL 3 semantic/witness/inverse requirements | Partial; original checklist remains authoritative |

## Environment blocker

Python's virtual-environment bootstrap failed at `ensurepip`. Installing Flower 1.22.0 and qualification dependencies then failed with `[Errno 13] Permission denied` writing pip wheel metadata, both in the default temporary area and the approved project-local installation temporary directory. Dependencies were not installed, and no real-framework run is claimed. Local Git metadata restrictions also remain; publication uses the authorized GitHub connector.

Resume framework work in an environment where normal Python package installation succeeds. The remaining implementation tasks are detailed in [the plan](superpowers/plans/2026-09-17-eqee-enhancement-plan.md). Paid compute or alternate datasets are not silently substituted. A wider service rollout remains gated on evidence that the mechanism improves the intended decision task.
