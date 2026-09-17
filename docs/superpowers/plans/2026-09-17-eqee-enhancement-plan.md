# EQEE enhancement implementation plan

> For agentic workers: use `superpowers:subagent-driven-development` or `superpowers:executing-plans` when executing this plan, subject to the session's delegation and permission rules. This document is a plan; no listed feature is implemented by writing it.

**Goal:** Demonstrate trustworthy, population-explicit evaluation decisions under measured resource constraints, then build a recoverable service only if the research benefit survives strong baselines.

**Architecture:** Immutable decision contracts, typed uncertainty, versioned incremental contributions, transactional round state/outbox, deterministic cost-aware actions and bounded authenticated transport.

**Tech Stack:** Existing Python 3.11+ core and unittest; SQLite single-owner store; existing optional Ed25519 security extra; real prediction fixtures first; optional Flower integration later. Select/pin an ASGI service stack in Task 8 after the protocol is stable. PostgreSQL remains conditional.

**Spec:** [Enhanced design](../specs/2026-09-17-eqee-enhanced-design.md).

## Global constraints

- Preserve v8 and earlier evidence; new results go in new versioned directories with source/data/config hashes.
- Do not claim sampling coverage, honest source computation, Byzantine tolerance or privacy from codec bounds/signatures.
- All new behavior has tests against independent oracles; keep current admitted-population behavior explicitly available.
- Examples below define proposed APIs; they are not claims those APIs already exist. Repository-relative paths resolve under `C:\Users\aniru\Documents\EQEE`.
- Run `python -m unittest discover -s tests -v` at integration boundaries and existing CI packaging/evidence checks before release. Task-specific commands are given below.
- Commit each completed task once local Git metadata permissions are repaired. Do not bypass blocked `.git` permissions, rewrite history or publish partial research claims. Until then preserve a dated change log and hashes.
- Record dataset licensing, compute availability and deployment owner before their dependent stages. No GPU or paid infrastructure is needed for Tasks 1–7 with small fixtures.

## Shared interfaces

| Producer | Interface | Consumer / invariant |
|---|---|---|
| `contracts.py` | Frozen `DecisionContract`, canonical `contract_hash` | Every report/action/receipt; includes tenant, epoch, population, model/data/schema, deadline and limits |
| `uncertainty.py` | `Interval(lower, upper, kind)` and `DecisionEvidence` | Planner/UI; distinguishes deterministic bounds from sampling statements |
| `incremental.py` | `replace(node, expected_version, new_version, state)`; `snapshot()` | Store/decision evaluator; duplicate version is idempotent, stale version rejected |
| `round_store.py` | `accept_report(envelope, contribution, action_intents)` | Ingest; one transaction for deduplication, versions, budget, event and outbox |
| `planner.py` | `choose(evidence, candidates, remaining_budget)` → action or abstention | Orchestrator; deterministic and feasible under reserved limits |
| `orchestrator.py` | `advance(contract_hash)` | Worker/service; restart-safe transitions, no network call inside DB transaction |
| `receipts.py` | Versioned `DecisionReceipt` | CLI/UI; decision, population, interval components, exclusions, hashes, cost and reason |

States: `OPEN -> COLLECTING -> REFINING -> DECIDED | ABSTAINED | CANCELLED`; final states are immutable. A retry has the same action ID; a changed input needs a new action/version. Contract closure fences delayed writes.

## Task 1 — Repair the experimental oracle (P0; RT01, RT15)

**Files:** new `tests/test_study_oracle.py`, `eqee/study_cases.py`; modify `eqee/protocol_study.py`; new `configs/decision-boundaries.json`.

- [ ] Add independent acceptable/unacceptable cases for `le` and `ge`, threshold equality and margins inside/outside codec error. Compute truth from original uncompressed examples without calling controller decision code.
- [ ] Write failing checks such as `self.assertEqual({c.reference for c in cases}, {'accept', 'reject'})`; independently verify equality semantics and at least one forced abstention under insufficient resources.
- [ ] Separate false acceptance, false rejection, abstention, coverage and resource totals in study output. Preserve historical CSV schemas by versioning the new schema.
- [ ] Execute `python -m unittest discover -s tests -p test_study_oracle.py -v` and a small new study. Expected: both truth classes present, independent oracle matches hand-calculated fixtures, all failure categories retained.
- [ ] Gate: no further efficiency claim based solely on the old all-accept corpus. Commit `test: add bidirectional decision oracles`.

## Task 2 — Make the population contract explicit (P0; RT02, RT13)

**Files:** new `eqee/contracts.py`, `eqee/receipts.py`, `tests/test_contracts.py`; modify `eqee/pipeline.py` and CLI serialization.

- [ ] Define the frozen contract fields in the interface table and canonical hashing; validate positive support, finite deadlines, metric/range policy and enrolled identity uniqueness.
- [ ] Test that changing tenant, dataset, preprocessing, threshold or epoch changes the hash; reject a report bound to any mismatching contract.
- [ ] Require explicit `admitted` or `registered` population in new receipts. Legacy controller calls retain admitted behavior with a documented compatibility adapter.
- [ ] Run `python -m unittest discover -s tests -p test_contracts.py -v`. Expected: cross-contract inputs rejected and canonical hashes stable across serialization round trips.
- [ ] Commit `feat: bind decisions to explicit evaluation contracts`.

## Task 3 — Separate uncertainty and missingness (P0; RT02, RT03, RT13)

**Files:** new `eqee/uncertainty.py`, `tests/test_uncertainty.py`; modify `eqee/pipeline.py`, `eqee/receipts.py`.

- [ ] First test the counterexample:

```python
interval = registered_mean_interval(Interval(1., 1., 'codec'), admitted=30,
                                    expected=40, value_range=(0., 1.))
self.assertEqual((interval.lower, interval.upper), (.75, 1.))
self.assertEqual(decide(interval, comparator='ge', threshold=.8), 'abstain')
```

- [ ] Implement conservative bounded-mean propagation, explicit zero-support handling and `unbounded_missingness` for missing unbounded loss. Preserve an explicit rounding allowance.
- [ ] Test nonlinear metrics separately using exhaustive tiny confusion/calibration states; do not apply the mean formula to ECE directly.
- [ ] Add sampling bounds only behind a validated sampling-policy interface; absent policy means no population-generalization claim. Document repeated-check rules before enabling them.
- [ ] Run `python -m unittest discover -s tests -p test_uncertainty.py -v`. Gate: exhaustive tiny-state truths lie within produced intervals; the red-team counterexample abstains in registered mode.
- [ ] Commit `feat: propagate population and codec uncertainty separately`.

## Task 4 — Authenticate before expensive work (P1; RT03, RT04, RT09, RT11)

**Files:** new `eqee/limits.py`, `tests/test_ingest_limits.py`; modify `eqee/pipeline.py`, `eqee/signing.py`, `eqee/schema.py`, `eqee/transport.py`.

- [ ] Add a failing decoder-spy test: unsigned/unknown/retired-key reports with signatures required must cause zero decode calls.
- [ ] Implement bounded envelope validation, signature verification and bounded body digest validation before decompression/semantic construction. Production profile requires signatures; local fixtures can opt out explicitly.
- [ ] Add finite caps for report count, aggregate bytes, decoded bytes, dimensions, bins, capsule strings and integer ranges. Stop consuming an oversized iterable at the bound.
- [ ] Test malformed compressed frames, high expansion, enormous dimensions, repeated valid-client requests and stale registry epochs. Retain per-client quotas even for valid signatures.
- [ ] Run `python -m unittest discover -s tests -p test_ingest_limits.py -v`. Gate: invalid signatures do not decode; every cap has deterministic rejection without unbounded allocation.
- [ ] Commit `fix: bound and authenticate ingestion before decoding`.

## Task 5 — Replace full rescans with versioned reductions (P1; RT06, RT09)

**Files:** new `eqee/incremental.py`, `tests/test_incremental.py`; modify `eqee/pipeline.py`, `eqee/protocol_study.py`.

- [ ] Test 1,000 seeded replacements, deletions, duplicates and stale versions against independently rebuilt aggregate states; integer counts must match exactly.
- [ ] Implement a balanced reduction tree keyed by node/version. Compute floating error bounds from the reduction strategy and validate with adversarial large/small sums; avoid unchecked subtract/add drift.
- [ ] Instrument reduction-node visits. Gate single replacement work at `O(D log N)` and memory at `O(ND)`; test operation counts rather than flaky wall-clock thresholds.
- [ ] Run `python -m unittest discover -s tests -p test_incremental.py -v`; re-run bidirectional oracle cases through batch and incremental paths with identical decisions.
- [ ] Commit `perf: update versioned aggregate contributions incrementally`.

## Task 6 — Make recovery transactional (P1; RT05, RT10, RT12)

**Files:** new `eqee/round_store.py`, `eqee/orchestrator.py`, `tests/test_round_recovery.py`; integrate `eqee/replay.py`, `eqee/persistence.py` without changing historical study records.

- [ ] Define tables for contracts, accepted reports, contribution versions, reservations, events, outbox and closed epochs; uniqueness includes tenant/contract/node/version or action ID as appropriate.
- [ ] First write crash tests before transaction, after validation, after reservation, after version update, after commit/before acknowledgment, and after send/before delivered mark.
- [ ] Implement acceptance plus budget/event/outbox in one SQLite transaction. Worker dispatch happens after commit. Re-delivery uses the same action ID and cannot spend twice.
- [ ] Test concurrent duplicate ingestion, incompatible schema, stale epoch, restart, restore and retention. Expired rows may be pruned only when closed-epoch fencing still rejects old traffic.
- [ ] Run `python -m unittest discover -s tests -p test_round_recovery.py -v`. Gate every crash yields either the prior state or the complete new state, never a partial budget/version update.
- [ ] Commit `feat: persist round transitions and idempotent actions`.

## Task 7 — Cost-aware actions and honest wire accounting (P1; RT08, RT15)

**Files:** new `eqee/planner.py`, `eqee/costs.py`, `tests/test_planner.py`; modify `eqee/transport.py`, `eqee/locality.py`, `eqee/protocol_study.py`.

- [ ] Define candidates with action ID, source version, fields, estimated ambiguity reduction, byte/CPU/latency reservation and dependency assumptions.
- [ ] First test `choose(..., remaining_budget=0)` returns abstention and a codec-only uncertainty case never requests expensive reevaluation when a feasible precision upgrade resolves it.
- [ ] Implement deterministic feasible ranking; serialize candidate requests/responses for byte estimates. Record estimation error, retries and reserved-versus-actual spend.
- [ ] Compare against full precision plus compression and one-round refinement. Add exhaustive small-field codec search as oracle for any bounded larger-field allocator.
- [ ] Run `python -m unittest discover -s tests -p test_planner.py -v`. Gate no negative budget, no action against stale versions, no precision action claimed to fix missingness or dishonest source data.
- [ ] Commit `feat: plan selective actions against measured resource costs`.

## Research gate A — Establish usefulness before service expansion

Create `experiments/decision_frontier.py`, `tests/test_real_prediction_fixture.py`, and a licensed fixture manifest under `data/manifests/`. Use frozen real predictions from at least two distinct task/partition regimes, with intentionally degraded models on both sides of thresholds. Match resources, coverage and risk against both strong baselines. Archive raw runs, paired analysis, source/data hashes and negative results in a new evidence directory.

**Go:** a predeclared useful cost reduction survives uncertainty estimates without worse decision risk/coverage. **No-go:** simplify to the winning baseline and retain useful contract/recovery components. Choose the minimum worthwhile effect and sample size before examining final runs; a provisional 10% total evaluation-cost target may guide pilot sizing but is not a result. Do not build Tasks 8–11 solely to rescue a failed hypothesis.

## Task 8 — Bounded distributed service (P1; RT04, RT07, RT10, RT11)

**Files:** new `eqee/service.py`, `eqee/workers.py`, `tests/test_service.py`, `deploy/README.md`; modify optional dependencies and lock/constraints files after stack selection.

- [ ] Select a maintained ASGI stack, document exact supported versions, and configure TLS/authenticated enrollment. Keep CPU work in supervised processes with a bounded queue.
- [ ] Test queue full, per-tenant quota, cancelled work, deadline expiry, worker death, revoked keys, malformed requests and transient storage failures before implementing handlers.
- [ ] Implement report/action/receipt endpoints around Task 6 interfaces. Use explicit 429/503 responses and retry guidance; no successful acknowledgment before durable acceptance.
- [ ] Run `python -m unittest discover -s tests -p test_service.py -v`; launch a two-process local integration fixture. Gate finite queue/RSS, no work after enforced deadline, healthy control endpoint during overload and no fabricated successful decision.
- [ ] Record single-owner deployment constraints. Add PostgreSQL only as a separately tested backend if pilot topology requires multiple writers. Commit `feat: expose bounded authenticated evaluation service`.

## Task 9 — Real federated adapters and fault injection (P1; RT01, RT03, RT10, RT14)

**Files:** new `eqee/integrations/flower.py`, `experiments/workloads.py`, `experiments/network_faults.py`, `tests/test_federated_adapter.py`, `data/manifests/README.md`.

- [ ] Pin a supported Flower version after checking its primary documentation. Map model/data/preprocessing digests and real prediction statistics into Task 2 contracts.
- [ ] Start with CPU-sized classification and time-series workloads; add a third semantically distinct state/workload for the original project milestone, with its own validation/codec rules. Freeze partitions before tuning and record license/provenance.
- [ ] Compare centralized full evaluation against distributed full precision on identical examples; then enable precision/actions. Test non-IID benign clients independently from malicious clients.
- [ ] Inject real socket delays, duplicates, reordering, disconnections and worker restarts; include correlated group outages and validly signed fabricated reports.
- [ ] Run `python -m unittest discover -s tests -p test_federated_adapter.py -v` plus documented workload commands. Gate numerical equivalence to centralized reference and explicit residual insider risk. Commit `feat: validate evaluation protocol on real federated workloads`.

## Task 10 — Explainable operations UI (P2; RT02, RT14, RT16)

**Files:** modify existing `eqee/static/` UI assets and `eqee/web.py`; new `tests/test_receipt_views.py`, `docs/OPERATIONS.md`.

- [ ] Test receipt rendering for accept/reject/abstain, empty states, restart recovery, unauthorized access and stale versions.
- [ ] Show population, admitted/expected support, subgroup coverage, uncertainty components, reason, queue/deadline, actual bytes and CPU, action history and cancellation. Export versioned receipts with provenance.
- [ ] Keep research-demo mode visibly identified. Restrict per-client diagnostics by role; redact sensitive identifiers from ordinary views and logs.
- [ ] Run `python -m unittest discover -s tests -p test_receipt_views.py -v` and browser keyboard/mobile/error-state checks. Gate displayed claims match backend receipts after restart. Commit `feat: explain evaluation decisions and resource use in the UI`.

## Task 11 — Capacity, adversarial and impact qualification (P1; all risks)

**Files:** new `experiments/load.py`, `experiments/adversarial.py`, `experiments/analyze_frontier.py`, `configs/qualification.json`, `docs/QUALIFICATION.md`.

- [ ] Record hardware, CPU/RAM quotas, process count, versions, clock source, metric dimensions and client distribution. Predeclare acceptance targets before running.
- [ ] Stage client counts 10/100/1,000; class counts 2/100/1,000 where supported; bandwidth 1/10/100 Mbps; RTT 10/100/500 ms; loss 0/1/5%. Use pairwise coverage plus worst-case corners instead of an unjustified exhaustive matrix. Distinguish logical-client emulator from independent-host tests.
- [ ] Measure CPU/client, peak and steady RSS, DB/WAL size, queue depth, p50/p95/p99 completion and control latency, timeout/overload rates, wire/application bytes both directions and energy proxies where measurable.
- [ ] Exercise sustained saturation, a 24-hour soak, slow senders, decompression attempts, repeated near-threshold refinement, colluding enrolled groups, revocation, backup restore and disk-full failures.
- [ ] Initial provisional service target on a declared 4-vCPU/8-GB host: queue <=64 jobs, <=2 active CPU jobs, enforced job deadline <=30 seconds, configured worker memory ceiling <=512 MiB each, control endpoint p99 <=250 ms at admitted load. These are design targets to revise explicitly from pilot evidence, not current capabilities; OS enforcement must be tested.
- [ ] Report false accept/reject separately from abstention; compare subgroup and disconnected-client outcomes. For a <1% false-accept claim at one-sided 95% confidence, design independent unacceptable cases and justify the interval/unit of analysis; roughly 299 zero-error independent cases is only the simplest binomial example.
- [ ] Gate no invariant/security bypass in the declared threat model, no unbounded growth, published operating envelope and failures outside it. Commit `test: qualify resource limits and decision risk`.

## Task 12 — Research and release decision (RT15; all evidence)

**Files:** update `docs/PRIOR_ART_CLAIM_CHART.md`, `docs/TRUST_AND_ESTIMAND.md`, `README.md`, `tasksheet.md`, `HISTORY.md`; new `docs/RESEARCH_RESULTS.md`.

- [ ] Compare component and interaction hypotheses against primary literature and relevant patent claims; record differences, counterexamples and remaining uncertainty. Do not label novelty or patentability proven.
- [ ] Run full tests, packaging, evidence integrity and archived reproduction checks on supported OS/Python combinations. Independently review the threat model, assumptions, interval mathematics and negative results.
- [ ] Publish a release only with accurate capabilities, default limits, deployment topology, residual risks and reproducible commands. Mark TRL milestones only from their actual evidence.
- [ ] Gate A failure permits a smaller, honest release; it does not justify selectively reporting favorable cases. Commit the final documented result after review.

## Sequencing, effort and definition of done

Tasks 1–3 -> Tasks 4–7 -> research gate A -> Tasks 8–10 -> Task 11 -> Task 12. Adapter fixture exploration may start during gate A; service implementation waits for stable contracts and recovery. The UI depends on receipts and service behavior. No current user decision is required to write this plan; dataset access, compute budget and deployment ownership become explicit prerequisites for executing later stages.

Rough planning range for one experienced engineer/researcher: 3–5 weeks for core contracts, uncertainty, recovery and initial experiments; another 4–8 weeks for real integration/service/UI/qualification. External data access, mathematical review and independent security review can extend this substantially. This is a planning estimate, not a delivery commitment.

Done means the declared operating envelope is reproduced, the decision contract is correct under documented assumptions, negative results and residual risks are visible, and the implementation survives specified adversarial/recovery tests. It never means “all possible cases” or “patentability established.”
