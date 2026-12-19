# EQEE task sheet

Updated: 2026-09-16. Owner names are role assignments, not invented people.
Status: **project established; reference prototype implemented; TRL 3 not yet certified**.
Scope authority: user's project-creation request. Technical source: supplied 18-page EQEE disclosure.

## Working rules

- DONE requires an artifact and observed verification. PARTIAL means only listed subcomponents exist.
- OPEN tasks are planned work, not features implied by empty directories.
- Each implementation task: write invariant tests, observe failure, implement, rerun, update history, commit.
- Record commands, raw results, config/source hashes and limitations. Keep negative outcomes.
- Never mark patent novelty, measured gains, legal clearance or TRL maturity from code existence alone.

## Completed foundation

- [x] GH-01 Publish the complete reference snapshot to the user-supplied
  `bnssaanirudh/EQEE` repository; all 345 remote file hashes matched the local
  inventory at commit `c64ca57f76a8d81ee7dd6a65766f53019337c097`.
  Local Git/worktree permissions remain a separate open item.

- [x] UI-01 Local console: scenario/ablation controls, validated API, results,
  trace, session history and JSON export. Evidence: 118-test log and
  `evidence/ui-http-matrix-v2.json` (128 HTTP trials).
- [x] RT-01 Reproduce and fix coordinator, scalar-weighting, signature and
  replay boundary failures. Evidence: `tests/test_redteam.py` and
  `evidence/RELEASE_0_4_REVIEW.md`.
- [x] PERF-01 Profile repeated decoding; add bounded content cache while
  retaining per-evaluation admission. Same 500-client trace: 68.4 s to 2.0 s
  in single local measurements. Worst-case repeated admission remains quadratic.
- [ ] RELEASE-01 Git commit/linked worktree and wheel build remain blocked by
  local filesystem permission failures; source execution is verified. Remote
  commits and wheel builds are now verified on all four GitHub CI jobs; only
  the local Git/worktree and local build restrictions remain in this item.

- [x] P0-01 Read all 18 source pages; hash source and visually inspect key architecture/TRL pages. Evidence: `evidence/source_manifest.json`.
- [ ] P0-02 Standalone repository exists; the historical linked worktree was in the original Codex location. Verify and complete a committed linked worktree in Documents. Evidence: `WORKTREE.md`, current `git worktree list`.
- [x] P0-03 Record architecture, threat assumptions, additions and benchmark design. Evidence: `docs/`.
- [x] P0-04 Implement four numeric codecs plus exact uint64 counts; explicit encoded sizes and numeric error bounds. Evidence: `eqee/codec.py`, codec tests.
- [x] P0-05 Implement digest/challenge/freshness/replay checks and application evidence quorum with normalized influence and coverage gates. Evidence: `eqee/evidence.py`.
- [x] P0-06 Implement in-memory versioned ledger with idempotency and conflicting-inverse rejection. Evidence: `eqee/recovery.py`.
- [x] P0-07 Implement synthetic 20-client, five-seed smoke harness with full/FP16/coupled modes and application-byte accounting. Evidence: `eqee/demo.py`, `configs/smoke.json`.
- [x] P0-08 Add preliminary source-linked patent research and scientific falsification criteria. Evidence: `docs/PATENT_RESEARCH.md`.
- [x] P0-09 Run 500-client scalability smoke and record complexity/issues. Evidence: `tests/test_demo.py`, `evidence/SCALABILITY_REPORT.md`.
- [x] P0-10 Implement validated semantic evaluation state, support-aware aggregation, failure-locality DAG and interval decisions. Evidence: `eqee/state.py`, `eqee/locality.py`, `tests/test_state_locality.py`.
- [x] P0-11 Implement canonical payloads, complete-state precision transport, coordinator pipeline, SQLite ledger and runnable CLI. Evidence: `eqee/schema.py`, `precision.py`, `pipeline.py`, `persistence.py`, `cli.py`, and 11 focused tests.

## Work package register

Estimates are planning ranges in focused engineer-days, exclude dataset access and experimental runtime, and are not delivery promises. RP = research engineer; SE = systems engineer; PI = research lead; IP = human inventor with patent professional.

| ID | WP / priority | Status | Owner | Depends on | Effort | Deliverable and exact exit criterion |
|---|---|---|---|---|---|---|
| T01 | WP1 / P0 | DONE | RP | P0 | 2–4 | `eqee/state.py` implements loss/count, confusion matrix, class support, calibration count/sum and Brier sums. Cross-field constraints reject count mismatches, invalid dimensions/ranges, NaNs and unsupported schema versions. |
| T02 | WP1 / P0 | DONE | RP | T01 | 2–3 | `eqee/locality.py` implements versioned DAG, cycle rejection, dependency closure, recovery scope and interval threshold semantics. Hand-calculated state, graph and threshold fixtures pass. |
| T03 | WP1 / P0 | DONE | PI | T01 | 1–2 | `docs/TRUST_AND_ESTIMAND.md` freezes sample-weighted estimands, admission coverage, trust/fault assumptions and privacy leakage inventory. Runtime validity is separated from performance aggregation. |
| T04 | WP2 / P0 | PARTIAL | RP | T01,T02 | 3–5 | Sensitivity, exhaustive tiny-case comparison, exact-field floors and actual raw/zlib complete-frame budget selection are implemented and tested. Broader constrained semantic/large-state experiments remain. |
| T05 | WP2 / P0 | PARTIAL | RP | T04 | 2–3 | 10,000 vectors across four codecs and 10,000 binary semantic-state round trips verified. Binary/multiclass/100-class prediction fixtures and numeric pipeline threshold tests exist. Broader constrained-budget/extreme-value semantic sweeps remain. |
| T06 | WP3 / P0 | PARTIAL | SE | T01 | 2–4 | Canonical/numeric payload binding, expansion limits, persistent SQLite replay and standalone capability negotiation are implemented. Network capability handshake and multi-process/adversarial protocol integration remain. |
| T07 | WP3 / P1 | PARTIAL | SE | T06 | 2–4 | Ed25519 signing, canonical verification, registered node/group binding, retirement/rotation and impersonation regressions pass. `SQLiteKeyRegistry` now persists local provisioning/retirement; cross-process enrollment, HSM policy and end-to-end authenticated transport remain. Signatures prove authorship/integrity, not private-data truth. |
| T08 | WP4 / P0 | PARTIAL | RP | T02,T06 | 3–5 | FP16/FP32/f64 arithmetic operators and preprocessing/order/seed faults implemented. A 500-probe synthetic confusion matrix is archived. Cross-runtime held-out calibration and real model probes remain; repeated identical f64 controls are not hardware calibration. |
| T09 | WP5 / P0 | PARTIAL | RP | T03,T06,T08 | 3–5 | Q0–Q5 scalar implementations share coverage/group/normalized influence gates and pass analytic and low-evidence tests. Protocol evidence weights affect runtime votes separately from population metrics. Full collusion, non-IID, skew and missingness matrix remains. |
| T10 | WP6 / P0 | PARTIAL | SE | T02,T04,T09 | 3–5 | Integrated synthetic protocol binds witness risk to field policy, performs lossless A1 and actual scoped A2 sum recomputation with byte/action limits. Separate selector has hysteresis. Durable unified orchestration, model computation graph and heterogeneous metric recovery remain. |
| T11 | WP6 / P0 | PARTIAL | SE | T06,T10 | 3–5 | SQLite restart/version/idempotency/inverse checks, A1–A5 tags, TTL, checkpoints, migration and injected write-boundary rollback tests pass. Process-crash/concurrency coverage, audited metadata and integrated action semantics remain. |
| T12 | WP7 / P0 | PARTIAL | RP | T05,T08,T09,T10 | 4–6 | One config runs Q0–Q5, scalar C registries, full protocol and independently executed A0–A6 toggles with identical state/fault hashes. Scalar C1/C4/C5/C6 still proxies; full compression implementations and broader fault scenarios remain. |
| T13 | WP7 / P0 | PARTIAL | RP | T12 | 2–4 | Twenty-seed scalar and exploratory protocol bundles archived, including final current-source `evidence/protocol-study-v6` with byte-for-byte archived replay and negative byte/sensitivity findings. Decisive independent held-out, matched-spend/coverage study remains; common ceilings and reused constructed seeds do not satisfy it. |
| T14 | WP7 / P1 | PARTIAL | RP | T01,T06,T12 | 4–7 | Framework-neutral prediction adapter and dependency diagnostics implemented. Flower strategy, CNN/ResNet/LSTM adapters and natural/Dirichlet partitions remain local development work. Real dataset/100-client runs require dependencies/data/compute. |
| T15 | WP7 / P1 | PARTIAL | RP | T14 | 2–4 | Prediction fixtures cover 100 classes, 15/50-bin calibration and Brier statistics. Actual CIFAR-100 minority stress and partition/training/test separation checks remain. |
| T16 | WP7 / P1 | PARTIAL | SE | T11,T14 | 3–5 | Scalar 10/50/100/500-client sweeps record p50/p95/p99, CPU, Python allocation peaks and application bytes. A current-source seeded network harness records delay p50/p95/p99, loss/dropout, application bytes and transport-observable injected-fault delay (`evidence/network-sweep-v3`). These remain synchronous local models: integrated recovery profiling, real queues/retries, process RSS and heterogeneous hosts remain. |
| T17 | WP8 / P0 | PARTIAL | PI,IP | P0-08 | 3–8 | Claim-element search in patents and non-patent literature; inspect families/claims and adjacent recovery/precision control. Record search strings, dates, passages and uncertain matches. No novelty conclusion from abstract-only review. |
| T18 | WP8 / P1 | PARTIAL | PI,IP | T13,T17 | 3–5 | `docs/INVENTION_DISCLOSURE_DRAFT.md` maps candidate elements to code/tests/evidence and alternative embodiments. Actual inventors, dated contributions, ownership, jurisdiction and counsel claim strategy remain required. |
| T19 | WP8 / P1 | PARTIAL | PI | T13,T15 | 3–5 | `docs/PAPER_DRAFT.md` reports actual protocol/network observations, negative sensitivity result, ablations, limitations and reproduction commands. Real workloads, matched-spend confidence intervals, complete baselines and publication-ready figures remain. |
| T20 | TRL5–6 / P2 | OPEN | SE | T11,T16 | 10–20 | Heterogeneous multi-host deployment, persistent recovery, API versioning, restart/load/adversarial tests. Validate on 10–30 independent hosts before larger emulation. |
| T21 | TRL7–9 / P2 | OPEN | PI,SE | T18,T20 | Separate plan | Institutional pilot, independent operators, security review, operational SLOs and sustained incident evidence. Requires real deployment access and partner commitments. |

## Next execution sequence

1. T04–T05: connect semantic fields to sensitivity and byte-budget allocation.
2. T06–T10: bind payload evidence, calibrate witnesses and implement real locality-scoped A1/A2 recovery.
3. T11–T13: durable reversible actions and the decisive controlled experiment.
4. T14–T19: real workloads, technical-effect evidence and disclosure preparation.
5. T20–T21: maturity beyond the lab only after access and earlier gates exist.

## Maturity checklist

- [x] Concept and bounded architecture recorded (TRL-2 foundation).
- [x] At least 20 logical clients in a runnable local demonstration.
- [x] Historical 35-test/90-smoke-run foundation preserved; new protocol study has 640 executed control/ablation runs. Latest full test count is recorded in `HISTORY.md` after execution.
- [ ] Full TRL 3: 10,000 vectors, >=3 semantic state types, all witness faults, low-evidence-majority and legitimate non-IID cases, automated A1+A2, inverses for all actions.
- [ ] TRL 4: real federated framework, three workloads, >=100 clients, all specified baselines/ablations, crash/restart recovery and reproducible figure bundles.
- [ ] TRL 5–6: relevant heterogeneous multi-host tests and persistent prototype demonstration.
- [ ] TRL 7–9: real operational pilot, qualification and sustained deployment evidence.

## Decisions still requiring external information

Patent jurisdiction; actual human inventors and their dated contributions; available GPU/compute budget; dataset access/licensing; institutional deployment partners. These do not block local reference development. No identity, ownership or filing-date facts have been invented.

## Planned enhancement phase — 2026-09-17 red-team review

Assessment: `docs/RED_TEAM_ASSESSMENT_2026-09-17.md`.
Design: `docs/superpowers/specs/2026-09-17-eqee-enhanced-design.md`.
Execution detail: `docs/superpowers/plans/2026-09-17-eqee-enhancement-plan.md`.

- [x] Perform source-level red-team assessment and reproducible boundary probes.
- [x] Write enhanced design, risk register and staged implementation plan.
- [x] Add independent acceptable/unacceptable decision oracles; 48-case source-hashed boundary study.
- [ ] Implement explicit population contracts and separate uncertainty bounds.
- [ ] Authenticate before decoding and enforce aggregate resource caps.
- [ ] Implement incremental versioned reductions and transactional round recovery.
- [ ] Implement resource-costed actions and complete wire accounting.
- [ ] Pass research gate A against strong baselines on real prediction fixtures.
- [ ] Build bounded service, real federated adapters and receipt-based UI.
- [ ] Qualify network faults, adversarial clients, load, retention and subgroup impact.
- [ ] Review research claims and release only within the measured operating envelope.

### 2026-09-17 implementation slice

- [x] Contract, uncertainty and receipt APIs plus synchronous controller adapter tested.
- [x] Authentication before decode, bounded capsules, report count and aggregate byte caps tested.
- [x] Standalone incremental contribution tree: 1,000 replacements compared to batch reference.
- [x] Standalone deterministic resource/cause/version-aware action planner tested.
- [x] Transactional report/version/reservation/outbox store with real process-exit rollback tested.
- [x] UI and coupled benchmark include genuinely unacceptable model scenarios.
- [ ] Integrate incremental/planner/store components into the full authenticated recovery loop.
- [ ] Install and execute real federated framework, datasets and qualification suite; local package installation denied.

Full status and remaining TRL gates: `docs/TRL4_PROGRESS.md`.

### 2026-09-18 authenticated recovery integration

- [x] Integrate authenticated ingestion with signed sequence versions, durable byte reservations, context binding and immutable final receipts.
- [x] Execute four real process-crash boundaries with 100 signed logical clients; preserve source/fixture/receipt hashes in `evidence/durable-recovery-v1/`.
- [x] Add read-only persisted receipt summaries to the console; browser interaction verified.
- [x] Verify 165 tests and 329 archived evidence hashes locally.
- [ ] Connect the incremental reducer, action planner and actual remote selective reevaluation to this durable round lifecycle. (Update 2026-12-19: incremental reducer, action planner, durable action scheduling/reconciliation, and local witness-quarantine `REEVALUATE_FIELDS` are now integrated in `DurableRound`; remote networked worker execution remains open.)
- [ ] Complete original real-workload, baseline and figure requirements; do not mark TRL 4 complete from the recovery experiment.

### 2026-12-19 integrated durable recovery and Gate A pilot

- [x] Fix shadowed `tests.test_pipeline` imports in two test modules so discovery succeeds alongside site-packages `tests`.
- [x] Integrate outward-rounded codec error bounds and all-metric rounding bounds into `ContributionTree` (`eqee/incremental.py`).
- [x] Add O(1) `contribution()`, additive `round_meta`/`action_meta`, `schedule_action()`, `complete_action_report()`, `cancel_round()`, and `action_reserved`/`action_completed` crash tests to `RoundStore`.
- [x] Integrate `ContributionTree`, `FailureLocalityGraph`, and `planner.choose()` into `DurableRound` (`eqee/orchestrator.py`) with restart recovery and byte refund reconciliation.
- [x] Enrich read-only persisted receipt summaries in `eqee/receipt_view.py` and `eqee/static/app.js` (keeping v1 ledger compatibility).
- [x] Execute 300-trial 5-seed local Research Gate A real-prediction pilot (`experiments/decision_frontier.py`, `evidence/decision-frontier-v1/`) preserving negative byte findings vs `full_f64_zlib` (`+8.55%` overall) alongside selective gains vs `fixed_f16_uniform` (`-4.78%` overall; `-26.3%` / `-20.1%` near-threshold) and `100%` vs `0%` availability on runtime faults.
- [x] Verify `173` tests, `373` archived evidence hashes, CLI checks, and 100-client crash recovery (`runs/verify-recovery-v2`).
- [ ] Remote worker execution, Flower integration, FEMNIST/CIFAR-10/Shakespeare workloads, large-state compression regimes where numeric bytes dominate framing, and publication-ready figure bundles remain open.
