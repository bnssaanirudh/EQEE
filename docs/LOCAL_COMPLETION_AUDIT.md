# Local completion audit — 2026-09-16

The project is **not complete**. This audit preserves the full source-plan scope.
Working modules and passing unit tests are not substitutes for the remaining
integration, experimental, and deployment requirements.

Release 0.4.0 adds the requested local UI and a red-team pass: 118 tests,
128 HTTP trials, browser workflow verification and archived protocol v8.
The refinement cost was profiled and reduced with bounded decoding reuse
(500-client single trial 68.4 s to 2.0 s); repeated admission remains quadratic.
See `evidence/RELEASE_0_4_REVIEW.md`. These completed pieces do not close the
unimplemented framework, full-baseline or durable-orchestration requirements.

| Requirement | Current evidence | Remaining work / boundary |
|---|---|---|
| Project directly in Documents | `C:\Users\aniru\Documents\EQEE` | Git commit/worktree status must be verified separately; original workspace history does not establish history in this folder. |
| Typed statistics and exact counts | `state.py`, `precision.py`, state/transport tests | Expand adversarial shape/numeric-boundary coverage; compressed framing now enforces scalar sizes and count codecs. |
| Sensitivity and measured coding cost | `sensitivity.py`, `transport.encode_transport` | Three-field exhaustive selection uses actual complete zlib frames; large-schema allocator and broader semantic tests remain. |
| Signed, bounded, replay-resistant admission | `signing.py`, `replay.py`, `pipeline.py`, admission tests | `SQLiteKeyRegistry` now persists provisioned node/group keys and retirement across restart. Distributed enrollment, cross-process refresh and authenticated transport remain. |
| Numeric intervals reach decisions | `transport.py`, `pipeline.py`, threshold regression | Honest-encoder certificates only; sampling uncertainty and untrusted certificate verification remain. |
| Witness calibration and localization | `witnesses.py`, `witness-matrix-v1.json` | Arithmetic fixture has 400 detected faults and 100 accepted controls. Repeating the same f64 probe is not cross-hardware calibration; component deviations are not unique causal attribution. |
| Q0–Q5 aggregation | `aggregation.py`, hand-calculated and low-evidence tests | Full collusion/skew/dropout matrix remains. Q5 changes a population estimand if used as metric weights; runtime quorum and sample-weighted metrics remain distinct in the main pipeline. |
| Coupled A1 and A2 | `protocol_study.py`, protocol tests and v6 bundle | A1 requests full-precision loss; A2 actually recomputes sums from stored client examples. Real model dependency execution and durable orchestration remain. |
| A3–A5 and reversible actions | `actuation.py`, `persistence.py`, advanced persistence tests | Selector, mutation tags, TTL and checkpoints exist. Tags alone do not implement a durable integrated A3–A5 controller. More crash/concurrency cases remain. |
| C0–C7 / A0–A6 | `benchmark.py`, `protocol_study.py` | A0–A6 now execute feature toggles. Scalar C1/C4/C5/C6 remain explicitly labeled proxies; complete compression baseline gate remains open. |
| Decisive held-out study | v1/v2 scalar results; v6 executed protocol runs | Common byte ceilings differ from matched actual spend. Reused seeds and constructed faults support exploratory mechanism checks, not independent confirmation. Full paired budget/coverage study remains. |
| Flower / three trained workloads | Framework-neutral `adapters.py` and diagnostics | No Flower strategy, CNN/ResNet/LSTM training or dataset experiment is implemented. Python environment currently lacks torch and flwr. Their absence does not prevent writing more adapter/partition tests locally. |
| Calibration/minority stress | Prediction adapter supports 100 classes and 50 bins | Dataset partition leakage checks and real minority-class stress remain. |
| Scalability and network | Scalar 10/50/100/500-client sweeps; `eqee.network`; `evidence/network-sweep-v3` | Network sweep is a synchronous seeded link model with fixed messages and transport-observable missingness. Scalar v2/v3 timings predate integrated protocol runs; end-to-end recovery currently reevaluates the aggregate after each refinement; possible quadratic cost must be profiled. Real queues, retries, process RSS and heterogeneous hosts remain. |
| Research dossier / paper | Prior-art source review, claim chart, `docs/PAPER_DRAFT.md`, `docs/INVENTION_DISCLOSURE_DRAFT.md`, measured raw bundles | Human inventorship, dated contribution record, ownership, jurisdiction/counsel and publication-ready figures remain external or future work. |
| TRL 5–9 | No deployment evidence | Independent hosts, institutional partners, external review and sustained operations are external gates. |

## Evidence corrections

- `heldout-synthetic-v1` and `heldout-synthetic-v2` contain copied ablation rows.
  Their labels already called them proxies, but they do not establish ablation
  effects and must not be cited as such.
- Their scalar C6 adaptive choice used the global oracle's distance to the
  threshold. Current code uses only each client's own statistics. Historical
  files are retained, not silently rewritten.
- Their source snapshots were not archived; current-source hashes cannot be
  retroactively assigned to those runs. New v5 bundles archive executed Python
  sources and record config, source, and CSV hashes.
- Initial scalar benchmark timing improvements concern that specific harness;
  they do not establish O(N) end-to-end protocol scaling.
- The full project will require a requirement-by-requirement final audit after
  these gaps are resolved. No goal completion is recorded here.
