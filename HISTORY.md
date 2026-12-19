# Action history

This is an append-oriented factual log. Exact content/version chronology is in Git. Tool commit author `Codex Project Assistant <codex@local.invalid>` identifies automated work and does not identify a legal inventor. No human contribution or filing date is inferred.

## 2026-09-15 — Project establishment and first executable slice

1. Read the supplied 18-page disclosure, separating proposals inside it from the user's project-creation request. Initial console extraction hit a Windows Unicode encoding error; UTF-8 extraction succeeded. Visually inspected source pages 4 and 13 to check allocator equations and maturity gates.
2. Recorded the source PDF filename, SHA-256 and page count in `evidence/source_manifest.json`; the original Downloads file was not modified.
3. Inspected project location and found the enclosing Git repository rooted outside this project. Created a dedicated repository in `outputs/EQEE` to keep project history isolated.
4. Wrote architecture and worktree guide. Created baseline commit `19da667` on `main`, then linked `.worktrees/trl3-core` on `codex/trl3-core`. Confirmed the worktree directory is ignored.
5. Checked primary publication/documentation pages for AdaQuantFL, side-information FL compression, CI+KL, Flower and publication US20230214713A1. These are preliminary checks, not an exhaustive novelty search. Logged evidence limits in `docs/PATENT_RESEARCH.md`.
6. Selected a dependency-free local reference simulator before Flower integration. Added threshold-interval abstention, normalized influence checking, versioned inverse actions and total-traffic budgeting as concrete engineering refinements.
7. Wrote core invariant tests; observed expected import failures before implementation. Implemented numeric transport, greedy allocation, capsule admission, quorum and ledger; first 10 tests passed.
8. Wrote demonstration tests; observed missing demo-module failure. Implemented config-driven full/FP16/coupled simulation; all 12 then-current tests passed.
9. Added malformed packet, 10,000-vector numerical and low-evidence-majority checks. All 15 tests passed. Wrote work-package register, benchmark protocol, patent research and source provenance. Committed implementation as `cab8e36`.
10. Ran the smoke experiment from clean commit `cab8e36`: 90 rows, 20 clients, five seeds, six scenarios, three methods. FP16 produced five constructed threshold flips; coupled refinement corrected them with 49 upgrades. Coupled mean total bytes exceeded full precision; recorded the negative efficiency result in `evidence/SMOKE_REPORT.md`.
11. Validated all row byte totals and ledger-chain checks. Preserved raw config, CSV, manifest, summary and action traces under `evidence/initial-smoke/`. Code/source manifest records the execution revision even as documentation evolves.
12. Added continuation instructions and this history; integrated the verified development branch into main using fast-forward. The linked worktree remains available for subsequent tasks. Final verification outcomes are reported with the delivery; no remote or patent filing was created.
13. Added a 500-client healthy-path scalability regression test. Sixteen tests passed. Recorded O(N) reference complexity, O(N * payload) memory retention and seven issues/dispositions in `evidence/SCALABILITY_REPORT.md`; no production SLO inferred.

## Future entry format

Use actual date, task ID, reason, files changed, commands and observed outcomes, commit ID, limitations and next action. Log failed experiments and recovered errors as well as successful work. Never pre-record an experiment or integration as completed.

## 2026-09-16 — Semantic state and failure-locality implementation

1. Continued development in the requested standalone folder `C:\Users\aniru\Documents\EQEE`.
2. Wrote seven state/locality tests first and observed the expected missing-module failure.
3. Implemented `eqee/state.py` with strict schema, matrix, support, calibration and Brier validation; additive aggregation reports excluded support and coverage.
4. Implemented `eqee/locality.py` with a versioned acyclic dependency graph, forward impact closure, reverse recovery scope and interval-aware `le`/`ge` deployment rules.
5. Added `docs/TRUST_AND_ESTIMAND.md` to freeze sample-weighted estimands, selection coverage, initial trust assumptions, fault scope and privacy limitations.
6. Updated T01–T03 to DONE only after focused tests passed. The complete suite passed 23 tests, and Python compilation completed without errors.
7. Added `pyproject.toml` and `docs/IMPLEMENTATION_STATUS.md` so the reference package can be installed and its implementation boundary is explicit.
8. Initialized a local Git repository. Automated staging/commit was blocked because Windows denied creation of `.git/index.lock` in Documents; all files remain present and verified.
9. Wrote eight pipeline/persistence tests first and observed the expected missing-module failure. Implemented canonical state payloads, digest verification, complete-state precision transport, a round controller and SQLite recovery. The first persistence run exposed sandbox-inaccessible temporary directories; fixed the test harness to use the project runtime directory, after which all eight tests passed.
10. Wrote three CLI/config tests first and observed the expected missing-module failure. Implemented strict configuration, `python -m eqee`, a deterministic reference round, example program and operations guide; all focused tests passed.
11. Added security, contribution, changelog, editor configuration and one-command verification files. Full verification passed 34 tests and both JSON CLI commands. Two inaccessible empty folders left by the sandbox's failed `TemporaryDirectory` attempt were excluded from compilation and ignored after automatic cleanup approval was rejected.
12. Direct execution of `examples/quickstart.py` revealed that Python placed `examples/` rather than the project root on `sys.path`. Added a subprocess regression test, reproduced the import failure, then made the example resolve and prepend its project root. The final suite contains 35 tests.

## 2026-09-16 — Research modules, review, and integrated numeric transport

1. Added semantic sensitivity/exhaustive allocator comparison, capability negotiation, SQLite replay storage, optional Ed25519 signing, calibrated arithmetic probes, Q0–Q5 scalar aggregation, bounded recovery selection, and prediction-to-statistics adapters. Extended SQLite recovery with action tags, TTL compensation, checkpoint restore/undo, schema migration, and an injected transaction-write failure test. The later full-suite baseline observed 66 passing tests; the earlier 35-test count is historical.
2. Added scalar benchmark registries and archived v1/v2 numeric experiments. Those versions used proxy/copied ablation rows; they do not establish individual mechanism effects. Initial small-budget accounting and C6 oracle leakage were subsequently found during review. Historical evidence was retained and its limitations recorded in `docs/LOCAL_COMPLETION_AUDIT.md`.
3. Ran five-repetition 10/50/100/500-client scalar sweeps. Replacing repeated recovery sums with incremental updates reduced observed 500-client median from 15,175.0 ms to 4,386.2 ms. These are instrumented single-process harness timings, not network/production results or a proof of linear scaling. Raw files are in `scalability-v2` and `scalability-v3`.
4. Wrote identity/replay regressions and observed failures. Bound each Ed25519 public key to a registered node/group, disallowed cross-node key reuse, tested rotation, rejected malformed reports, and prevented a rejected replay from suppressing a later fresh sequence. Thirty focused admission/pipeline/core checks then passed.
5. Added bounded numeric framing with actual zlib transport, strict expansion limits and complete-frame byte allocation. Connected quantization bounds to RoundController's metric decisions. Tightened exact-field codec and scalar-cardinality checks. Nineteen transport/pipeline/CLI checks passed, including threshold abstention and successful full-precision refinement.
6. Reproduced and fixed challenge bytes exceeding tiny budgets, C6 receiving oracle rather than local information, and duplicate/unmatched paired-statistics input. Added arithmetic allowance to scalar recovery intervals. Five benchmark tests passed at that stage.
7. Replaced copied ablation rows with `protocol_study.py`: independent feature toggles, identical source/fault hashes, measured envelopes, real A2 sum recomputation from stored synthetic examples, locality scopes and compensation checks. Ten benchmark/protocol tests passed. No sensitivity benefit was observed in the exploratory fixture.
8. Ran `python -m eqee.benchmark --config configs/benchmark.json --out evidence/protocol-study-v3` successfully. Archived executed Python sources plus config/source/CSV hashes. Measured outcomes and limitations are in `evidence/PROTOCOL_STUDY_REPORT.md`. The full local project remains in progress; no maturity, novelty or patentability conclusion was made.
9. Full `scripts/verify.ps1` completed with 85 passing tests, successful compilation and both successful CLI commands. Log: `evidence/verification-2026-09-16-v3.txt`. Re-executed the bundle's archived Python source into a new ignored run directory; all four CSV files matched byte for byte, and config/source/artifact hashes verified. Evidence: `evidence/protocol-study-v3/reproduction-check.json`.
10. Inspected current Git state: only the Documents checkout, unborn main and zero HEAD. `git add -- .` failed creating `.git/index.lock`; a specific write-permission grant for `.git` did not remove the denial. No destructive cleanup or permission bypass was attempted. Updated `WORKTREE.md` and task status to record the unfinished commit/worktree requirement.
11. Added `docs/PRIOR_ART_CLAIM_CHART.md` with selected published-claim comparisons and family leads from the inspected sources. Full legal/novelty review remains open. Added the local completion audit so no proxy, historical worktree or incomplete integration is counted as project completion.

## 2026-09-16 — Network fault model and fail-closed input hardening

1. Added `eqee/network.py` with validated seeded delay, per-message loss,
   round dropout, persistent injected dropout, complete trace accounting and
   transport-observable fault-signal delay. Added four invariant tests and the
   `scripts/run_network_sweep.py` 10/50/100/500-client profiler.
2. Ran the network sweep with five repetitions and eight rounds per client
   size. Evidence is in `evidence/network-sweep-v3/` with raw/summary JSON,
   source hashes and artifact hashes. The result is a synchronous link model,
   not a deployment or controller-detection measurement.
3. Reproduced an adversarial large-integer input that raised `OverflowError`
   during state decoding. Numeric conversion paths in state, schema, config,
   decision rules, precision and aggregation now convert overflow to
   `ValueError`; added regression tests. Updated the package version constant
   to `0.3.0`.
4. Checkpoint restore now validates persisted version metadata before applying
   an explicit restore; a malformed-metadata regression test passes. Existing
   checkpoint semantics still permit an explicit restore over later state and
   protect its inverse with version checks.
5. Added `docs/PAPER_DRAFT.md` as an internal, source-linked working paper.
   It reports the executed protocol and network observations, states the
   negative and exploratory findings, and lists the real-workload, matched-spend
   and legal gates still required.
6. Re-ran the full benchmark after the hardening changes as
   `evidence/protocol-study-v4/`; archived-source replay reproduced all four
   CSV files byte for byte (`reproduction-check.json` all true). Added the v4
   report while retaining v3 as historical evidence.
7. Added `SQLiteKeyRegistry` for restart-persistent Ed25519 public-key
   provisioning and retirement. Restart/retirement tests pass; distributed
   enrollment, HSM protection and authenticated transport deployment remain
   open.
8. Final local verification `scripts/verify.ps1` passed 97 tests in 21.512 s,
   compiled `eqee` and `examples`, and returned successful `validate-config`
   and `quickstart` JSON. Log: `evidence/verification-2026-09-16-v4.txt`.
9. Refreshed the protocol bundle after all final code changes as
   `evidence/protocol-study-v5/`; its archived-source replay again matched all
   four CSV files byte for byte. Added the v5 report and retained v3/v4 as
   historical snapshots.
10. Added `docs/INVENTION_DISCLOSURE_DRAFT.md`, mapping candidate technical
   elements to implementation and evidence while leaving human inventorship,
   ownership, jurisdiction and legal claim strategy unfilled.
11. Refreshed the final protocol bundle as `evidence/protocol-study-v6/` after
   quorum/replay hardening; archived-source replay again matched all CSV files
   byte for byte.
# 2026-09-16 — Reference console 0.4.0 and red-team pass

Final review follow-up: a second agent reproduced large-certificate overflow
and replay-exception identity suppression. Both were fixed after observing
failing regressions, and the reviewer independently confirmed both corrections.
The resulting full suite passed **118 tests in 12.364 s**
(`evidence/verification-ui-v3.txt`); the restarted current-source server passed
the 128-case HTTP matrix again (`ui-http-matrix-v2.json`). Current scientific
source is archived in `protocol-study-v8`; prior v7 is retained as a snapshot.

- Added the local console, packaged static assets, bounded HTTP API and Windows
  launcher. User's explicit UI instruction superseded the original deferral.
- Reproduced and fixed digest, aggregation, replay, quorum, signature-depth and
  scalar numerical stability failures; added adversarial regression tests.
- Profiled the threshold workload and added a bounded immutable decode cache;
  the measured 500-client trial decreased from 68.4 s to 2.0 s with identical
  bytes, actions and decisions. Per-report admission remains active.
- Full verification passed 116 tests in 12.252 s, compilation and both CLI
  checks (`evidence/verification-ui-v2.txt`). Executed 128 HTTP boundary trials.
- Browser-tested healthy/threshold/fault/budget workflows, history, JSON export
  and a narrow-screen layout. Inspected the actual downloaded JSON file.
- Archived protocol-study-v7 and replayed its archived source: all CSV hashes
  matched. Fixed invalid trailing escape syntax in v4–v6 comparison JSON only.
- Git index-lock writes remained denied after specific metadata grants; wheel
  build failed on temporary-directory permissions. Neither is recorded as done.
- See `evidence/RELEASE_0_4_REVIEW.md` for the release scope and unresolved gates.
# 2026-09-16 — GitHub publication preparation

- User authorized creating a GitHub repository and uploading the project.
  Private visibility selected for the research project; no open-source license
  or public disclosure was inferred.
- Connected GitHub account verified as `bnssaanirudh`. GitHub CLI is absent,
  command-line credentials are unavailable, and local Git still cannot create
  `.git/index.lock` after write grants. GitHub browser sign-in is required to
  create a repository; connected repository tools do not expose creation.
- Audited 340 initial files (4.4 MB): no matches for the checked private-key,
  GitHub-token, AWS-key or API-key patterns. This is a pattern scan, not a proof
  that every possible secret is absent. Runtime/generated files are excluded.
- Added pinned-action GitHub CI for Python 3.11/3.12 on Windows/Linux, testing,
  CLI checks, evidence hashes and wheel/UI-asset validation. CI has not run on
  GitHub yet. Preserved `evidence/**` bytes with `.gitattributes` and expanded
  credential-file ignores.
- Local preflight passed 118 tests in 7.250 s and validated 199 archived hashes.
  Log: `evidence/verification-github-preflight.txt`. Repository creation/push is
  still pending browser sign-in; no remote success is claimed.
# 2026-09-16 — Upload to the user-supplied GitHub repository

- User explicitly supplied `https://github.com/bnssaanirudh/EQEE.git` and
  requested all project files there. The destination was an empty public
  repository; its visibility was preserved as supplied.
- Created initial README commit `16f3cea022dc7178c8fb6616eb923a74fc7960e8`,
  then full snapshot `c64ca57f76a8d81ee7dd6a65766f53019337c097`, using the
  authenticated GitHub connector because local Git metadata writes remain
  blocked. Advanced `main` without force.
- Compared the remote recursive tree against the local inventory: **all 345
  file paths and Git blob hashes matched exactly**. Included source, UI, tests,
  CI, task sheet, history and historical research evidence. Excluded ignored
  environments, caches, temporary databases, build outputs and credentials.
- Immediately before upload, 118 local tests passed in 12.087 s, with
  compilation and CLI checks successful. CI run `35126189768` started for the
  full snapshot; final remote results are recorded separately after completion.
- Remote publication does not certify the remaining research/TRL requirements
  or repair the local Git index/worktree permissions.
- CI run `35126189768` subsequently completed successfully in all four jobs:
  Python 3.11/3.12 on Windows and Linux. Tests, compilation, CLI checks, archived
  evidence hashes, source/wheel builds and packaged UI asset checks all passed.
  Evidence: `evidence/github-publication.json`. Package building is therefore
  verified on GitHub runners, despite the local temporary-directory restriction.

## 2026-09-17 — Red-team assessment and enhancement plan

- Audited decision validity, trust, stability, scaling, server load, bandwidth,
  security, privacy, impact and research novelty. New report:
  `docs/RED_TEAM_ASSESSMENT_2026-09-17.md`.
- Ran deterministic probes in `evidence/redteam-2026-09-17/probes.py` and
  saved results with source hashes. Confirmed all 80 control and 560 ablation
  references in v8 accept; four unsigned reports decode before rejection;
  validly signed fabricated statistics pass the honest-source trust boundary;
  and admitted-population acceptance can differ from registered-population truth.
- Wrote enhanced design and a 12-task implementation plan under
  `docs/superpowers/specs/` and `docs/superpowers/plans/`. These are proposed
  changes, not completed features. No production source or historical evidence
  was modified. No new load/capacity, patentability or distributed-readiness
  claim is made. New audit artifacts have not been uploaded to GitHub.

## 2026-09-17 — Implement and verify red-team foundations

- Added immutable contract, uncertainty and receipt modules and a synchronous authenticated controller adapter; missing registered population can now force abstention.
- Moved required authentication before hashing/decoding; bounded report count, capsule metadata and aggregate bytes.
- Added separately tested incremental reduction and deterministic action planning components. They are not yet wired into the study control loop.
- Added a SQLite transactional report/version/budget/outbox component. A real subprocess exit during reservation leaves no partial spend after restart.
- Added unacceptable and near-threshold rejection scenarios to the protocol and UI. Independent original-example oracle studies preserve abstentions and negative byte findings.
- Final local suite: 156 tests passed in 10.019 seconds. Compilation, quickstart and 283 archived source/artifact hash checks passed. Evidence: `evidence/trl4-progress/tests.txt`, `evidence/decision-oracle-v2/`.
- Flower/qualification dependency installation failed on pip metadata filesystem permissions after granted project access. No framework or real-workload execution is claimed. TRL 4 remains open.
- User requested publication of all updates; preparing a fast-forward GitHub commit through the authenticated connector, preserving remote history and excluding ignored runtime/environment files.

## 2026-09-18 — Authenticated durable laboratory rounds

- Continued from published commit e6121f5152ab01d6d73f2baaa9b001a6728a5c80, whose four CI jobs passed.
- Used the existing enhancement plan; local Git metadata remains blocked, so changes stay in the requested Documents project and are published through the authorized GitHub connector.
- Implemented signed ingestion with persistent report versions, bounded application-byte reservation, immutable runtime context, restart evaluation and immutable terminal receipts. Added checks for unsupported bounded-loss contracts and orchestration integer domains before durable writes.
- Independent review found a pending-acknowledgment replay gap after commit; fixed it and exercised it with a real post-commit process exit and identical retry.
- Ran 100 signed synthetic clients through reserved/versioned/outbox/committed process exits. All four recovered without double-spending, at 111,980 application bytes each, and preserved identical receipts across restart. Public-key-only fixture and exact source snapshots are archived; private keys and runtime databases are excluded.
- Added read-only ledger summaries to the local console. Browser Refresh ledger displayed registered population, 1,600/1,600 support, saved decision, interval and byte count.
- 165 tests passed in 24.593 seconds; 329 archived evidence hashes passed. CI now also executes the 100-client recovery experiment.
- Normal Flower installation was retried after session permission was granted; pip metadata writes still failed with Errno 13. TRL 4 remains incomplete, as documented in docs/TRL4_PROGRESS.md. No synthetic-to-real workload substitution was made.

## 2026-12-19 — Integrated incremental/planner durable recovery and Gate A pilot

- Cloned repository cleanly to `feat/integrated-recovery-and-frontier` from `a0071f5`.
- Fixed shadowed test imports in `tests/test_admission_security.py` and `tests/test_transport.py` (`from tests.test_pipeline` -> `from test_pipeline`), resolving conflicts when another package installs a top-level `tests` package in site-packages.
- Extended `eqee/incremental.py` (`ContributionTree`) with outward-rounded per-node codec error bound propagation and binary64 rounding bounds across all four metrics (`accuracy`, `mean_loss`, `brier_score`, `expected_calibration_error`).
- Extended `eqee/round_store.py` with additive `round_meta` and `action_meta` tables (keeping legacy v1 DB compatibility), O(1) `contribution(contract, node)` lookup, `schedule_action`, `complete_action_report` (with unused byte reservation refund and idempotency), `cancel_round`, and two new crash checkpoints (`action_reserved`, `action_completed`).
- Integrated `ContributionTree`, `FailureLocalityGraph`, and `eqee/planner.py` (`choose`) into `eqee/orchestrator.py` (`DurableRound`): O(1) duplicate/version lookup in `ingest()`, witness-mismatch quarantine option, `plan_recovery()` for `PRECISION_UPGRADE` and `REEVALUATE_FIELDS` (refusing missingness-only rounds), `apply_recovery_response()`, `cancel()`, and `evaluate_current()`.
- Enriched `eqee/receipt_view.py` and `eqee/static/app.js` with tenant/round/epoch provenance, round state, exclusion count (without leaking client identifiers), uncertainty components, CPU seconds, and recovery action counts, preserving legacy v1 schema compatibility.
- Added `data/manifests/sklearn_local_v1.json`, `experiments/decision_frontier.py`, and `tests/test_real_prediction_fixture.py` for the CPU-local Research Gate A pilot on bundled BSD-3-Clause `scikit-learn` datasets (`breast_cancer`, `digits`; zero network download; explicitly NOT a substitute for TRL 4 Flower workloads).
- Archived 300-trial 5-seed pilot in `evidence/decision-frontier-v1/` and extended `scripts/check_evidence.py` to verify `decision-frontier-v*`:
  - Zero false accepts and zero false rejects across all 3 policies (`60` acceptable, `40` unacceptable per policy).
  - `eqee_selective`: `100%` decision coverage (`0` abstentions), `12,690.69` mean bytes (**+8.55%** vs `full_f64_zlib` at `11,691.18` B; **-4.78%** vs `fixed_f16_uniform` at `13,328.25` B).
  - Near-threshold (`near_accept` / `near_reject`): `eqee_selective` cut bytes by **26.3%** / **20.1%** vs `fixed_f16_uniform` (`0.6` / `0.55` vs `5.0` / `3.5` upgrades), but remained **+4.4%** / **+4.1%** above `full_f64_zlib` due to per-action framing overhead.
  - Runtime fault (`good_runtime_fault`): `eqee_selective` achieved `100%` coverage (`20/20` recovered with `2.0` `REEVALUATE_FIELDS` actions, `14,427.1` B) vs `0%` coverage (`20/20` abstained) for both non-recovering baselines.
- Re-ran `experiments/durable_recovery_study.py --clients 100 --out runs/verify-recovery-v2`: all four crash boundaries (`reserved`, `versioned`, `outbox`, `committed`) passed in `0.57–0.83 s` each with `111,980` bytes and identical restart receipts.
- Final verification: `173` tests passed in `34.279 s`, `compileall`, `validate-config`, `quickstart`, and `373` archived evidence hashes passed. TRL 4 remains open (Flower not installed; FEMNIST/CIFAR-10/Shakespeare, multi-host tests, and matched-cost large-state studies remain open).
