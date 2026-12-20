# EQEE-X Aegis Private Task Register

Status: **PRIVATE — DO NOT PUSH TO PUBLIC `bnssaanirudh/EQEE`**.  
Assigned scope: **Phases 01–08 (C01–C160)**. C94, C123, C134, C148, C151 **PARTIAL**; 0 **BLOCKED**; 0 **OPEN**.  
Base HEAD: `5ddbaead02d41c1e2276063ceb7e7b1236d6e152` · Branch: `private/eqee-aegis-phase08`.  
Historical T01–T21 tickets in `tasksheet.md` are preserved untouched.

| ID | Status | Phase | Deliverable / Evidence |
|---|---|---|---|
| C01 | DONE | 01 | Preflight, privacy check, baseline.json (173 baseline tests OK) |
| C02 | DONE | 01 | docs/AEGIS_TASK_REGISTER.md, AEGIS_HISTORY.md, source_manifest.json (test_aegis_c02.py OK) |
| C03 | DONE | 01 | aegis_canonical.py canonical_bytes, parse_canonical (test_aegis_c03.py OK) |
| C04 | DONE | 01 | aegis_canonical.py fraction_pair, parse_fraction, digest (test_aegis_c04.py OK) |
| C05 | DONE | 01 | aegis_types.py Interval, intersect, scale_interval, add_intervals (test_aegis_c05.py OK) |
| C06 | DONE | 01 | aegis_types.py Limits, DecisionStatus, validate_id (test_aegis_c06.py OK) |
| C07 | DONE | 01 | aegis_contract.py ShardSpec, validate_partition (test_aegis_c07.py OK) |
| C08 | DONE | 01 | aegis_contract.py FieldSpec, validate_fields (test_aegis_c08.py OK) |
| C09 | DONE | 01 | aegis_constraints.py Term, Constraint, compile_constraints (test_aegis_c09.py OK) |
| C10 | DONE | 01 | aegis_contract.py EvaluationContractV1, contract_id (test_aegis_c10.py OK) |
| C11 | DONE | 01 | aegis_contract.py from_legacy adapter (test_aegis_c11.py OK) |
| C12 | DONE | 01 | aegis_frames.py FrameHeader validation (test_aegis_c12.py OK) |
| C13 | DONE | 01 | aegis_frames.py encode_frame / decode_frame (test_aegis_c13.py OK) |
| C14 | DONE | 01 | aegis_frames.py + signing.py verify_bytes Ed25519 envelope (test_aegis_c14.py OK) |
| C15 | DONE | 01 | aegis_constraints.py constraint_bounds (test_aegis_c15.py OK) |
| C16 | DONE | 01 | aegis_constraints.py classify conjunction (test_aegis_c16.py OK) |
| C17 | DONE | 01 | aegis_constraints.py cells_with_missing (test_aegis_c17.py OK) |
| C18 | DONE | 01 | aegis_constraints.py exact accuracy & clipped loss (test_aegis_c18.py OK) |
| C19 | DONE | 01 | test_aegis_c19.py brute-force oracle: 400 trials, 802 constraints, false_PASS=0 |
| C20 | DONE | 01 | aegis_cli.py demo, AEGIS_PHASE01_REPORT.md (test_aegis_c20.py OK) |
| C21 | DONE | 02 | aegis_commitment.py BlockDescriptor, prefix_interval (test_aegis_c21.py OK) |
| C22 | DONE | 02 | aegis_commitment.py commit_block reverse SHA-256 chain (test_aegis_c22.py OK) |
| C23 | DONE | 02 | aegis_frontier.py Frontier, verify_opening, verify_signed_root (test_aegis_c23.py OK) |
| C24 | DONE | 02 | test_aegis_c24.py 100x19 vector prefix narrowing OK |
| C25 | DONE | 02 | aegis_frontier.py validate_root_support (test_aegis_c25.py OK) |
| C26 | DONE | 02 | aegis_frontier.py typed ROOT/OPEN codecs (test_aegis_c26.py OK) |
| C27 | DONE | 02 | aegis_frontier.py FrontierRegistry version CAS & quarantine (test_aegis_c27.py OK) |
| C28 | DONE | 02 | aegis_constraints.py project_bounds (test_aegis_c28.py OK) |
| C29 | DONE | 02 | aegis_constraints.py group recall & F1 (test_aegis_c29.py OK) |
| C30 | DONE | 02 | aegis_constraints.py ECE bounds & conservation (test_aegis_c30.py OK) |
| C31 | DONE | 02 | aegis_reserve.py FailureUnit top-k reserve (test_aegis_c31.py OK) |
| C32 | DONE | 02 | aegis_reserve.py unit grouping & no double-counting (test_aegis_c32.py OK) |
| C33 | DONE | 02 | test_aegis_c33.py 250-case / 1264-scenario oracle, mismatches=0 |
| C34 | DONE | 02 | aegis_reserve.py robust_evaluate multi-constraint (test_aegis_c34.py OK) |
| C35 | DONE | 02 | aegis_planner.py plane/header cost & exact fallback (test_aegis_c35.py OK) |
| C36 | DONE | 02 | aegis_planner.py worst-case child width score (test_aegis_c36.py OK) |
| C37 | DONE | 02 | aegis_planner.py feasibility caps & CostRecord (test_aegis_c37.py OK) |
| C38 | DONE | 02 | aegis_controller.py CertController (test_aegis_c38.py OK) |
| C39 | DONE | 02 | test_aegis_c39.py deterministic fuzz & caps OK |
| C40 | DONE | 02 | aegis_cli.py cert-demo, AEGIS_PHASE02_REPORT.md (test_aegis_c40.py OK) |
| C41 | DONE | 03 | aegis_store.py isolated WAL store & context (test_aegis_c41.py OK) |
| C42 | DONE | 03 | aegis_store.py durable roots & uniqueness (test_aegis_c42.py OK) |
| C43 | DONE | 03 | aegis_store.py reservations & no spent refund (test_aegis_c42.py OK) |
| C44 | DONE | 03 | aegis_store.py outbox & closed-round fencing (test_aegis_c42.py OK) |
| C45 | DONE | 03 | aegis_store.py apply_opening_tx CAS (test_aegis_c42.py OK) |
| C46 | DONE | 03 | aegis_store.py authorized events & replay (test_aegis_c42.py OK) |
| C47 | DONE | 03 | aegis_store.py incremental_repair_evaluate (test_aegis_c42.py OK) |
| C48 | DONE | 03 | aegis_store.py replacement root & quarantine (test_aegis_c42.py OK) |
| C49 | DONE | 03 | aegis_receipts.py signed receipt & chain (test_aegis_c49.py OK) |
| C50 | DONE | 03 | aegis_receipts.py replay_receipt_arithmetic (test_aegis_c49.py OK) |
| C51 | DONE | 03 | aegis_receipts.py receipt_validity (test_aegis_c49.py OK) |
| C52 | DONE | 03 | aegis_receipts.py adapt_from_durable_round (test_aegis_c49.py OK) |
| C53 | DONE | 03 | test_aegis_c53.py 5 subprocess crash boundaries OK |
| C54 | DONE | 03 | test_aegis_c54.py 4-process concurrent overbooking OK |
| C55 | DONE | 03 | aegis_store.py read_receipts_ro redacted (test_aegis_c55.py OK) |
| C56 | DONE | 03 | aegis_cli.py inspect-db & verify-db (test_aegis_c55.py OK) |
| C57 | DONE | 03 | web.py --aegis-db /api/aegis/receipts UI panel (test_aegis_c57.py OK) |
| C58 | DONE | 03 | Wheel build with 13 aegis_*.py modules OK |
| C59 | DONE | 03 | experiments/aegis_phase03_bench.py negative byte ratios retained |
| C60 | DONE | 03 | docs/AEGIS_PHASE03_REPORT.md & phase03_manifest.json |
| C61 | DONE | 04 | aegis_domains.py DomainSpec & DomainRegistry (test_aegis_c61.py OK) |
| C62 | DONE | 04 | aegis_domains.py validate_unique_shard_manifest & lineage (test_aegis_c61.py OK) |
| C63 | DONE | 04 | aegis_paths.py EvidencePath shared invalidation (test_aegis_c63.py OK) |
| C64 | DONE | 04 | aegis_paths.py check_independent_reference (test_aegis_c63.py OK) |
| C65 | DONE | 04 | aegis_paths.py intersect_surviving_paths & contradiction (test_aegis_c63.py OK) |
| C66 | DONE | 04 | aegis_scenarios.py ScenarioFamily bounded enumeration (test_aegis_c66.py OK) |
| C67 | DONE | 04 | aegis_scenarios.py evaluate_scenarios before 94 / after [185,291] (test_aegis_c66.py OK) |
| C68 | DONE | 04 | aegis_scenarios.py prune_maximal_monotone (test_aegis_c66.py OK) |
| C69 | DONE | 04 | aegis_scenarios.py safe_solver_lower_bound (test_aegis_c66.py OK) |
| C70 | DONE | 04 | test_aegis_c70.py 1000-case scenario oracle, mismatches=0 |
| C71 | DONE | 04 | aegis_scenarios.py critical_deficit_map (test_aegis_c71.py OK) |
| C72 | DONE | 04 | aegis_scenarios.py dependency_aware_gain (test_aegis_c71.py OK) |
| C73 | DONE | 04 | aegis_scenarios.py admit_verified_only (test_aegis_c71.py OK) |
| C74 | DONE | 04 | aegis_scenarios.py exact_min_cost_cover vs greedy (test_aegis_c71.py OK) |
| C75 | DONE | 04 | aegis_scenarios.py tie-covering & budget cap (test_aegis_c71.py OK) |
| C76 | DONE | 04 | aegis_paths.py verify_path_envelope path/epoch binding (test_aegis_c63.py OK) |
| C77 | DONE | 04 | aegis_paths.py FixtureRecomputeAdapter untrusted label (test_aegis_c63.py OK) |
| C78 | DONE | 04 | aegis_paths.py detect_equivocation & contradiction ABSTAIN (test_aegis_c63.py OK) |
| C79 | DONE | 04 | Complete app-frame cost comparison preserved from aegis_planner.py |
| C80 | DONE | 04 | aegis_cli.py x-demo ([185,291] over unique 300, thr 180), AEGIS_PHASE04_REPORT.md |
| C81 | DONE | 05 | aegis_dep_index.py domain->path->shard->constraint index (test_aegis_c81.py OK) |
| C82 | DONE | 05 | aegis_dep_index.py cumulative/simultaneous policy & signed events (test_aegis_c81.py OK) |
| C83 | DONE | 05 | aegis_dep_index.py atomic invalidation & generation bump (test_aegis_c81.py OK) |
| C84 | DONE | 05 | aegis_dep_index.py unknown-dependency rejection (test_aegis_c81.py OK) |
| C85 | DONE | 05 | test_aegis_c85.py subprocess os._exit(23) invalidation rollback OK |
| C86 | DONE | 05 | aegis_paired.py PairedCounts & exact sum check (test_aegis_c86.py OK) |
| C87 | DONE | 05 | aegis_paired.py joint_paired_delta_bounds [4,12] fixture (test_aegis_c86.py OK) |
| C88 | DONE | 05 | test_aegis_c88.py 300-case brute-force oracle (70 feasible, 230 infeasible, 0 mismatches) |
| C89 | DONE | 05 | aegis_paired.py evaluate_paired_release_gate separate gates (test_aegis_c86.py OK) |
| C90 | DONE | 05 | aegis_paired.py transfer_margin_same_argmax margin>2*epsilon (test_aegis_c86.py OK) |
| C91 | DONE | 05 | .venv-trl4 verified: flwr=1.47.0, torch=2.11.0+cpu, torchvision=0.26.0+cpu, cryptography=50.0.2 |
| C92 | DONE | 05 | experiments/aegis_flower_trl4.py real loopback Flower gRPC + Ed25519 BinaryScoreReports OK |
| C93 | DONE | 05 | data/manifests/femnist_v1.json & cifar10_v1.json SHA-256 verified, disjoint held-out splits |
| C94 | PARTIAL | 05 | 100 real Flower FEMNIST writers + 20 Shakespeare roles on single-host loopback; multi-host lab open |
| C95 | DONE | 05 | Loopback Flower harness with real bytes, CPU timing, k=1 vs k=2, and tamper rejection |
| C96 | DONE | 05 | Real full-ref vs Aegis cohort audit across 3 datasets (13.43x CIFAR-10 CPU speedup) + prior baselines |
| C97 | DONE | 05 | baseline_sgd vs trained_adam, k=2 negative ABSTAIN, FEMNIST 4% & 54.9x report bytes retained |
| C98 | DONE | 05 | Real multi-round Flower paired R4->R8 cert on FEMNIST/CIFAR-10/Shakespeare (Phase VIII C149) |
| C99 | DONE | 05 | runs/aegis-trl4/ & runs/aegis-trl4-trained/ JSON + SHA256SUMS + verified dataset manifests |
| C100 | DONE | 05 | docs/AEGIS_PHASE05_REPORT.md honest MET/PARTIAL/BLOCKED gate; TRL 4 NOT claimed |
| C101 | DONE | 06 | aegis_report.py members_digest, BinaryScoreReport, full-vector commitment (test_aegis_c101.py OK) |
| C102 | DONE | 06 | aegis_report.py build_binary_score_report, verify_report_consistency (test_aegis_c101.py OK) |
| C103 | DONE | 06 | aegis_report.py sign_report, verify_report_signature, no ZK sum-proof claims (test_aegis_c101.py OK) |
| C104 | DONE | 06 | aegis_report.py evaluate_audit_eligibility runtime vs integrity separation (test_aegis_c101.py OK) |
| C105 | DONE | 06 | aegis_report.py canonical AuditSpec binding & validation (test_aegis_c101.py OK) |
| C106 | DONE | 06 | aegis_audit.py hypergeom_cdf, upper_disagreements, exact N=1000/m=100/x=0 -> U=34 (test_aegis_c106.py OK) |
| C107 | DONE | 06 | aegis_challenge.py reserve-before-draw CSPRNG vs fixture RNG separation (test_aegis_c106.py OK) |
| C108 | DONE | 06 | aegis_audit.py direction-sensitive audit_interval [886,954] & [876,944], max_work abstain (test_aegis_c106.py OK) |
| C109 | DONE | 06 | aegis_challenge.py verify_challenge_responses omission/dup/tamper/replay checks (test_aegis_c106.py OK) |
| C110 | DONE | 06 | test_aegis_c110.py exhaustive oracle: 5,352 coverage cases & 36,392 containment checks OK |
| C111 | DONE | 06 | aegis_risk.py SQLite WAL RiskLedger schema_version=1 & exact rational TEXT pairs (test_aegis_c111.py OK) |
| C112 | DONE | 06 | aegis_risk.py immutable horizon, 2x 1/40 OK / 3rd reject, generation continuity (test_aegis_c111.py OK) |
| C113 | DONE | 06 | aegis_risk.py irrevocable INVALIDATED/EXPIRED/FAILED/DISCARDED states (test_aegis_c111.py OK) |
| C114 | DONE | 06 | aegis_risk.py idempotent retry vs adaptive parameter change rejection (test_aegis_c111.py OK) |
| C115 | DONE | 06 | test_aegis_c115.py real subprocess os._exit(23) crashes & 4-process 2-of-4 race OK |
| C116 | DONE | 06 | aegis_domains.py + aegis_paths.py + aegis_promotion.py typed statistical deps (test_aegis_c116.py OK) |
| C117 | DONE | 06 | aegis_promotion.py evaluate_joint_risk_scenarios dedup risk & [1762,1898] (test_aegis_c116.py OK) |
| C118 | DONE | 06 | aegis_promotion.py unified_plan_action & exact fallback, fail-closed (test_aegis_c116.py OK) |
| C119 | DONE | 06 | aegis_promotion.py AuditReceipt Ed25519 sign/verify & replay_audit_receipt (test_aegis_c116.py OK) |
| C120 | DONE | 06 | aegis_cli.py aegis-demo, web.py /api/aegis/audits, Phase-06 study & report (deploy_authorized=false) |
| C121 | DONE | 07 | aegis_verification.py FixtureMockProvider & select_provider_route (test_aegis_c121.py OK) |
| C122 | DONE | 07 | aegis_verification.py LocalExactReferenceExecutor local binary oracle (test_aegis_c121.py OK) |
| C123 | PARTIAL | 07 | aegis_verification.py fail-closed AttestationVerifier adapter; real hardware TEE root absent |
| C124 | DONE | 07 | Genuine NIST P-256 Pedersen + CDS94 HVZK binary-sum proof backend (Phase VIII C152) |
| C125 | DONE | 07 | aegis_verification.py PrivacyPolicy & evaluate_disclosure, dp_enabled=False (test_aegis_c121.py OK) |
| C126 | DONE | 07 | aegis_admission.py AdmissionToken, issue/verify strict non-fixture PASS gates (test_aegis_c126.py OK) |
| C127 | DONE | 07 | aegis_admission.py RegistryController dry-run default & local release pointer (test_aegis_c126.py OK) |
| C128 | DONE | 07 | aegis_admission.py AdmissionStore WAL CAS, consumed_transcripts, invalidation (test_aegis_c126.py OK) |
| C129 | DONE | 07 | aegis_admission.py evaluate_repair_and_issue successor/rollback policy (test_aegis_c126.py OK) |
| C130 | DONE | 07 | test_aegis_c130.py os._exit(23) crashes & 4-process transcript/revocation races OK |
| C131 | DONE | 07 | Real Flower 1.47.0 gRPC runs on 3 datasets + full regression suite (.venv-trl4) |
| C132 | DONE | 07 | runs/aegis-phase07/study_results.json matched-risk comparison incl. negatives |
| C133 | DONE | 07 | test_aegis_c133.py adversarial fault suite (all fail closed) |
| C134 | PARTIAL | 07 | 3 real workloads + 100 real Flower clients on single-host loopback; multi-host cluster open |
| C135 | DONE | 07 | runs/aegis-phase07/study_results.json 5x500 predeclared calibration vs exact prob |
| C136 | DONE | 07 | runs/aegis-phase07/ p50/p95/p99 latency, tracemalloc peak, env & SHA256SUMS |
| C137 | DONE | 07 | runs/aegis-phase07/pareto_table.csv Pareto frontier & savings vs full revalidation |
| C138 | DONE | 07 | aegis_verifier.py, verify-receipt CLI, AEGIS_SUPPORT_AND_THREATS.md, wheel smoke |
| C139 | DONE | 07 | docs/AEGIS_CLAIM_EVIDENCE_MATRIX.md private counsel-review draft (no patent claim) |
| C140 | DONE | 07 | docs/AEGIS_PHASE07_REPORT.md final private readiness report (TRL/IP separated) |
| C141 | DONE | 08 | aegis_hierarchy.py Merkle-bound Ed25519 cohort/coord (NOT BLS agg sig) (test_aegis_c141.py OK) |
| C142 | DONE | 08 | aegis_binary.py compact AEG2 binary codec for all 6 msg types (test_aegis_c142.py OK) |
| C143 | DONE | 08 | aegis_batched.py shared-context AGB2 batching & replay isolation (test_aegis_c143.py OK) |
| C144 | DONE | 08 | aegis_delta.py incremental delta repair & os._exit crash recovery (test_aegis_c144.py OK) |
| C145 | DONE | 08 | runs/aegis-phase08/comm_benchmark.json 10/100/500/1000 clients (-97.21% batched) |
| C146 | DONE | 08 | FEMNIST polarity-inverted CNN: FedAvg 54.86%, FedProx 54.97% (up from 4.04%) |
| C147 | DONE | 08 | CIFAR-10 GN-CNN 49.49% (10k test) & Shakespeare GRU-64 33.73% curves logged |
| C148 | PARTIAL | 08 | aegis_distributed.py + Compose/multihost templates; Docker daemon off, no physical hosts |
| C149 | DONE | 08 | Real R4->R8 paired cert across 3 datasets (closes C98); negative width note retained |
| C150 | DONE | 08 | test_aegis_c150.py + AEGIS_DISTRIBUTED_QUALIFICATION.md (crash + simulated faults) |
| C151 | PARTIAL | 08 | aegis_attestation.py TDX/SEV-SNP/CCA fail-closed verifier; TEE hardware root absent |
| C152 | DONE | 08 | aegis_zk_sum.py Pedersen+CDS94 HVZK proof (N=10: 2119 B, 1059x raw, closes C124) |
| C153 | DONE | 08 | aegis_privacy.py HMAC pseudonyms, redaction, leakage, LaplaceDPLedger (test_aegis_c153.py OK) |
| C154 | DONE | 08 | test_aegis_c154.py 11-class adversarial/fuzz/property/state-machine suite OK |
| C155 | DONE | 08 | docs/AEGIS_SECURITY_REVIEW.md + test_aegis_c155.py derivations & counterexamples |
| C156 | DONE | 08 | aegis_control_plane.py dual-control RBAC dry-run control plane (test_aegis_c156.py OK) |
| C157 | DONE | 08 | web.py /api/aegis/overview + static console panel (test_aegis_c157.py OK) |
| C158 | DONE | 08 | pyproject extras, CI pilot-optional job, check_datasets.py, SBOM (596), lock guide |
| C159 | DONE | 08 | scripts/build_notebooks.py executed notebooks N01-N14 + comm_plot.png |
| C160 | DONE | 08 | AEGIS_PHASE08_REPORT.md + local AEGIS_CLAIM_EVIDENCE_MATRIX.md + phase08_manifest.json |
