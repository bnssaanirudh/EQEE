# EQEE-X Aegis Private Task Register

Status: **PRIVATE — DO NOT PUSH TO PUBLIC nssaanirudh/EQEE**.  
Assigned scope: **Phases 01–05 (C01–C100)**. C91–C94 **BLOCKED** (lwr/datasets absent); C95–C99 **PARTIAL** (local fixtures only); C101–C140 **OPEN**.  
Base HEAD: 0071f5ac1c40b6666b275a0b23c42315aef638f · Branch: private/eqee-aegis-phase05.
Historical T01–T21 tickets in 	asksheet.md are preserved untouched.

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
| C91 | BLOCKED | 05 | Live probe: flwr=None (not installed); torch=2.11.0+cpu, sklearn=1.7.2, cryptography=42.0.8 |
| C92 | BLOCKED | 05 | Blocked on flwr installation (C91) |
| C93 | BLOCKED | 05 | FEMNIST/CIFAR-10 downloads require explicit user approval |
| C94 | BLOCKED | 05 | Shakespeare & >=100 real Flower clients blocked on C91/C93 |
| C95 | PARTIAL | 05 | Local CPU fault harness run (experiments/aegis_phase05_study.py); real network harness open |
| C96 | PARTIAL | 05 | Local constructed single_path vs x_multipath comparison; real Flower baselines blocked |
| C97 | PARTIAL | 05 | k=0/1/2 sweep recorded in runs/aegis-phase05/study_results.json (negative k=2 retained) |
| C98 | PARTIAL | 05 | Paired vs marginal comparison recorded (width 8/4 vs 80; loose [0,40] width 70) |
| C99 | PARTIAL | 05 | runs/aegis-phase05/study_results.json & manifest SHA-256; real-dataset figures open |
| C100 | DONE | 05 | docs/AEGIS_PHASE05_REPORT.md honest MET/PARTIAL/BLOCKED gate; TRL 4 NOT claimed |
| C101 | OPEN | 06 | Planned master-plan ticket C101 (out of Phase 01-04 scope) |
| C102 | OPEN | 06 | Planned master-plan ticket C102 (out of Phase 01-04 scope) |
| C103 | OPEN | 06 | Planned master-plan ticket C103 (out of Phase 01-04 scope) |
| C104 | OPEN | 06 | Planned master-plan ticket C104 (out of Phase 01-04 scope) |
| C105 | OPEN | 06 | Planned master-plan ticket C105 (out of Phase 01-04 scope) |
| C106 | OPEN | 06 | Planned master-plan ticket C106 (out of Phase 01-04 scope) |
| C107 | OPEN | 06 | Planned master-plan ticket C107 (out of Phase 01-04 scope) |
| C108 | OPEN | 06 | Planned master-plan ticket C108 (out of Phase 01-04 scope) |
| C109 | OPEN | 06 | Planned master-plan ticket C109 (out of Phase 01-04 scope) |
| C110 | OPEN | 06 | Planned master-plan ticket C110 (out of Phase 01-04 scope) |
| C111 | OPEN | 06 | Planned master-plan ticket C111 (out of Phase 01-04 scope) |
| C112 | OPEN | 06 | Planned master-plan ticket C112 (out of Phase 01-04 scope) |
| C113 | OPEN | 06 | Planned master-plan ticket C113 (out of Phase 01-04 scope) |
| C114 | OPEN | 06 | Planned master-plan ticket C114 (out of Phase 01-04 scope) |
| C115 | OPEN | 06 | Planned master-plan ticket C115 (out of Phase 01-04 scope) |
| C116 | OPEN | 06 | Planned master-plan ticket C116 (out of Phase 01-04 scope) |
| C117 | OPEN | 06 | Planned master-plan ticket C117 (out of Phase 01-04 scope) |
| C118 | OPEN | 06 | Planned master-plan ticket C118 (out of Phase 01-04 scope) |
| C119 | OPEN | 06 | Planned master-plan ticket C119 (out of Phase 01-04 scope) |
| C120 | OPEN | 06 | Planned master-plan ticket C120 (out of Phase 01-04 scope) |
| C121 | OPEN | 07 | Planned master-plan ticket C121 (out of Phase 01-04 scope) |
| C122 | OPEN | 07 | Planned master-plan ticket C122 (out of Phase 01-04 scope) |
| C123 | OPEN | 07 | Planned master-plan ticket C123 (out of Phase 01-04 scope) |
| C124 | OPEN | 07 | Planned master-plan ticket C124 (out of Phase 01-04 scope) |
| C125 | OPEN | 07 | Planned master-plan ticket C125 (out of Phase 01-04 scope) |
| C126 | OPEN | 07 | Planned master-plan ticket C126 (out of Phase 01-04 scope) |
| C127 | OPEN | 07 | Planned master-plan ticket C127 (out of Phase 01-04 scope) |
| C128 | OPEN | 07 | Planned master-plan ticket C128 (out of Phase 01-04 scope) |
| C129 | OPEN | 07 | Planned master-plan ticket C129 (out of Phase 01-04 scope) |
| C130 | OPEN | 07 | Planned master-plan ticket C130 (out of Phase 01-04 scope) |
| C131 | OPEN | 07 | Planned master-plan ticket C131 (out of Phase 01-04 scope) |
| C132 | OPEN | 07 | Planned master-plan ticket C132 (out of Phase 01-04 scope) |
| C133 | OPEN | 07 | Planned master-plan ticket C133 (out of Phase 01-04 scope) |
| C134 | OPEN | 07 | Planned master-plan ticket C134 (out of Phase 01-04 scope) |
| C135 | OPEN | 07 | Planned master-plan ticket C135 (out of Phase 01-04 scope) |
| C136 | OPEN | 07 | Planned master-plan ticket C136 (out of Phase 01-04 scope) |
| C137 | OPEN | 07 | Planned master-plan ticket C137 (out of Phase 01-04 scope) |
| C138 | OPEN | 07 | Planned master-plan ticket C138 (out of Phase 01-04 scope) |
| C139 | OPEN | 07 | Planned master-plan ticket C139 (out of Phase 01-04 scope) |
| C140 | OPEN | 07 | Planned master-plan ticket C140 (out of Phase 01-04 scope) |
