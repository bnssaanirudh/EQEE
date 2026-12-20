# EQEE-X Aegis Phase 06 Report (C101–C120)

- **Branch:** `private/eqee-aegis-phase06` (branched from `d097426684a8d5ca57be7dc9ac28e536d131342e`)
- **Remote actions:** NONE — local/private workspace only (no `git push`, no PR, no remote CI, no dataset download, no package install)
- **Scope completed:** C101–C120 (`20/20 DONE`)
- **Left open:** C121–C140 (`20 OPEN`)
- **Deployment flag:** `deploy_authorized=false` enforced across all Phase-06 receipts, planner decisions, CLI demo outputs, and console views until Phase 07 deployment enforcement.

> **Scope and honesty notice:** All Phase-06 demonstrations and experiments are local synthetic or exact-arithmetic analyses using ephemeral local keys. They do **not** claim TRL 4 qualification, real federated training/evaluation, zero-knowledge sum proofs, patentability, regulatory compliance, or blanket statistical guarantees outside the stated assumptions (uniform without-replacement sampling, full-vector commitment integrity, and truthful reference evaluation conditioned on the non-rejected event of size ≥ 1 − α).

---

## 1. Task-by-Task Status (C101–C120)

| ID | Status | Primary Module(s) | Verification |
|---|---|---|---|
| C101 | DONE | `eqee/aegis_report.py` (`members_digest`, `BinaryScoreReport`) | `tests/test_aegis_c101.py` |
| C102 | DONE | `eqee/aegis_report.py` (`build_binary_score_report`, `verify_report_consistency`) | `tests/test_aegis_c101.py` |
| C103 | DONE | `eqee/aegis_report.py` (`sign_report`, `verify_report_signature`, `uses_zk_sum_proof=False`) | `tests/test_aegis_c101.py` |
| C104 | DONE | `eqee/aegis_report.py` (`evaluate_audit_eligibility` runtime vs integrity separation) | `tests/test_aegis_c101.py` |
| C105 | DONE | `eqee/aegis_report.py` (canonical `AuditSpec` binding & validation) | `tests/test_aegis_c101.py` |
| C106 | DONE | `eqee/aegis_audit.py` (`hypergeom_cdf`, `upper_disagreements`, `U(1000,100,0,1/40)=34`) | `tests/test_aegis_c106.py` |
| C107 | DONE | `eqee/aegis_challenge.py` (`generate_challenge`: reserve-before-draw, CSPRNG vs fixture RNG) | `tests/test_aegis_c106.py` |
| C108 | DONE | `eqee/aegis_audit.py` (`audit_interval`, `evaluate_audit_outcome`, `[886,954]`/`[876,944]`, `max_work`) | `tests/test_aegis_c106.py` |
| C109 | DONE | `eqee/aegis_challenge.py` (`verify_challenge_responses`, tamper/dup/omit/replay rejection) | `tests/test_aegis_c106.py` |
| C110 | DONE | `tests/test_aegis_c110.py` (5,352 coverage cases + 36,392 containment checks) | `tests/test_aegis_c110.py` |
| C111 | DONE | `eqee/aegis_risk.py` (`RiskLedger` SQLite WAL, `schema_version=1`, rational TEXT pairs) | `tests/test_aegis_c111.py` |
| C112 | DONE | `eqee/aegis_risk.py` (immutable horizon, 2× `1/40` OK / 3rd reject, generation continuity) | `tests/test_aegis_c111.py` |
| C113 | DONE | `eqee/aegis_risk.py` (irrevocable `INVALIDATED`/`EXPIRED`/`FAILED`/`DISCARDED`) | `tests/test_aegis_c111.py` |
| C114 | DONE | `eqee/aegis_risk.py` (idempotent retry vs adaptive parameter change rejection) | `tests/test_aegis_c111.py` |
| C115 | DONE | `tests/test_aegis_c115.py` (real `os._exit(23)` crashes + 4-process 2-of-4 race) | `tests/test_aegis_c115.py` |
| C116 | DONE | `eqee/aegis_domains.py`, `eqee/aegis_paths.py`, `eqee/aegis_promotion.py` | `tests/test_aegis_c116.py` |
| C117 | DONE | `eqee/aegis_promotion.py` (`evaluate_joint_risk_scenarios`, dedup risk, `[1762,1898]`) | `tests/test_aegis_c116.py` |
| C118 | DONE | `eqee/aegis_promotion.py` (`unified_plan_action`, exact fallback, fail-closed) | `tests/test_aegis_c116.py` |
| C119 | DONE | `eqee/aegis_promotion.py` (`AuditReceipt`, Ed25519 sign/verify, `replay_audit_receipt`) | `tests/test_aegis_c116.py` |
| C120 | DONE | `eqee/aegis_cli.py` (`aegis-demo`), `eqee/web.py` (`/api/aegis/audits`), study & report | `tests/test_aegis_c116.py` |

## 2. Overall Progress Across All 140 Master-Plan Tasks

| State | Count | Percentage | Task IDs |
|---|---:|---:|---|
| `DONE` | 111 | 79.29% | C01–C90, C100–C120 |
| `PARTIAL` | 5 | 3.57% | C95–C99 |
| `BLOCKED` | 4 | 2.86% | C91–C94 |
| `OPEN` | 20 | 14.29% | C121–C140 |
| **Total** | **140** | **100.00%** | C01–C140 |

## 3. Changed Files & Architectural Decisions

### New files
- `eqee/aegis_report.py` — Full packed binary vector commitments (`sum_proof_mode='full_vector_verified'`, `uses_zk_sum_proof=False`) reusing `pack_plane_bits`/`unpack_plane_bits` and `KeyRegistry.verify_bytes`; explicitly separates `runtime_domain` from `commitment_domain`/`manifest_domain`.
- `eqee/aegis_audit.py` — Exact `Fraction`/`math.comb` hypergeometric CDF and binary-search `upper_disagreements` using exact integer cross-multiplication (`num * a_den >= a_num * denom`) plus `max_work` conservative abstention (`COMPUTE_LIMIT_ABSTAIN`).
- `eqee/aegis_challenge.py` — Reserve-before-draw invariant enforced before calling `secrets.SystemRandom().sample`; prevents favorable-sample shopping by refusing to redraw on an already-reserved `audit_id` and banning `fixture_deterministic` RNG when `trust_mode='authenticated'`.
- `eqee/aegis_risk.py` — Isolated SQLite WAL + `synchronous=FULL` tables (`risk_meta`, `risk_horizons`, `risk_allocations`) storing arbitrary-precision reduced rational numerator/denominator TEXT strings (zero float rounding or 64-bit LCM overflow), keyed by `risk_horizon` so contract re-issuance or generation bumps never reset risk.
- `eqee/aegis_promotion.py` — Typed statistical evidence promotion requiring all 5 trust-domain kinds (`auditor`, `reference_evaluator`, `rng`, `commitment`, `manifest`), deduplicated `risk_event_id` union-bound accounting (never multiplied by scenario/constraint counts), ledger-backed inclusion of invalidated/expired/failed/discarded historical attempts, unified planner with `EXACT_FALLBACK`, independently replayable signed `AuditReceipt` (`deploy_authorized=False`), and bounded read-only `read_audit_receipts_ro`.
- `tests/test_aegis_c101.py`, `tests/test_aegis_c106.py`, `tests/test_aegis_c110.py`, `tests/test_aegis_c111.py`, `tests/test_aegis_c115.py`, `tests/test_aegis_c116.py`
- `configs/aegis_phase06.json`, `experiments/aegis_phase06_study.py`
- `data/manifests/trl4_datasets_plan.json`

### Modified files
- `eqee/aegis_domains.py` — Added `'reference_evaluator'`, `'commitment'`, and `'manifest'` to `VALID_DOMAIN_KINDS`.
- `eqee/aegis_paths.py` — Appended optional default fields `evidence_kind='deterministic'`, `alpha_allocation=Fraction(0)`, `risk_event_id=None` on `EvidencePath` (backward compatible with all Phase-04 callers).
- `eqee/aegis_cli.py` — Added `aegis-demo` subcommand (`--persist-db`, `--fixture-seed`, `--use-csprng`).
- `eqee/web.py`, `eqee/static/index.html`, `eqee/static/app.js` — Added opt-in read-only `--aegis-audit-db` and `GET /api/aegis/audits` panel.
- `tests/test_aegis_c02.py` — Updated open-range guard from `C101–C140` to `C121–C140`.
- `docs/AEGIS_TASK_REGISTER.md`, `docs/AEGIS_HISTORY.md`.

### Key architectural choices
- **No ZK sum-proof claim:** `BinaryScoreReport` transmits and verifies the full packed binary vector (`ceil(N/8)` payload bytes) and explicitly forbids `uses_zk_sum_proof=True`.
- **Single-event risk deduplication:** Each `risk_event_id` is charged once across all scenarios and constraints in `evaluate_joint_risk_scenarios`, and conflicting `alpha` values for the same ID raise `ValueError`.
- **Strict domain separation in `aegis-demo`:** Models 7 revocable domains (`R`, `AUD_A`, `REF_A`, `RNG_A`, `AUD_B`, `REF_B`, `RNG_B`, `k=1`) plus global threat-model domains `CMT` and `MAN`, so failing any single auditor, reference evaluator, or RNG domain removes that audit path just like failing the combined domain.

## 4. Mathematical Verification Results

- **Reference fixtures:** `upper_disagreements(1000, 100, 0, Fraction(1, 40)) == 34`; `audit_interval(1000, 920, ...) == [886, 954]`; `audit_interval(1000, 910, ...) == [876, 944]`; `m=10, x=3 -> U=3`; `m=0 -> U=N`.
- **Joint `aegis-demo` (`N=2000`, `threshold=1600`, `risk_budget=1/20`, `k=1`):**
  - `before_bounds = [0, 2000]`
  - `after_bounds = [1762, 1898]` (`R -> [1762, 1898]`; `none`, `AUD_A`, `REF_A`, `RNG_A`, `AUD_B`, `REF_B`, `RNG_B -> [1830, 1830]`)
  - `decision = PASS`, `evidence_basis = hybrid_deterministic_statistical`, `risk_spent = 1/20`, `reports_signed_verified = true`, `receipt_signed_verified = true`, `receipt_replay_verified = true`, `deploy_authorized = false`.
- **Exhaustive arithmetic oracle (`tests/test_aegis_c110.py`):**
  - `5,352` exact hypergeometric coverage cases (`N=1..16`, `m=0..N`, `D=0..N`, `alpha in {1/20, 1/10, 1/4}`): every exact miscoverage probability `<= alpha`.
  - `36,392` covered-world interval containment checks (`N=1..5`, all `r,t in {0,1}^N`, all subsets `S`): every covered world satisfies `lo <= sum(t) <= hi`.
- **Prior oracles preserved in full regression:** C19 (`400` trials / `9,084` points, `false_PASS=0`), C33 (`250` cases / `1,264` scenarios, `0` mismatches), C70 (`1,000` cases, `0` mismatches), C88 (`300` cases, `0` mismatches).

## 5. Twelve-Experiment Summary (`evidence/aegis-phase06/study_results.json`, `1.588 s`)

| # | Experiment | Key Observed Result | Negative Finding / Caveat |
|---|---|---|---|
| 1 | Sample-size sensitivity (`N=1000, R=920, x=0, alpha=1/40`) | `m=25 -> [785,1000] ABSTAIN`; `m=50 -> [851,989] PASS`; `m=100 -> [886,954] PASS`; `m=200 -> [904,936]`; `m=1000 -> [920,920]` | Below `m=50` (~5% of `N`), zero-discrepancy audits abstain even with a +120 margin |
| 2 | Confidence-bound tightness (`N=1000, m=100`) | Exact `U` beats Hoeffding approx by 61–110 items across tested `(x, alpha)` | At `alpha=1/100, x=0`, `U=42` (`4.2%` of `N`); at `x=5, alpha=1/40`, `U=109` (`10.9%` of `N`) |
| 3 | Discrepancy rates (`N=1000, R=920, m=100, alpha=1/40`) | Adverse `x=5 -> [811,995] PASS`; `x=10 -> [748,990] ABSTAIN`; favorable `x=10 -> [768,1000] ABSTAIN` | High disagreement rapidly widens `U` (`x=40 -> U=497`), requiring `EXACT_FALLBACK` |
| 4 | Correlated evaluator/infra failures (`N=2000`) | Independent `k=1 -> [1762,1898] PASS` (8 scenarios) | Sharing runtime `R` collapses `k=1` to `[0,2000] ABSTAIN`; `k=2` collapses to `[876,1954] ABSTAIN` (29 scenarios) |
| 5 | Adaptive selection bias (`N=100, m=20, D=45, alpha=1/20`) | Single-shot exact miscoverage `0.037492` (empirical `34/1000 = 0.034`); `RiskLedger` blocked `19/19` retries after discard | Unbudgeted 20-retry shopping yielded **`23/50` (46%)** false under-bounds (`U(x) < 45`) |
| 6 | Risk-budget exhaustion (`limit=1/20, alpha=1/40`) | Attempt 0 `RESERVED_THEN_INVALIDATED` (`1/40`), attempt 1 `RESERVED` (`1/20`), attempts 2–3 `REJECTED`; planner chose `EXACT_FALLBACK` | Invalidated attempt consumes risk permanently; generation bump does not reset |
| 7 | Crash recovery (`os._exit(23)`) | `risk_reserved` -> exit `23`, `spent="0"`, `integrity_ok=true`; `risk_status_updated` -> exit `23`, `aud-0=RESERVED`, `spent="1/40"`, `integrity_ok=true` | Local single-host WAL test only; no distributed multi-host fault injection |
| 8 | Concurrent audit requests (`limit=1/20, alpha=1/40`) | 4 workers: `2 winners / 2 rejects` (`spent=1/20`, `353.93 ms`); 8 workers: `2 winners / 6 rejects` (`spent=1/20`, `442.13 ms`) | Serialized via SQLite `BEGIN IMMEDIATE`; high-contention multi-host deployment needs a dedicated coordinator DB |
| 9 | Statistical audit vs exact recomputation (`N=1000, thr=800`) | Saves `90%` of samples for `R in {920, 860, 835}` (`PASS`) | **Negative finding:** near threshold (`R=815` -> `[781,849]`, `R=805` -> `[771,839]`), `m=100, x=0` returns `ABSTAIN` while exact `m=1000` returns `PASS` |
| 10 | Comm overhead incl. framing (`N=1000, m=100`) | Raw packed bits: `125 B`; signed `BinaryScoreReport`: `1187 B` (**`9.5×`**); framed report: `583 B`; signed envelope: `1448 B`; challenge: `588 B`; 100 responses: `2190 B`; demo JSON receipt: `1315 B` | **Negative finding:** fixed digests, hex encoding, and signatures dominate small-`N` wire bytes |
| 11 | Exact PMF accept/reject/abstain (`N=200, thr=160, alpha=1/40`) | Honest `R=190` passes 100% at `m>=40`; honest near-thr `R=165` abstains 100% until `m=120`; bad honest `R=150` fails 100% at `m>=80` | Bad disguised `R=190, T=150, D=40` has exact `P(PASS) = 0.000599 (m=40), 0.000735 (m=80), 0.000084 (m=120)` — nonzero residual risk bounded by `alpha`, never zero |
| 12 | EQEE-CERT vs EQEE-X vs EQEE-Aegis | CERT: `N=1000`, det. bit-plane `[-775,0]`, `alpha=0`; X: `N=300`, det. multi-path `[94,296]->[185,291]`, `alpha=0`; Aegis: `N=2000`, hybrid `[0,2000]->[1762,1898]`, `alpha=1/20` | All three keep `deploy_authorized=false` in fixture mode |

## 6. Engineering Validation Results

| Gate | Exit | Elapsed | Output / Artifact |
|---|---:|---:|---|
| `full_unittest` | 0 | 175.153 s | `Ran 275 tests in 172.086s — OK` |
| `aegis_unittest` | 0 | 10.506 s | `Ran 102 tests in 8.925s — OK` |
| `compileall` | 0 | 0.729 s | Clean compile across `eqee scripts examples experiments` |
| `validate_config` | 0 | 0.712 s | `configs/reference.json` valid (`schema_version=1`) |
| `check_evidence` | 0 | 0.978 s | `PASS: 373 archived source/config/CSV hashes` |
| `aegis_demo` | 0 | 0.854 s | `after_bounds=[1762,1898]`, `decision=PASS`, `deploy_authorized=false` |
| `wheel_build` | 0 | 12.028 s | `eqee-0.4.0-py3-none-any.whl` (`172374 B`, `sha256=b650b67030d1ea9d87a395fae2781c7d60b4234e285cfa14b58b0242695c2eb7`) |
| `wheel_install_smoke` | 0 | 4.989 s | Installed `--no-deps --target runs/aegis-phase06/wheel_smoke` |
| `wheel_import_smoke` | 0 | 1.343 s | `WHEEL_SMOKE_OK 23` (23 `eqee/aegis_*.py` modules) |

### Investigation of previously skipped CI test
`tests/test_real_prediction_fixture.py` guards its Gate-A smoke test with `@unittest.skipUnless(HAS_SKLEARN, ...)` where `HAS_SKLEARN` checks `sklearn` and `numpy`. `.github/workflows/ci.yml` runs `python -m pip install -e ".[security]" build`, and `pyproject.toml` does not declare `scikit-learn` or `numpy` in `dependencies` or `[security]`. Locally both are installed (`scikit-learn 1.7.2`, `numpy 2.4.6`), so the test **passes locally**; it skips on CI strictly due to the omitted optional CI dependency. Recommended remediation (pending authorization): add an optional `pilot` extra in `pyproject.toml` and an optional CI matrix job.

## 7. Remaining C91–C99 Blockers

Fresh environment probe recorded in `evidence/aegis-phase06/environment.json` and `data/manifests/trl4_datasets_plan.json` (no fake hashes, no silent downloads):
- **Python:** `3.13.1` on `Windows-11-10.0.26300-SP0` (CI matrix covers `3.11`/`3.12`)
- **`flwr`:** `null` (**missing** — blocks C91–C94)
- **`torch`:** `2.11.0` (CPU); **`torchvision`:** `0.26.0` (not yet pinned in `pyproject.toml`)
- **`cryptography`:** `42.0.8` (functional for Ed25519 tests, below `pyproject.toml` pin `>=43`)
- **Datasets:** `FEMNIST`, `CIFAR-10`, and `Shakespeare` are **not present** (`NOT_DOWNLOADED_APPROVAL_REQUIRED`). Only `data/manifests/sklearn_local_v1.json` exists locally.
- **Status:** C91–C94 remain `BLOCKED`; C95–C99 remain `PARTIAL`.

## 8. Requirements for Phase 07 (C121–C140 — Not Started)

Phase 07 should remain gated on explicit user authorization and address:
1. Release-controller deployment enforcement (`deploy_authorized` token issuance/verification tied strictly to non-fixture `authenticated` mode, current head receipt, non-expired TTL, verified Ed25519 quorum, and valid risk-ledger audit state).
2. Persistent cross-process `consumed_transcripts` table and revocation/key-rotation integration with `SQLiteKeyRegistry`.
3. Resolution of C91–C94 (`flwr`, `cryptography>=43`, authorized dataset acquisition with verified SHA-256 manifests) before any TRL-4 claim.
4. Security hardening, threat-model audit, reproducible CI check on Python 3.11/3.12, and final Phase-07 documentation.
