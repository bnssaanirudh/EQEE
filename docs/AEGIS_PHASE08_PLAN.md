# EQEE-X Aegis Phase VIII Plan (C141–C160)

- **Branch:** `private/eqee-aegis-phase08` (branched from `5ddbaead02d41c1e2276063ceb7e7b1236d6e152`)
- **Privacy boundary:** Local/private workspace ONLY. **Zero pushes, PRs, public disclosures, or paid compute.** `docs/AEGIS_CLAIM_EVIDENCE_MATRIX.md` stays local and untracked.
- **Environment audit:** Python `3.13.1`, Windows 11, 12 CPU cores, **no GPU** (`nvidia-smi` missing), **no Rust/Cargo**, Docker CLI installed (**Docker Desktop daemon not running**), `.venv-trl4` has `flwr 1.47.0`, `torch 2.11.0+cpu`, `torchvision 0.26.0+cpu`, `cryptography 50.0.2`, `numpy 2.4.6`, `scikit-learn 1.7.2`, `scipy`, `pyarrow`, `PIL`, `ecdsa`, `py_ecc`, `nbformat`, `nbclient`, `matplotlib`. Real verified datasets live under gitignored `runs/datasets/` (`FEMNIST`, `CIFAR-10`, `Shakespeare`).

## 1. Repository Audit: Contradictions Found

1. `docs/AEGIS_CLAIM_EVIDENCE_MATRIX.md` (untracked local file) still stated *"Real Flower/FEMNIST/CIFAR-10/Shakespeare workloads remain `BLOCKED`"* and *"Phase-06 and Phase-07 drafts... remain on local branches"* — superseded by commit `5ddbaea` and `docs/AEGIS_TRL4_FLOWER_REPORT.md` (matrix itself remains untracked).
2. `docs/AEGIS_PHASE07_REPORT.md` recorded the pre-approval snapshot (`127/140 DONE, 8 PARTIAL, 5 BLOCKED`) before `C91–C99, C131, C134` were re-evaluated in `docs/AEGIS_TRL4_FLOWER_REPORT.md` (`135/140 DONE, 5 PARTIAL, 0 BLOCKED`).
3. `pyproject.toml` lacks optional extras for `torchvision`, `pyarrow`, `pillow`, `scikit-learn`, `numpy`, and `ecdsa`/`nbformat`, causing `tests/test_real_prediction_fixture.py` to skip in `.github/workflows/ci.yml`.
4. `eqee/aegis_report.py` encodes packed bits and Ed25519 signatures as JSON + hex strings, producing **`54.9×`** overhead at 100 FEMNIST clients (`54,902 B` vs `1,000 B` raw packed bits).
5. `experiments/aegis_flower_trl4.py` trained a tiny 2-layer MLP on unnormalized, un-inverted white-background NIST SD19 `FEMNIST` images, producing only **`4.04%`** accuracy.

## 2. Phase VIII Execution Plan (C141–C160)

| Range | Module(s) | Scope | Local Feasibility |
|---|---|---|---|
| C141–C144 | `eqee/aegis_hierarchy.py`, `eqee/aegis_binary.py`, `eqee/aegis_batched.py`, `eqee/aegis_delta.py` | Hierarchical client→cohort→coordinator aggregation (Merkle + explicit Ed25519 signatures, NOT fake BLS aggregate sigs), canonical binary wire format (`AEG2`), authenticated shared-context dictionaries + batched envelopes, generation-bound incremental evidence deltas with crash recovery & exact fallback | Fully local |
| C145 | `experiments/aegis_phase08_comm.py` | Matched benchmark across 7 protocols (`full_f64_zlib`, `fixed_f16`, `EQEE`, `EQEE-CERT`, `EQEE-X`, `Aegis-JSON`, `Aegis-Hier/Bin/Delta`) at 10/100 actual + 500/1000 measured/extrapolated clearly separated | Fully local |
| C146–C147 | `experiments/aegis_fl_improved.py` | Stronger FEMNIST CNN (polarity inversion + normalization + FedAvg vs FedProx + Adam/SGD) and stronger CIFAR-10 CNN + Shakespeare GRU curves on strictly held-out splits | Fully local (CPU) |
| C148 | `deploy/docker-compose.yml`, `deploy/Dockerfile`, `deploy/multihost.example.json`, `eqee/aegis_distributed.py` | Real gRPC worker registration, auth token, timeout, reconnect, dup-client guard, remote failure handling, Docker Compose + separate multi-host manifest. Multi-host physical cluster & Docker daemon not running -> `C94`/`C134`/`C148` honestly labeled `PARTIAL` | Partial (no multi-host hardware / daemon) |
| C149 | `experiments/aegis_fl_paired.py` | Real multi-round Flower checkpoint paired-model certification comparing marginal, joint paired, partial paired audit, exact paired recompute (`C98` closure candidate) | Fully local (real Flower + real datasets) |
| C150 | `tests/test_aegis_c150.py` + `experiments/aegis_dist_faults.py` | Disconnect, delay, tamper, runtime corruption, coordinator restart (`os._exit`), correlated domains, partition simulation, stale evidence, key revocation, `>k` failures | Local real process + simulated network |
| C151 | `eqee/aegis_attestation.py` | Expanded TDX/SEV-SNP policy schema, nonce/replay/measurement/model/runtime binding; fails closed with zero mock authorization (`C123` stays `PARTIAL` — no TEE hardware) | Partial (no TEE hardware) |
| C152 | `eqee/aegis_zk_sum.py` | Genuine NIST P-256 (`ecdsa`) Pedersen + CDS94 1-out-of-2 HVZK OR-proof of binary validity + Fiat-Shamir homomorphic aggregate sum opening bound to `(contract_id, model_digest, report_root, N, R)` + benchmark vs full packed bits (`C124` closure candidate) | Fully local |
| C153 | `eqee/aegis_privacy.py` | Data minimization, disclosure policies, receipt redaction, metadata leakage analysis, pseudonymous ID separation, and optional formally analyzed Laplace DP mechanism with explicit privacy accounting (`epsilon`) & bound-widening disclosure | Fully local |
| C154 | `tests/test_aegis_c154.py` | Comprehensive deterministic property/mutation/fuzz/state-machine adversarial test suite (11 attack classes) | Fully local |
| C155 | `docs/AEGIS_SECURITY_REVIEW.md` + `tests/test_aegis_c155.py` | Threat boundaries, mathematical derivations, independent oracles, counterexample checks, residual risks | Fully local |
| C156 | `eqee/aegis_control_plane.py` | Hardened RBAC, registry adapter, generation-fenced auth, expiry, revocation propagation, operator approval, audit log, idempotent instructions, rollback coordination (dry-run default) | Fully local |
| C157 | `eqee/web.py`, `eqee/static/*` | Real backend-backed observability endpoints (topology, domains, audit progress, risk budget, cert history, comm comparisons, admission/revocation, export, eligibility explanations) | Fully local |
| C158 | `pyproject.toml`, `.github/workflows/ci.yml`, `scripts/check_datasets.py`, `scripts/generate_sbom.py`, `docs/AEGIS_REPRO_LOCK.md` | Optional `pilot` extra + dedicated CI job (resolves skipped sklearn test), dataset checksum script, CycloneDX-style JSON SBOM, pinned environment snapshot, clean-env repro script | Fully local |
| C159 | `notebooks/N01_*.ipynb` .. `N14_*.ipynb` + `scripts/build_notebooks.py` | Programmatically generate and actually execute N01–N14 via `nbclient` saving real outputs & plots, separating executed vs hardware/multi-host-blocked cells | Fully local |
| C160 | `docs/AEGIS_PHASE08_REPORT.md`, `docs/AEGIS_DISTRIBUTED_QUALIFICATION.md`, updated `docs/AEGIS_CLAIM_EVIDENCE_MATRIX.md` (local only!), `runs/aegis-phase08/phase08_manifest.json` | Final private invention/qualification package, 8-track readiness report, exact % out of 160 | Local only |

## 3. Non-Negotiable Honesty Rules
- Never represent Docker containers or threads on one host as physical hosts.
- Never claim cohort signatures are BLS/cryptographic aggregate signatures.
- Never claim hardware attestation succeeded without a real TEE trust chain.
- Never fabricate compression gains, accuracy targets, or patentability.
- Zero pushes to public GitHub.
