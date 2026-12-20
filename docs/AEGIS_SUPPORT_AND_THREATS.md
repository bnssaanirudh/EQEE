# EQEE-X Aegis Support Matrix and Threat Model (C138)

Status: **PRIVATE — DO NOT PUSH TO PUBLIC `bnssaanirudh/EQEE`**.

## 1. Support Matrix

| Capability | Status | Evidence / Notes |
|---|---|---|
| Python 3.11 / 3.12 (CI matrix) | Configured in `.github/workflows/ci.yml` | Not executed remotely in this private local session |
| Python 3.13.1 on Windows 11 | **Verified locally** | Full regression, crash/concurrency, wheel build & isolated import smoke |
| Standard-library core (`eqee/aegis_*.py`) | **Supported (zero required deps)** | Canonical JSON, exact rational arithmetic, SQLite WAL, hypergeometric audit |
| Optional Ed25519 (`cryptography`) | **Verified locally (`42.0.8`)** | Note: `pyproject.toml` pins `>=43`; local `42.0.8` passes Ed25519 tests |
| Optional `scikit-learn` / `numpy` pilot | **Verified locally (`1.7.2` / `2.4.6`)** | Skips in CI because `.github/workflows/ci.yml` installs `.[security]` only |
| Optional Flower (`flwr>=1.13`) | **NOT INSTALLED (`BLOCKED`)** | Blocks `C91–C94`, `C134`; CPU `torch 2.11.0` & `torchvision 0.26.0` present |
| Hardware TEE attestation | **NOT INSTALLED (fail-closed adapter)** | `AttestationVerifier` rejects/labels mock; no root-of-trust chain |
| ZK / SNARK proof backend | **NOT INSTALLED (fail-closed adapter)** | `UnavailableProofBackend` always returns `verified=False` |
| Formal Differential Privacy (DP) | **NOT IMPLEMENTED** | `PrivacyPolicy` enforces `dp_mechanism=None` and `dp_enabled=False` |
| Multi-host distributed deployment | **NOT TESTED** | Local single-host SQLite WAL + subprocess tests only |

## 2. Explicit Threat Model and Assumptions

### Protected against (within stated local assumptions)
- Noncanonical JSON, duplicate keys, `NaN`/`Inf`, `bool`-as-`int`, oversized frames, nonreduced rationals, zero denominators.
- Duplicate/missing shard membership, population renormalization after missing data, double-counting `N` via alternate paths.
- Bit-plane salt/tail/padding tampering, cross-epoch/stale root reuse, path equivocation, contradictory surviving paths (fails closed to `ABSTAIN`).
- Adaptive audit-sample shopping, risk-budget exhaustion, generation resets, post-failure/invalidation refunds, replayed challenge transcripts across restarts/processes (`consumed_transcripts`).
- Unauthorized role invalidation, stale-generation admission tokens, retired/unknown Ed25519 keys, fixture receipts attempting deployment authorization.
- Single-host process crashes (`os._exit(23)`) and multi-process reservation/invalidation races via SQLite WAL `BEGIN IMMEDIATE`.

### NOT protected against (trusted assumptions / out of scope)
- **Private computation truthfulness:** Signatures and SHA-256 commitments prove provenance and byte integrity relative to `KeyRegistry`, **not** that a prover executed a neural network honestly.
- **Compromised global roots:** Compromising the manifest registry, commitment scheme, key administrator, OS CSPRNG, or ALL independent reference evaluators simultaneously violates stated assumptions.
- **Side-channel / aggregate privacy leakage:** No DP mechanism is enabled; binary scores and timing can leak aggregate properties.
- **Distributed network partitions / Byzantine consensus:** SQLite WAL provides single-host logical idempotency, **not** distributed network exactly-once delivery or BFT consensus.
- **Post-hoc rollback of external side effects:** `invalidate_head` flags `prior_release_requires_operator_rollback=True`; already-committed external operations are not magically undone.
