# EQEE-X Aegis — Phase 01 Report (C01–C20)

**PRIVATE — DO NOT PUSH TO PUBLIC `https://github.com/bnssaanirudh/EQEE`.**  
Date: 2026-12-19 · Branch: `private/eqee-aegis-phase01` · Base HEAD: `a0071f5ac1c40b6666b275a0b23c42315aef638f`.  
Assigned scope: **C01–C20 ONLY**. Tickets **C21–C140 remain `OPEN`**.

## 1. Safety, privacy, and baseline confirmation

- Remote `origin` points to the public repository `https://github.com/bnssaanirudh/EQEE.git`. Verified no active `.git/hooks/`, no global auto-push configuration, and no upstream tracking branch on `private/eqee-aegis-phase01`.
- **Zero outbound actions executed:** no `git push`, no PR/issue/branch creation on remote, no GitHub Actions triggered, no package publication, no external uploads, no patent office contact.
- Existing uncommitted changes from the prior session (`feat/integrated-recovery-and-frontier`: `eqee/incremental.py`, `eqee/orchestrator.py`, `eqee/round_store.py`, `eqee/receipt_view.py`, `eqee/static/app.js`, `evidence/decision-frontier-v1/`, etc.) were **preserved untouched**.
- Baseline verification (`runs/aegis-phase01/baseline.json`): **173 tests passed in 36.121 s (exit 0)** on Python 3.13.1 (note: remote `a0071f5` docs historically cited 165 tests / 329 hashes; this local tree already contained 8 additional tests and 44 additional archived hashes from the prior session).
- Missing optional handoff inputs recorded honestly in `runs/aegis-phase01/source_manifest.json`: `specs/EQEE_CERT_Invention_Disclosure.md`, `specs/EQEE_X_Invention_Expansion.md`, `references/cert/`, `references/x/`, and handoff ZIP were not present in the workspace. All 6 entries in `../SHA256SUMS` matched actual bytes on disk.

## 2. Design choices, schemas, and caps

- Flat opt-in modules under `eqee/aegis_*.py` preserve existing explicit setuptools packaging without altering `eqee/cli.py`, existing wire magic `b"EQEE"`, or existing `DecisionContract` / `RoundController` / `DurableRound` behavior.
- One strictly additive helper `KeyRegistry.verify_bytes(key_id, node, group, message, signature_hex) -> bool` was added to `eqee/signing.py` so `aegis_frames.py` adapts the existing optional Ed25519 backend without touching private attributes or altering existing `verify(capsule)` semantics.
- Default `Limits` (`eqee/aegis_types.py`): `max_id_bytes=128` (UTF-8 byte length), `max_shards=10_000`, `max_paths=10_000`, `max_fields_per_block=128`, `min_bit_width=1`, `max_bit_width=64`, `max_wire_bytes=1_048_576` (1 MiB), `max_scenarios=4096`, `max_abs_endpoint=2**128`.
- Canonical format (`eqee/aegis_canonical.py`): sorted compact UTF-8 JSON (`allow_nan=False`), strict byte-identity re-check on parse (rejects whitespace, unsorted keys, duplicate keys, NaN/Inf, escaped equivalents), reduced `[numerator, denominator]` `Fraction` pairs (rejects `[2,4]`, `[1,0]`, `bool`), and length-delimited SHA-256 domain-separated digests (`4B tag_len || tag || 8B payload_len || payload`).
- Protocol `eqee-aegis/1` (`eqee/aegis_frames.py`): magic `b"AEG1"`, uncompressed complete frames (`!4sII || canonical_header || payload`), rejects legacy `b"EQEE"` frames and truncated/trailing/oversized payloads. Signed envelopes authenticate header + claimed `payload_digest` with Ed25519 **before** hashing payload bytes, under separate domain `eqee-aegis/1:envelope`.
- Exact linear inequality representation (`eqee/aegis_constraints.py`): $\sum c_i x_i + \text{offset} \le 0$ in strict `int` arithmetic with scale-compatibility checks and declared hard domains for missing shards (no renormalization after missingness). Exact rational accuracy (`threshold.numerator * N - threshold.denominator * sum(correct) <= 0`) and clipped bounded loss (enforcing `domain.hi * scale <= support * max_loss`) avoid floating-point rounding drift.
- `EvaluationContractV1.from_legacy` requires `population="registered"`, matches manifest shard IDs and member counts against `DecisionContract.expected_support`, rejects admitted-only or mismatched contracts, and never upgrades legacy fixtures to trusted (`trust_mode="research_fixture"`).

## 3. Ticket completion table (C01–C20)

| ID | Status | Files | Evidence / Verification |
|---|---|---|---|
| C01 | DONE | `runs/aegis-phase01/baseline.json`, `baseline_tests.txt` | Preflight safe; `173` baseline tests OK (exit 0) |
| C02 | DONE | `docs/AEGIS_TASK_REGISTER.md`, `docs/AEGIS_HISTORY.md`, `runs/aegis-phase01/source_manifest.json` | `test_aegis_c02.py` (1 test OK); C01–C140 unique, C21–C140 `OPEN` |
| C03 | DONE | `eqee/aegis_canonical.py` | `test_aegis_c03.py` (2 tests OK) |
| C04 | DONE | `eqee/aegis_canonical.py` | `test_aegis_c04.py` (2 tests OK) |
| C05 | DONE | `eqee/aegis_types.py` | `test_aegis_c05.py` (2 tests OK) |
| C06 | DONE | `eqee/aegis_types.py` | `test_aegis_c06.py` (3 tests OK) |
| C07 | DONE | `eqee/aegis_contract.py` | `test_aegis_c07.py` (2 tests OK) |
| C08 | DONE | `eqee/aegis_contract.py` | `test_aegis_c08.py` (2 tests OK) |
| C09 | DONE | `eqee/aegis_constraints.py` | `test_aegis_c09.py` (2 tests OK) |
| C10 | DONE | `eqee/aegis_contract.py` | `test_aegis_c10.py` (2 tests OK) |
| C11 | DONE | `eqee/aegis_contract.py` | `test_aegis_c11.py` (2 tests OK) |
| C12 | DONE | `eqee/aegis_frames.py` | `test_aegis_c12.py` (2 tests OK) |
| C13 | DONE | `eqee/aegis_frames.py` | `test_aegis_c13.py` (1 test OK) |
| C14 | DONE | `eqee/aegis_frames.py`, `eqee/signing.py` | `test_aegis_c14.py` (3 tests OK) |
| C15 | DONE | `eqee/aegis_constraints.py` | `test_aegis_c15.py` (2 tests OK) |
| C16 | DONE | `eqee/aegis_constraints.py` | `test_aegis_c16.py` (1 test OK) |
| C17 | DONE | `eqee/aegis_constraints.py` | `test_aegis_c17.py` (1 test OK) |
| C18 | DONE | `eqee/aegis_constraints.py` | `test_aegis_c18.py` (2 tests OK) |
| C19 | DONE | `tests/test_aegis_c19.py` | 400 trials, 802 constraints, 9,084 box points, PASS=88, FAIL=225, ABSTAIN=87, `false_PASS=0` |
| C20 | DONE | `eqee/aegis_cli.py`, `docs/AEGIS_PHASE01_REPORT.md`, `runs/aegis-phase01/` | `test_aegis_c20.py` (1 test OK); CLI `base`/`missing`/`fail` exit 0 |

Tickets **C21–C140 remain `OPEN`** (not implemented).

## 4. Verification results

| Command | Exit | Result |
|---|---:|---|
| Baseline `python -m unittest discover -s tests -v` | 0 | **173 passed** (`36.121 s`) |
| Final `python -m unittest discover -s tests -v` | 0 | **207 passed** (`29.244 s`, 0 failed, 0 skipped, 0 blocked) |
| `python -m unittest discover -s tests -p "test_aegis_c*.py" -v` | 0 | **34 passed** (`1.279 s`) |
| `python -m compileall -q eqee scripts examples experiments` | 0 | Passed |
| `python -m eqee validate-config --config configs/reference.json` | 0 | `{"status": "valid"}` |
| `python scripts/check_evidence.py` | 0 | `PASS: 373 archived source/config/CSV hashes` |
| `python -m eqee.aegis_cli demo --scenario base\|missing\|fail` | 0 | `PASS` / `ABSTAIN` / `FAIL`, all `trust_mode="research_fixture"`, `deploy_authorized=false` |
| `python -m pip wheel --no-deps --no-build-isolation . -w runs/aegis-phase01/wheels` | 0 | Wheel built locally |

Note: Python 3.13.1 was used in this environment; Python 3.11 / 3.12 CI matrix verification was **not** executed (remote GitHub Actions forbidden during private Phase 01). Isolated historical math prototype checks (`5352` / `36392`) are NOT summed into the `207` integrated test count.

## 5. Pending risks, limitations, and prerequisites before Phase 02 (C21–C40)

- **Missing source disclosures:** Obtain local private copies of `specs/EQEE_CERT_Invention_Disclosure.md`, `specs/EQEE_X_Invention_Expansion.md`, `references/cert/`, and `references/x/` before implementing CERT bit-plane commitments (C21–C40) and X common-cause failure domains (C61–C80).
- **No cryptographic proof of computation or membership:** Phase 01 validates contract shape, frame bounds, Ed25519 provenance relative to `KeyRegistry`, and exact interval arithmetic. It does not implement salted bit-plane commitments (`aegis_commitment.py`), progressive prefix openings (`aegis_frontier.py`), independent failure-unit withdrawal reserves (`aegis_reserve.py`), durable SQLite risk/action ledgers (`aegis_store.py`), unbiased audit sampling (`aegis_challenge.py`), or release authorization (`aegis_admission.py`).
- **Python version matrix:** Confirm Python 3.11 and 3.12 compatibility locally before Phase 02 release checkpoints.
- **No TRL 4 / patent / deployment claim:** Real Flower workloads (`FEMNIST`, `CIFAR-10`, `Shakespeare`), multi-host testing, patentability review, and live deployment authorization remain open.

## 6. Exact start condition for Phase 02 (C21–C40)

Do not execute Phase 02 until explicitly authorized. Start C21–C40 only after:
1. User confirms private workspace and provides (or explicitly waives) `specs/EQEE_CERT_Invention_Disclosure.md` and `references/cert/`.
2. Phase 01 baseline gate stays green (`207` tests passing, `34` `test_aegis_c*.py` passing, `demo --scenario base` returns `PASS` with `deploy_authorized=false`).
3. Phase 02 builds directly on verified `eqee/aegis_canonical.py`, `aegis_types.py`, `aegis_contract.py`, `aegis_constraints.py`, and `aegis_frames.py` without altering legacy `eqee` wire formats or public APIs.
