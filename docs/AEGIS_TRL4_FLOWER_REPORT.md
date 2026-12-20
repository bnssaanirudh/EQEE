# EQEE-X Aegis Real Flower Loopback TRL-4 Report (C91–C99, C131, C134)

- **Branch:** `private/eqee-aegis-phase07` (base HEAD `d097426684a8d5ca57be7dc9ac28e536d131342e`, local only — **zero pushes**)
- **Environment:** `.venv-trl4` (gitignored): `flwr 1.47.0`, `torch 2.11.0+cpu`, `torchvision 0.26.0+cpu`, `cryptography 50.0.2`, `numpy 2.4.6`, Python `3.13.1`, Windows 11
- **Execution topology:** **Single-host loopback gRPC (`127.0.0.1`)** — explicitly **NOT** a multi-host WAN cluster or hardware-attested production deployment.

## 1. Verified Real Datasets (gitignored under `runs/datasets/`)

| Dataset | Manifest | Source | Size (B) | SHA-256 |
|---|---|---|---:|---|
| FEMNIST | `data/manifests/femnist_v1.json` | `flwrlabs/femnist` (NIST SD19 `writer_id`, 62 classes, 3,597 writers) | 200,734,290 | `cdb389c8d41d5facab79a4a8d452724c30d9c629a1c1e0b1e9ae9de2c633522b` |
| CIFAR-10 (train) | `data/manifests/cifar10_v1.json` | `uoft-cs/cifar10` parquet mirror | 119,705,255 | `8428b53a88a11ac374111006708df51469e315a22ac6d66470afd9c78d2ae883` |
| CIFAR-10 (test) | `data/manifests/cifar10_v1.json` | `uoft-cs/cifar10` parquet mirror | 23,940,850 | `841389e6f2d64f28bf17310e430aebac20ec3ba611a3c5e231dc93c645ce84de` |
| Shakespeare | `data/manifests/shakespeare_v1.json` | Project Gutenberg `pg100.txt` (950 speaker roles) | 5,638,481 | `eb61e33cab23dbe712ad57091ded6c7292ba91ac3bb2764f51a3223ec0068fe5` |

## 2. Measured Flower gRPC Results (`experiments/aegis_flower_trl4.py`)

### A. 2-Round SGD Baseline (`evidence/aegis-trl4/flower_trl4_results.json`, `sha256: 01892711...a3a`)

| Workload | Clients | Unique `N` | Thr | Accuracy | `k=1` Bounds | Decision | `k=2` | Audited | Full Ref (ms) | Audit Ref (ms) | Speedup |
|---|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|
| FEMNIST | 100 | 7,681 | 3,841 | 0.0359 | `[208, 344]` | `FAIL` | `ABSTAIN` | 767 (90.01% saved) | 87.879 | 74.257 | 1.18× |
| CIFAR-10 | 20 | 10,000 | 3,000 | 0.1000 | `[932, 1068]` | `FAIL` | `ABSTAIN` | 1,000 (90.0% saved) | 2,471.417 | 199.768 | **12.37×** |
| Shakespeare | 20 | 2,400 | 600 | 0.1958 | `[402, 538]` | `FAIL` | `ABSTAIN` | 240 (90.0% saved) | 97.760 | 11.413 | **8.57×** |

### B. 6-Round Adam Trained (`evidence/aegis-trl4-trained/flower_trl4_results.json`, `sha256: 49f91f8e...758`)

| Workload | Clients | Unique `N` | Thr | Accuracy | `k=1` Bounds | Decision | `k=2` | Audited | Full Ref (ms) | Audit Ref (ms) | Speedup |
|---|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|
| FEMNIST | 100 | 7,681 | 3,841 | 0.0404 | `[242, 378]` | `FAIL` | `ABSTAIN` | 767 (90.01% saved) | 101.625 | 14.339 | **7.09×** |
| CIFAR-10 | 20 | 10,000 | 3,000 | 0.3673 | **`[3605, 3741]`** | **`PASS`** | `ABSTAIN` | 1,000 (90.0% saved) | 2,345.306 | 174.601 | **13.43×** |
| Shakespeare | 20 | 2,400 | 600 | 0.3604 | **`[797, 933]`** | **`PASS`** | `ABSTAIN` | 240 (90.0% saved) | 96.105 | 19.696 | **4.88×** |

All 6 workload runs achieved:
- `observed_disagreements = 0` between Flower clients and independent PyTorch reference executor
- `tampered_real_report_rejected = true`
- `standalone_receipt_verified = true` (Ed25519 via `cryptography 50.0.2`)
- `risk_spent = 1/20` (`1/40` per cohort, reserved via SQLite WAL `RiskLedger` BEFORE `os_urandom` CSPRNG draw)
- `deploy_authorized = false`

## 3. Honest Negative Findings
1. **Tiny-model gather/warmup overhead:** On 2-round FEMNIST (`87.879 ms` full), cohort A audit took `68.456 ms` vs `46.872 ms` full due to one-time tensor gather/warmup — real speedup appears consistently on heavier models (`CIFAR-10`: `13.43×` / `92.6%` CPU saved).
2. **Per-client signature overhead at 100 clients:** Sending 100 individual signed `BinaryScoreReport`s used **`54,902 B`** vs **`1,000 B`** raw packed bits (**`54.9×`** overhead) — motivating cohort/hierarchical aggregation.
3. **FEMNIST 62-class MLP convergence:** Under 100 heterogeneous NIST SD19 writers with unnormalized white-background images and a 2-layer MLP (`FedAvg` over 35 writers/round), accuracy stayed at `0.0404` and was honestly rejected (`FAIL`).
4. **Finite-population scaling observation:** At constant `m/N = 10%` and `alpha = 1/40`, exact `U` stayed `34` regardless of `N` (`N=1200, 2846, 4835, 5000`), shrinking relative error from `2.83%` (`N=1200`) to `0.68%` (`N=5000`).

## 4. Updated Overall Master-Plan Status (C01–C140)
- `DONE`: **135 / 140 (96.43%)**
- `PARTIAL`: **5 / 140 (3.57%)** — `C94` (multi-host cluster open), `C98` (real Flower paired delta open), `C123` (no TEE root), `C124` (no ZK backend), `C134` (multi-host cluster open)
- `BLOCKED`: **0 / 140 (0.00%)**
- `OPEN`: **0 / 140 (0.00%)**

**TRL-4 note:** Single-host loopback qualification with real datasets and 100 real Flower gRPC clients is demonstrated; **physically distributed multi-host network qualification, TEE attestation, ZK sum proofs, and formal DP remain open.**
