# EQEE-X Aegis Deployment & Hardware Attestation Runbook

> [!IMPORTANT]
> **Current Qualification Status:** Physical multi-host deployment (`C94`, `C134`, `C148`) and real hardware-backed TEE attestation (`C123`, `C151`) have **NOT** been executed on real remote hosts or TEE hardware in this repository. All five tasks remain honestly marked **`PARTIAL`**. Nothing in this directory may be cited as multi-host WAN or hardware-TEE qualification until the checks below are executed and archived with SHA-256 checksums.

---

## 1. Local Docker Compose Integration (Single-Host Only)

`deploy/docker-compose.yml` exercises the CLI demos (`aegis-demo`, `cert-demo`, `x-demo`) inside isolated containers on one Docker host. Containers sharing a host kernel **are NOT independent physical hosts or fault-isolated failure domains**.

Prerequisites: Docker Engine / Docker Desktop daemon running locally.

```bash
docker compose -f deploy/docker-compose.yml up --build --abort-on-container-exit
docker compose -f deploy/docker-compose.yml down
```

Note: `EQEE_TOPOLOGY` is pinned to `docker_compose_single_host` and `EQEE_DEPLOY_DRY_RUN=true`.

---

## 2. Physical Multi-Host Flower Cluster (Closes `C94`, `C134`, `C148`)

Requires explicit infrastructure authorization and **at least 3 physically distinct machines** across independent failure domains (e.g., separate racks, VPCs, or organizations).

### Step 2.1 — Prepare TLS/mTLS & Configuration
1. Copy `deploy/multihost.example.json` to a private operator path (do **not** commit credentials or private keys).
2. Issue mutual-TLS certificates from an operator-managed CA for:
   - Coordinator (`server.crt`, `server.key`) with SAN matching `coordinator_host`.
   - Each worker (`worker-<id>.crt`, `worker-<id>.key`) with unique `CN`/`SAN` matching `worker_id`.
3. Replace every `REPLACE_WITH_*` hostname placeholder and assign truthful `failure_domain` labels representing real shared infrastructure (rack, power zone, cloud region, org).
4. Export the per-worker bearer token via `EQEE_WORKER_TOKEN` (never hardcode in JSON).

### Step 2.2 — Launch & Verify
1. On each host, verify Python 3.11+ and install `pip install -e ".[security,zk,federated]"`.
2. Ensure only `coordinator_port` (e.g. `8443/tcp`) is reachable from worker egress CIDRs; block unauthenticated ingress.
3. On the coordinator, start your mTLS Flower `SuperLink` / gRPC server bound to the private interface with `--ssl-ca-certfile`, `--ssl-certfile`, `--ssl-keyfile`.
4. On each physical worker host, register via `eqee/aegis_multihost.py` and connect its Flower client using the coordinator CA + client certificate.
5. Execute real fault drills on physical hosts (never simulated threads):
   - Unplug/block one worker host mid-round → confirm hard-domain `[0, N_shard]` missing-shard fallback (no renormalization).
   - Disconnect one correlated failure domain (e.g. shared rack/NAT) → confirm `k`-domain scenario collapse to `ABSTAIN`.
   - Send duplicate worker registration or stale generation report → confirm fail-closed rejection.
   - Restart the coordinator process (`SIGKILL`) during risk reservation → confirm SQLite WAL durability and non-resetting `RiskLedger`.
6. Archive raw JSON outputs, NTP clock-skew measurements, network RTT/throughput logs, TLS cert fingerprints (public metadata only, **no private keys**), and SHA-256 checksums under a new directory (e.g. `evidence/multihost-<date>/`).

Only after step 5–6 pass on distinct physical hosts should `C94`, `C134`, and `C148` be moved from `PARTIAL` to `DONE`.

---

## 3. Hardware-Backed TEE Attestation Integration (Closes `C123`, `C151`)

`eqee/aegis_attestation.py` currently enforces policy, freshness nonce checks, firmware/model/runtime measurement binding, replay detection, and permanent rejection of `is_mock=True` quotes. Because this repository has no access to physical TEE silicon or platform certificate chains, non-mock quotes currently fail closed with:

```
PlatformAttestationDecision(
    status='UNSUPPORTED_NO_HARDWARE_ROOT',
    deploy_authorized=False,
    trusted_hardware_chain=False,
    proves_metric_truth=False,
    reason='platform_root_cert_chain_absent_in_this_host',
)
```

### Integration Requirements on Real TEE Hardware
1. **Supported platforms (`SUPPORTED_TEE_PLATFORMS`):**
   - `intel_tdx`: verify quote signature and TCB level against Intel DCAP / PCK / Intel SGX Root CA (e.g. Intel `qvl` / `dcap-qvl`), checking `MRTD`, `RTMR0..3`, and `report_data == SHA256(nonce || model_digest || runtime_digest)`.
   - `amd_sev_snp`: verify attestation report signature chain `VCEK -> ASK -> ARK` (pinned AMD root certificates), checking `MEASUREMENT`, `TCB_VERSION`, and `REPORT_DATA`.
   - `arm_cca`: verify Realm token + Platform token under pinned Arm/HES root keys and realm initial measurement (`RIM`).
2. **Persist seen nonces durably** (SQLite WAL table) across coordinator restarts rather than only in `self._seen_nonces` in memory.
3. **Wire verified hardware root checks** behind an explicit backend interface before ever returning `trusted_hardware_chain=True`. Keep `allow_mock_for_deployment=False` permanently enforced (`ValueError` otherwise).
4. **Negative tests required on real hardware:**
   - Tampered quote byte (1-bit flip) → `REJECTED`.
   - Wrong `MRTD`/`MEASUREMENT` or `runtime_digest` → `REJECTED`.
   - Replayed nonce across coordinator restart → `REJECTED`.
   - Expired quote / stale TCB → `REJECTED`.
   - Mock quote (`is_mock=True`) → `MOCK_UNTRUSTED` (`deploy_authorized=False`).
5. **Scope caveat:** Even a valid hardware-backed attestation quote proves *which measured runtime executed on the attested TEE*, **not** that the training dataset, labels, or contract metric definition were semantically truthful (`proves_metric_truth` must remain `False`).

Only after real quote verification + negative tests pass on actual Intel TDX, AMD SEV-SNP, or Arm CCA hardware should `C123` and `C151` be moved from `PARTIAL` to `DONE`.
