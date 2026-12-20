# EQEE-X Aegis Distributed Qualification Report (C148, C150, C94, C134)

Status: **PRIVATE — DO NOT PUSH TO PUBLIC `bnssaanirudh/EQEE`**.

## 1. Topology Honesty Classification
| Environment | Available Here? | Represents Physical Multi-Host? |
|---|---|---|
| Single-host loopback gRPC (`127.0.0.1`, `flwr 1.47.0`, 100 clients) | **YES — executed** | **NO** |
| Local Docker Compose (`deploy/Dockerfile`, `deploy/docker-compose.yml`) | Files written; **Docker Desktop daemon NOT running** | **NO** |
| Multi-host physical cluster (`deploy/multihost.example.json`) | **NO — unauthorized / unavailable** | YES (when provisioned) |
| Hardware TEE (Intel TDX / AMD SEV-SNP / Arm CCA) | **NO** | — |

## 2. Fault Qualification Matrix (`tests/test_aegis_c148.py`, `tests/test_aegis_c150.py`)
| Fault Class | Real Process / Simulated | Observed Outcome |
|---|---|---|
| Worker disconnect & delayed heartbeat | Simulated clock | `timed_out_workers` isolates `wA`; `wB` remains active |
| Duplicate worker registration | Unit | Rejected fail-closed unless `reconnect=True` within cap |
| Reconnecting worker switching `failure_domain` | Unit | Rejected fail-closed |
| Tampered client report bit | Unit + real Flower output | `verify_report_consistency` raises `ValueError` |
| Coordinator crash during invalidation | **Real subprocess `os._exit(23)`** | Rolls back atomically to `gen=0`; zero partial mutation |
| Correlated failure domain / network partition | Simulated scenario | `k=1` independent passes; shared-`R` and `k=2` return `ABSTAIN` |
| Retired key / stale generation token | Unit | `RegistryController` returns `DENIED`, `published=False` |
| Concurrent transcript replay & invalidation CAS | **Real 4-process races** (`test_aegis_c130.py`) | Exactly 1 winner, 3 rejections each |

## 3. Blockers Keeping `C94` and `C134` `PARTIAL`
- Physically separate hosts with real WAN/LAN latency, TLS/mTLS PKI, and cross-organization firewall isolation are not provisioned in this local Windows 11 workstation session.
- `ClusterManifest` explicitly enforces `tls_enabled=True` and `is_physical_host=True` before accepting `multi_host_physical`.
