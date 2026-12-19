# EQEE — EvidenceQuorum-backed EntropyEncoder

A research project for communication-efficient, evidence-aware federated evaluation. Based on the supplied 18-page technical disclosure; document instructions are treated as source proposals, not executable authorization.

## Start here

### Get the project

```sh
git clone https://github.com/bnssaanirudh/EQEE.git
cd EQEE
python -m pip install -e ".[security]"
python -m unittest discover -s tests -v
python -m eqee.web
```

Python 3.11 or newer is required. Open http://127.0.0.1:8765 after starting
the console. The security extra enables Ed25519 and the complete test suite.
The repository includes GitHub CI for Python 3.11/3.12 on Windows and Linux.

### Open the local UI

From the project root on Windows, run:

```powershell
.\Start-EQEE.ps1
```

Open **http://127.0.0.1:8765**. Alternatively use `python -m eqee.web`.
The console provides six scenarios, seven mechanism ablations, client/seed/byte
controls, decision and recovery traces, session history and JSON export.
It binds only to the local computer. Stop it with Ctrl+C; choose another port
with `python -m eqee.web --port 8766` if 8765 is occupied.
History is kept only while the page stays open; export runs you want to retain.
See `docs/UI_DESIGN.md` and `evidence/RELEASE_0_4_REVIEW.md` for the tested scope.

- `tasksheet.md`: prioritized work packages, dependencies, acceptance criteria and status.
- `HISTORY.md`: factual action history; Git records exact changes.
- `WORKTREE.md`: repository structure and development worktree commands.
- `docs/ARCHITECTURE.md`: system design, mathematical constraints and trust boundaries.
- `docs/TRUST_AND_ESTIMAND.md`: population metric, admission coverage, trust and privacy contract.
- `docs/BENCHMARK_PROTOCOL.md`: experiments and maturity gates.
- `docs/PATENT_RESEARCH.md`: candidate contributions, prior-art pressure and evidence requirements.
- `evidence/SMOKE_REPORT.md`: measured first-run results and limitations, with raw evidence.
- `docs/IMPLEMENTATION_STATUS.md`: implemented modules, verification and next engineering slice.
- `docs/LOCAL_COMPLETION_AUDIT.md`: requirement-level gaps and evidence corrections.
- `evidence/PROTOCOL_STUDY_REPORT.md`: executed ablation results and limitations.
- `evidence/PROTOCOL_STUDY_REPORT_V6.md`: historical protocol snapshot and hashes.
- `evidence/RELEASE_0_4_REVIEW.md`: current console, red-team and scaling review;
  `evidence/protocol-study-v8/` contains the current archived benchmark.
- `evidence/network-sweep-v3/summary.json`: current-source seeded delay/loss/dropout scaling evidence.
- `docs/PAPER_DRAFT.md`: internal working paper with measured results and open gates.
- `docs/INVENTION_DISCLOSURE_DRAFT.md`: technical disclosure map for human/counsel review.
- `docs/OPERATIONS.md`: installation, commands, persistence and failure handling.
- `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`: project maintenance contracts.

## Current enhancement status

The September updates add contract-bound population decisions, ingestion limits,
rejection scenarios, and tested incremental/planning/recovery components.
See [TRL 4 progress](docs/TRL4_PROGRESS.md) for implemented work, evidence and
remaining gates. TRL 4 has **not** yet been achieved.

### Durable laboratory rounds

```sh
python experiments/durable_recovery_study.py --clients 100 --out runs/new-recovery-study
python experiments/decision_frontier.py --clients 10 --out runs/new-frontier-study
python -m eqee.web --port 8767 --ledger runs/new-recovery-study/committed.db
```

This tests signed synthetic clients, actual process crashes, persistent receipts,
and the integrated `ContributionTree` + `planner.choose()` recovery loop.
The `decision_frontier.py` pilot evaluates frozen local `scikit-learn` predictions
(`breast_cancer`, `digits`, zero download) — archived under `evidence/decision-frontier-v1/`.
The console's **Refresh ledger** button shows saved decisions, uncertainty components,
and recovery action counts read-only. Use a fresh output directory. Neither script
replaces the required real-data Flower workloads (`FEMNIST`, `CIFAR-10`, `Shakespeare`).

## Scope

The first deliverable is a dependency-free Python reference prototype with numeric codecs, evidence admission, a coverage-gated quorum, interval-triggered precision recovery and a reversible local ledger. It is an engineering foundation, not a completed federated ML platform or a patentability finding. The document's full TRL-3 gate remains open until all its tests are satisfied.

The implementation also includes validated confusion matrices, calibration bins, Brier sufficient statistics, support-aware aggregation, a versioned failure-locality DAG and interval-aware decision rules.

Run from the project root using Python 3.11 or newer:

```powershell
python -m unittest discover -s tests -v
python -m eqee validate-config --config configs/reference.json
python -m eqee quickstart --config configs/reference.json
python -m eqee.demo --config configs/smoke.json --out runs/smoke
python -m eqee.benchmark --config configs/benchmark.json --out runs/protocol
```

Optional editable installation exposes the same demo as `eqee-demo`:

```powershell
python -m pip install -e .
eqee-demo --config configs/smoke.json --out runs/smoke-installed
```

The standard-library reference path needs no model downloads, GPU, API keys or paid services. Signature tests additionally require the `security` extra (`python -m pip install -e '.[security]'`). Real model evaluation, Flower integration and complete compression baselines remain in `tasksheet.md`.

Numeric payloads now travel through bounded raw/zlib frames and contribute their error bounds to the coordinator decision. The protocol study executes seven feature-removal variants over six synthetic scenarios; it is distinct from the older scalar compression proxies.

The local network harness (`eqee.network` and `scripts/run_network_sweep.py`)
records one bounded message outcome per client and round, p50/p95/p99 delivery
delay, loss/dropout counts, application bytes and a transport-observable fault
signal. It is a deterministic link model; it does not replace a real network
emulator or multi-host deployment.

## Research principle

Measure whether witness/evidence feedback improves semantic reliability per transmitted byte. A negative result is valid. Never substitute demonstration scenarios for held-out experiments or call a hash proof that private data are truthful.
