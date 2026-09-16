# Local operations guide

## Requirements

Python 3.11 or newer. The reference implementation has no runtime packages outside the standard library. An editable install uses setuptools through `pyproject.toml`.

Ed25519 functionality and its tests need `python -m pip install -e '.[security]'`.
The `federated` extra declares optional framework dependencies; it does not mean
the Flower/training integration is already implemented.

## Verify configuration

From `C:\Users\aniru\Documents\EQEE`:

```powershell
python -m eqee validate-config --config configs/reference.json
```

The command emits one JSON object with `"status": "valid"`. Unknown fields, unsupported versions, invalid coverage and malformed decision rules fail closed.

## Run the complete reference round

```powershell
python -m eqee quickstart --config configs/reference.json
```

Expected behavior: four nodes submit canonical state payloads bound to SHA-256 digests and a shared runtime witness. The controller validates each payload, applies the evidence quorum, aggregates exact sufficient statistics and evaluates the configured accuracy threshold. The reference config returns `accept`, accuracy `0.7`, and coverage `1.0`.

The same path is available as:

```powershell
python examples/quickstart.py
```

## Run verification

```powershell
python -m unittest discover -s tests -v
python -m compileall -q eqee examples
```

## Run the synthetic benchmark

Choose a new output directory each time:

```powershell
python -m eqee.demo --config configs/smoke.json --out runs/smoke-001
```

The command refuses to overwrite an existing run. Keep raw results, config, ledger trace and manifest together.

## Persistent recovery ledger

`SQLiteLedger(path, initial_state)` creates a transactional SQLite database. `apply` accepts an expected version and idempotency key. `undo` succeeds only if the target action still owns the current state version. Reopening the same path restores state and ledger history.

Back up the database using SQLite's online backup API or a filesystem snapshot while the service is stopped. Copying only the main file while WAL mode is active can omit committed pages. The current reference implementation does not include automated backup, encryption or access control.

## Failure handling

- Invalid payload or digest: reject the report and include it in rejected nodes.
- Insufficient admitted support: abstain with reason `coverage`.
- Weak or concentrated evidence: abstain with the quorum reason.
- Metric interval crossing a threshold: abstain with `metric_uncertainty`.
- Byte budget below legal exact state: raise an explicit infeasible-budget error.
- Recovery version conflict: roll back the transaction and require reconciliation.

## Production work still required

Add authenticated transport, key enrollment, durable replay windows, database migrations, process supervision, metrics/alerts, backup restoration tests, network load tests and independent security review before operational deployment.

## Current local APIs

- `encode_transport(state, policies, budget=..., entropy=True)` selects legal
  numeric codecs using the actual complete zlib-frame size. `unpack_transport`
  limits both wire and expanded bytes. The round pipeline detects this frame
  format and combines its metric error bounds before deciding.
- `KeyRegistry.add(key_id, public_key, node=..., group=...)` binds credentials to
  administrator-provisioned identities. Set `require_signature=True` and supply
  that registry to `RoundController` to require authenticated reports. Retiring a
  key disables it; register a new key for the same node/group to rotate.
- `SQLiteKeyRegistry(path)` persists the same provisioned public keys and
  retirement flags across process restarts. It fails closed on malformed rows;
  cross-process enrollment refresh, HSM storage and distributed rotation are
  still deployment responsibilities.
- Pass a `SQLiteReplayWindow` to the controller for monotonic per-node/round
  replay checks across restarts. Replay TTL must cover the live challenge's
  acceptance window. Provisioning and lifecycle policies remain application
  responsibilities; do not recreate expired challenges as if they were new.
- `SQLiteLedger.apply(..., action_kind='A3', expires_at=...)` records a timed
  mutation. `expire(now)` returns compensated IDs and version conflicts.
  Checkpoint restore/undo is transactional across its changed keys. These are
  local storage primitives, not an integrated multi-host controller.
- `NetworkPolicy`, `simulate_network` and `summarize_network` provide a seeded
  synchronous link model. They account for every attempted message, fixed
  application bytes, delivered delay percentiles and injected persistent
  dropouts. Run `python scripts/run_network_sweep.py --out
  evidence/network-sweep-v3` to reproduce the recorded 10/50/100/500-client
  sweep. Missingness is transport-observable; no controller detection or
  production latency claim follows from this harness.

The earlier production checklist above is historical for the initial release:
local replay, schema migration and SQLite key provisioning now exist.
Distributed coordination, process-crash/backup tests and transport deployment
remain.
# Console and source release (0.4.0)

Run `Start-EQEE.ps1` from the project root, or `python -m eqee.web --port 8765`.
Visit http://127.0.0.1:8765. Ctrl+C stops the service. It is a local research
console; do not put it behind a public proxy. Only one trial can run at once.
The web form caps trials at 100 clients to keep interaction bounded; the
Python protocol API supports larger explicit experiments.

Export JSON before closing/reloading the browser: its last-20-trial history is
not persistent. A low budget is a valid experiment and may yield abstention.
If startup reports an occupied port, select another port and use that URL.

Reproduce a trusted local bundle with:

```powershell
python scripts/reproduce_bundle.py evidence/protocol-study-v8 --out runs/replay-new
```

This executes archived Python code; use it only on source you trust. The output
directory must be new. It verifies input hashes first and reports byte-for-byte
CSV equality. Create a portable source snapshot (including UI assets and
evidence) using `python scripts/package_source.py --out dist/EQEE-source.zip`.
The ZIP contains a SHA-256 manifest and is verified immediately after writing.
It is a source distribution, not a verified installable wheel. Git metadata is
not included. See `evidence/RELEASE_0_4_REVIEW.md` for local build restrictions.
