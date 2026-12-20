# EQEE-X Aegis Reproducibility & Lock Guide (C158)

## Optional Extras (`pyproject.toml`)
- Core (`pip install -e .`): zero runtime dependencies (Python `>=3.11`, stdlib + SQLite WAL).
- `.[security]`: `cryptography>=43` (Ed25519 signatures).
- `.[pilot]`: `scikit-learn>=1.5`, `numpy>=1.26` (resolves skipped `tests/test_real_prediction_fixture.py` in CI via dedicated `pilot-optional` job).
- `.[zk]`: `ecdsa>=0.19` (NIST P-256 Pedersen + CDS94 HVZK binary-sum proof).
- `.[federated]`: `flwr>=1.13`, `torch>=2.4`, `torchvision>=0.19`, `pyarrow>=15`, `pillow>=10`.
- `.[notebooks]`: `nbformat>=5.9`, `nbclient>=0.9`, `matplotlib>=3.8`, `scipy>=1.11`.

## Clean-Environment Reproduction Commands
```bash
python -m venv .venv-trl4
.venv-trl4/Scripts/python -m pip install -e ".[security,pilot,zk,federated,notebooks]"
python scripts/check_evidence.py
python scripts/check_datasets.py
python scripts/generate_sbom.py
python -m unittest discover -s tests -v
python experiments/aegis_phase08_comm.py --out runs/aegis-phase08
python experiments/aegis_fl_improved.py --out runs/aegis-phase08
python scripts/build_notebooks.py
```

Archived lock snapshot & CycloneDX-1.5 JSON SBOM are tracked at `evidence/aegis-phase08/requirements-lock.txt` and `evidence/aegis-phase08/sbom.json` (fresh regenerations write to gitignored `runs/aegis-phase08/`).
No expensive dataset downloads run during normal GitHub CI commits.
