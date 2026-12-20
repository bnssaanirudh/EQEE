FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY eqee/ ./eqee/
COPY configs/ ./configs/
COPY data/manifests/ ./data/manifests/

# Core standard-library + optional security & federated extras (no raw secrets or datasets baked in).
RUN pip install --no-cache-dir -e ".[security,federated]"

# Default to dry-run read-only demo; override command for coordinator/worker roles.
CMD ["python", "-m", "eqee.aegis_cli", "aegis-demo"]
