# Contributing

## Development contract

Read `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/TRUST_AND_ESTIMAND.md` and `tasksheet.md` before changing behavior. Implement one task-sheet acceptance criterion at a time.

For behavior changes, write a test that demonstrates the missing or broken result, observe the expected failure, implement the smallest coherent change, then run the focused and full suites. Preserve negative experimental results and update `HISTORY.md` with observed commands and limitations.

## Local verification

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

Set `EQEE_PYTHON` to a specific Python executable if `python` is not on PATH.

## Research integrity

Keep configs, seeds, raw outputs, source hashes and environment details together. Do not tune against held-out traces, average client percentages when the estimand is example-weighted, omit rejected population mass, or describe synthetic fixtures as operational results. Mark hypotheses, measurements and legal opinions separately.

## Commit scope

Use small commits with tests and documentation for the behavior changed. Never commit secrets, datasets without redistribution rights, generated caches, local SQLite databases or overwritten evidence bundles.
