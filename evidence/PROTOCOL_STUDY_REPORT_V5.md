# Executed protocol study v5

The current source rerun is archived in `protocol-study-v5/`. It contains the
same 20-seed, 20-client, four-scenario protocol matrix and independently
executed A0–A6 rows described in `PROTOCOL_STUDY_REPORT_V4.md`, with the final
local parser hardening and durable SQLite key registry included in its source
snapshot. `reproduction-check.json` reports `config`, `sources`, `csv_hashes`
and `archived_replay_exact` all true.

The observed mechanism values remain unchanged from v4: full control has zero
wrong decisions in healthy, threshold, runtime-fault and low-evidence
scenarios; no-feedback and equal-runtime-vote variants abstain; no-witness
accepts the injected runtime fault; no-locality performs broader recovery;
and the sensitivity ablation is a negative byte/result finding in this
constructed fixture. See `PROTOCOL_STUDY_REPORT_V4.md` for the table and
`docs/PAPER_DRAFT.md` for interpretation, limits and next experiments.

This bundle remains exploratory evidence. It does not establish a matched-spend
advantage, trained-model generalization, patentability, TRL maturity or
production reliability.

