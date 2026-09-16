# Executed protocol study v6

The final current-source rerun is archived in `protocol-study-v6/`. It uses
the same 20-seed, 20-client, four-scenario protocol matrix and independently
executed A0–A6 rows summarized in `PROTOCOL_STUDY_REPORT_V4.md`; this snapshot
also includes the final large-number, quorum/replay fail-closed fixes. Its
`reproduction-check.json` reports `config`, `sources`, `csv_hashes` and
`archived_replay_exact` all true.

Observed mechanism values remain unchanged: full control has zero wrong
decisions in the four constructed scenarios; no-feedback and equal-runtime
vote variants abstain; no-witness accepts the injected runtime fault;
no-locality performs broader recovery; and the sensitivity ablation is a
negative byte/result finding in this fixture. This is exploratory synthetic
evidence, not a matched-spend advantage, trained-model result, patentability,
TRL or production-reliability claim.

