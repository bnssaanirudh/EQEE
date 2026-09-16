# Executed protocol study v4

Run date: 2026-09-16. This is the current-source rerun of the v3 exploratory
protocol study. The bundle is `protocol-study-v4/`; its archived replay,
source hashes and CSV hashes are recorded in
`protocol-study-v4/reproduction-check.json`.

The bundle contains 160 scalar compression rows, 120 scalar aggregation rows,
80 full protocol rows and 560 independently executed A0–A6 rows. It uses 20
seeds and 20 synthetic clients. The protocol scenarios are healthy,
near-threshold quantization, an injected runtime loss offset and a
low-evidence negative-vote majority. The typed state frames, zlib transport,
capsule envelopes, request/response byte accounting, action ledger and
`RoundController` are exercised.

The v4 observations match the v3 report:

| Scenario / method | Wrong decisions | Abstentions | Average bytes |
|---|---:|---:|---:|
| Healthy / full | 0/20 | 0/20 | 16,208.2 |
| Healthy / no entropy | 0/20 | 0/20 | 24,591.0 |
| Threshold / full | 0/20 | 0/20 | 28,656.5 |
| Threshold / no feedback | 0/20 | 20/20 | 16,302.0 |
| Runtime fault / full | 0/20 | 0/20 | 19,273.0 |
| Runtime fault / no witness | 20/20 | 0/20 | 16,204.8 |
| Runtime fault / no locality | 0/20 | 0/20 | 19,393.6 |
| Low-evidence majority / full | 0/20 | 0/20 | 16,232.2 |
| Low-evidence majority / equal votes | 0/20 | 20/20 | 16,232.2 |

Removing sensitivity did not worsen decisions and reduced threshold bytes to
28,222.1 in this fixture. Removing reversibility left state uncompensated in
all 20 threshold and all 20 runtime-fault runs. These are mechanism checks,
not independent matched-spend evidence: the data and faults are synthetic,
there are no trained models or remote clients, error certificates are honest
encoder bounds, and C1/C4/C5/C6 remain scalar proxies. No patentability,
communication advantage, TRL or production claim follows.

For the full interpretation and proposed next experiments, see
`evidence/PROTOCOL_STUDY_REPORT.md` and `docs/PAPER_DRAFT.md`.

