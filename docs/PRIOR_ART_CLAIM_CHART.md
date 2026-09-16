# Preliminary claim-element review

Reviewed 2026-09-16. These are technical disclosure comparisons, not conclusions
about patentability, infringement, legal status or freedom to operate. Read
published claims where identified; uninspected details remain unknown.

| Source and inspected location | Disclosed combination | Pressure on the proposed EQEE elements |
|---|---|---|
| [WO2022164808A1](https://patents.google.com/patent/WO2022164808A1/en), claims 1, 3, 5, 9, 11–16 | Client/server selection of gradient quantization, supported-level capability messages and adaptation using communication duration or channel constraints. | Adaptive precision and capability negotiation cannot be treated as distinctive by themselves. EQEE's evaluation-statistic scope and decision-bound recovery need a concrete combination analysis. |
| [US20230162047A1](https://patents.google.com/patent/US20230162047A1/en), claims 1, 7–9, 14–18 and policy-engine description | Configurable aggregation thresholds, participant monitoring, aggregation weight policies, sequence IDs and signatures; the description discusses pause/resume and rollback. | Monitoring-driven FL control, identity/version fields and rollback are close surrounding concepts. A dependency-scoped evaluation recovery mechanism needs narrower comparison. |
| [US20240080180A1](https://patents.google.com/patent/US20240080180A1/en), claims 1–3, 6, 8 | Hash-based aggregate verification, quantized client model updates and multiple-moderator verification arrangements. | Quantization combined with verification is already disclosed. EQEE signatures/probes are weaker than cryptographic verification of private metric truth; avoid equating the guarantees. |
| [Federated Calibration and Evaluation of Binary Classifiers](https://www.vldb.org/pvldb/vol16/p3253-cormode.pdf), introduction and abstract | Distributed classifier calibration and evaluation under secure aggregation and differential privacy models. | Federated evaluation and calibration are established research topics. EQEE currently provides no corresponding privacy guarantee. |
| [Federated Learning with Compression: Unified Analysis and Sharp Guarantees](https://proceedings.mlr.press/v130/haddadpour21a.html), abstract | Compressed communication and local computation are analyzed together for homogeneous and heterogeneous FL. | Compression-plus-local-work is a known design space. A new technical effect must be isolated by relevant comparison. |

## Family leads, not a legal-status report

The WO quantization publication links US20220245527A1, EP4285294A1 and
CN116830127A. The scalable FL publication links WO2022026294A1. The verification
publication links US12316737B2 and CN117675179A. These are leads for claim and
prosecution review; this pass did not compare every jurisdiction's current
claims or verify registry status. A database's displayed status is not adopted
as a legal conclusion.

## Search record

Queries included `federated learning adaptive quantization precision evidence
evaluation patent`, `federated learning rollback recovery reputation aggregation
patent`, `federated evaluation metrics quantization patent`, `federated learning
witness challenge runtime verification patent`, and `federated evaluation
sufficient statistics compression paper calibration metrics`, including
patents.google.com restrictions for patent searches. Results were followed to
the cited publications. Search-result absence is not evidence of novelty.

## Candidate interaction to investigate

The technical hypothesis is an ordered interaction among typed evaluation
statistics, checkable runtime evidence, an interval that crosses a declared
decision threshold, dependency-scoped precision or re-execution requests, and
version-checked compensation under one communication budget. No individual
component is asserted to be new. Tests map to `transport.py`, `pipeline.py`,
`protocol_study.py`, `locality.py` and `persistence.py`.

The current synthetic evidence demonstrates exercised mechanisms and records
negative efficiency/sensitivity outcomes. It does not establish an inventive
technical advantage over the cited combinations. Full disclosure/claim charts,
adjacent distributed-computation literature, inventor contribution records and
jurisdiction-specific professional review remain open tasks T17–T18.
