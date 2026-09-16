# Patent-oriented research dossier

Date: 2026-09-15. Preliminary technical search, not a patentability or freedom-to-operate conclusion. Jurisdiction not selected. The source document discusses India; this project does not assume that is the user's filing choice.

## Candidate inventive nucleus

Investigate the ordered control loop: typed federated evaluation state -> precision from semantic sensitivity/coding cost -> bound evidence to common runtime challenge -> evidence/coverage gate -> localize uncertainty -> refine only affected state -> reconcile through versioned reversible actions. The scientific question is whether this ordered interaction has a measurable technical effect beyond the known parts.

## Source-derived versus added contributions

| Element | Origin | Status | Evidence required |
|---|---|---|---|
| Evaluation-state compression, evidence capsules, common probes, quorum-to-precision feedback, locality and reversible ledger | Supplied PDF §§3–10 | Partial reference embodiment | Full coupled-vs-uncoupled experiments |
| Decision-interval escalation with explicit abstention | Proposed in this project (E1/E2); overlaps established interval/error-bound ideas | Scalar honest-encoder implementation | Verified bounds across real state graphs; uncertainty/coverage curves; adjacent prior-art search |
| Normalized influence check and coverage on supporting nodes | Engineering clarification of PDF quorum, not a novelty assertion | Implemented fail-closed check | Low-evidence majority and collusion sweeps; admit availability trade-offs |
| Version-bound inverse actions with idempotency and conflict rejection | Proposed concrete implementation (E3); adjacent to transactions/event sourcing | In-memory implementation | Durable crash tests and concurrent compensation comparison |
| Total budget across challenges, metadata and recovery | Engineering addition E4; not intrinsically new | Application-byte smoke accounting | Real network traces and matched-budget control comparisons |

Additional complexity does not automatically improve patent strength. Retain only features whose interaction is described concretely and experimentally justified. Do not claim interval arithmetic, hashing, entropy coding, reputation or transactional rollback in isolation as new.

## Verified nearby sources

The 2026-09-16 follow-up inspected selected published claims and family leads;
see `PRIOR_ART_CLAIM_CHART.md`. No novelty conclusion follows from that review.

Search scope: title/identifier checks for principal references in the source PDF and a limited subject-matter search. Full-text claim charting remains T17. Read dates are 2026-09-15. Findings below are deliberately narrow.

| Source | What the inspected source supports | Pressure on EQEE / next check |
|---|---|---|
| [AdaQuantFL, Jhunjhunwala et al., 2021](https://arxiv.org/abs/2102.04487) | Adapts model-update quantization during training. | Adaptive precision is known. Inspect full algorithm for feedback signals and state scope. |
| [Isik et al., AISTATS 2024](https://proceedings.mlr.press/v238/isik24a.html) | Exploits server side information to compress federated model-update distributions. | Entropy/side-information compression is crowded. Do not reuse reported compression gains as EQEE results. |
| [CI+KL, Information Sciences 748, 2026](https://www.sciencedirect.com/science/article/pii/S0020025526004275) | Publisher abstract/highlights describe confidence/divergence weighting and mixed-precision training. | Particularly close combination; inspect full methods for any adaptive feedback, witnesses and recovery. Abstract review cannot establish absence. |
| [Flower evaluation aggregation documentation](https://flower.ai/docs/framework/how-to-aggregate-evaluation-results.html) | Evaluation aggregation is customizable and uses weighting mechanisms. | Custom weighted evaluation alone is not a distinguishing research contribution. Pin adapter version at implementation. |
| [US20230214713A1](https://patents.google.com/patent/US20230214713A1/en) | Publication concerns communication-efficient federated learning with global model compression; title/publication identity verified. | Map actual independent and dependent claims and family members before assessing overlap. No legal-status conclusion taken from aggregator metadata. |

Other source-PDF references, including FedSSV, reputation weighting and 2026 non-IID metric research, still require full bibliographic and technical verification. No claim is made that no reference anticipates EQEE.

## Claim-element worksheet for T17

Search by element combinations: "federated evaluation" AND compression; "distributed evaluation" AND witness; "adaptive precision" AND quorum; "selective re-evaluation" AND rollback; confidence aggregation AND mixed precision; versioned compensation AND state recovery. Expand through backward/forward citations and patent families, including analogous distributed computation outside FL.

For each candidate reference record publication/priority date, family, exact claim or section, disclosed element, combination/order, technical problem, distinction, obviousness risk and unresolved ambiguity. Mark an element `unverified`, not `absent`, until the relevant full disclosure is read. Search public patent databases plus peer-reviewed/preprint literature; document negative searches and date cutoffs. This initial search is not exhaustive.

## Technical disclosure outline

1. Technical problem and concrete failure trace: legal low precision changes an evaluation gate.
2. Typed block schema, exact-field policy, encoder/decoder and total budget.
3. Capsule validation and which evidence is checkable versus claimed.
4. Probe construction, expected execution path and calibrated tolerances.
5. Quorum definition, normalized influence, diversity and abstention.
6. Dependency mapping and action-selection rule, including unresolved conditions.
7. Versioned ledger, inverses, expiry, crash and concurrent-write behavior.
8. Executable embodiment and alternative transport/framework embodiments.
9. Baseline/ablation results, technical effects and limitations.
10. Human inventor contribution records and professional claim review.

Potential effect claims must cite actual result bundles: transmitted bytes at fixed fidelity; recovery work at fixed acceptance coverage; erroneous runtime acceptance; restored state correctness; memory/latency. The present smoke run can show a constructed numerical behavior only.

## Legal scope and provenance

For a US application, eligibility does not replace the separate requirements of novelty, nonobviousness and adequate description. See [USPTO MPEP 2103](https://www.uspto.gov/web/offices/pac/mpep/s2103.html). Jurisdiction-specific assessment, including India if selected, is pending; the source PDF's legal statements are not adopted as verified legal conclusions.

Keep human-origin idea notes, dated experimental decisions, source attribution and AI-assisted changes distinct. The assistant's Git author identifies tool activity, not inventorship. This project has not been filed, shared to a remote, licensed for public release, or cleared for freedom to operate. Patentability remains an open claim-by-claim question.
