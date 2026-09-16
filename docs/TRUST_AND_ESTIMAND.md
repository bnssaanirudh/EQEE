# Trust, estimand and privacy contract

Status: implementation contract for the local reference prototype, 2026-09-16.

## Population quantity being estimated

The default global evaluation metric is computed from additive sufficient statistics over admitted examples. Accuracy is `sum(correct_count) / sum(sample_count)` and mean loss is `sum(loss_sum) / sum(sample_count)`. Client percentages are not averaged because that would give small and large clients equal population weight.

Every aggregate reports admitted support, expected support, excluded support and coverage. If evidence validation removes a client, the result describes the admitted population. It must not be presented as an unchanged estimate of the original population unless the exclusion mechanism and its possible selection bias have been analyzed.

Runtime validity and model quality are separate questions. The evidence quorum decides whether enough mutually valid reports can support evaluation. The aggregated sufficient statistics decide the performance metric. Legitimate non-IID metric differences do not by themselves make a report invalid.

## Initial trust boundary

- The coordinator, configured model digest, evaluation-graph digest and challenge reference are trusted.
- Node identities are assumed authenticated by the deployment layer. The reference prototype does not provide identity enrollment or Sybil resistance.
- Hashes and future signatures can establish byte integrity and sender identity. They cannot prove that a private dataset, sample count or metric claim is truthful.
- The current witness exercises a shared synthetic computation path. Agreement does not prove correctness on untested operators or private inputs.
- Numeric error certificates are produced by the honest reference encoder. A hostile sender could lie about them until payload authentication and independent range checks are added.
- The in-memory recovery ledger detects inconsistent local history under a trusted process. It is not tamper-proof against an administrator who can rewrite all files and hashes.

## Fault model

The TRL-3 simulator must cover stale model/configuration, replay, duplicate node identity, witness mismatch, altered numeric mode, malformed state, dropout, corrupted payload, metric inflation and legitimate distribution shift. Colluding identities and compromised coordinator behavior are outside the initial guarantee and must be reported as limitations.

## Privacy surface

Raw examples stay at nodes in the intended design, but sufficient statistics can still leak class presence, rare counts, confidence distribution and membership information. The prototype supplies no differential privacy, secure aggregation, multiparty computation or remote attestation. These mechanisms require separate threat models because they change utility, byte cost and failure recovery.

## Fail-closed rules

Reject malformed or inconsistent state before aggregation. Abstain when admitted support, group coverage, witness agreement, byte budget or decision precision is insufficient. Record exclusion mass and reasons. Never silently coerce counts, repair inconsistent matrices, or convert abstention into acceptance.
