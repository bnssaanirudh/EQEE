# Security policy

EQEE is a pre-alpha research prototype. Do not deploy it as an authorization, safety or production model-release gate without the controls listed in `docs/OPERATIONS.md`.

## Current security boundary

The reference implementation validates canonical/numeric payload structure, compressed expansion limits, SHA-256 payload binding, freshness, round/config/model identifiers, witness tolerance, normalized influence, support coverage and recovery versions. Optional Ed25519 verification requires a registered node/group for each key; rotating keys retains that identity. Optional SQLite replay windows survive restart. SQLite mutations are transactional and version checked.

It does not provide authenticated enrollment, transport encryption, distributed replay coordination, HSM-backed secret management, remote attestation, differential privacy, Byzantine consensus, database encryption or protection from a compromised coordinator. `SQLiteKeyRegistry` persists administrator-provisioned public keys and retirement flags locally, but cross-process refresh and enrollment authorization remain deployment work. A signature authenticates the author of an error certificate or metric; it cannot prove that private data or a reported bound are truthful. Unsigned mode remains a local simulation option.

## Sensitive data

Do not place raw private examples, credentials, access tokens, signing keys or production identifiers in configs, evidence bundles, logs or Git. Evaluation sufficient statistics can themselves leak rare-class and membership information; assess that leakage before sharing results.

## Reporting an issue

Until a project owner creates a private security contact, record reproducible local findings without secrets in a separate report and avoid publishing exploit details. Include affected version, threat assumptions, minimal reproduction, impact and suggested containment. Do not describe a result as fixed until a regression test fails before the repair and passes afterward.
# Local console (0.4.0)

The HTTP console is loopback-only and runs synthetic trials. It has Host/Origin
checks, bounded requests/workers/trials and allowlisted assets. Do not expose it
through a public proxy as an authenticated service. Coordinator objects and
SQLite connections have single-owner semantics; do not share them concurrently.
The decode cache stores immutable content only and does not cache authorization.
See `evidence/RELEASE_0_4_REVIEW.md` for tested attacks and remaining boundaries.
