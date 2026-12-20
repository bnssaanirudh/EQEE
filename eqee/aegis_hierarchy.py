"""EQEE-X Aegis hierarchical authenticated report aggregation (C141).

Client -> Cohort -> Coordinator aggregation using domain-separated SHA-256
Merkle trees and explicit Ed25519 cohort/coordinator signatures.

Explicit cryptographic disclosure: this scheme uses Merkle-bound Ed25519
attestations (signature_scheme='ed25519_merkle_cohort_attestation',
is_cryptographic_aggregate_signature=False). It is NOT BLS or another
cryptographic aggregate signature scheme.
"""
from dataclasses import dataclass
import hmac
from typing import Mapping, Sequence

from .aegis_canonical import canonical_bytes, digest
from .aegis_report import BinaryScoreReport, verify_report_signature
from .aegis_types import validate_id
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

MERKLE_LEAF_DOMAIN = 'eqee-aegis/2:hier-leaf'
MERKLE_NODE_DOMAIN = 'eqee-aegis/2:hier-node'
COHORT_SIGN_DOMAIN = 'eqee-aegis/2:cohort-agg-sign'
COORD_SIGN_DOMAIN = 'eqee-aegis/2:coord-agg-sign'


def _leaf_hash(report: BinaryScoreReport) -> str:
    return digest(MERKLE_LEAF_DOMAIN, canonical_bytes({
        'claimed_correct': report.claimed_correct,
        'commitment_domain': report.commitment_domain,
        'contract_id': report.contract_id,
        'generation': report.generation,
        'manifest_domain': report.manifest_domain,
        'members_hash': report.members_hash,
        'model_digest': report.model_digest,
        'report_root': report.report_root,
        'runtime_domain': report.runtime_domain,
        'sample_count': report.sample_count,
        'shard_id': report.shard_id,
        'sig_digest': digest('sig-ref', bytes.fromhex(report.signature) if report.signature else b''),
    }))


def build_merkle_root(leaves: Sequence[str]) -> str:
    if not leaves:
        raise ValueError('cannot compute Merkle root of empty sequence')
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(digest(MERKLE_NODE_DOMAIN, bytes.fromhex(left) + bytes.fromhex(right)))
        level = nxt
    return level[0]


def merkle_inclusion_proof(leaves: Sequence[str], index: int) -> list[tuple[str, str]]:
    if not (0 <= index < len(leaves)):
        raise ValueError('leaf index out of range')
    level = list(leaves)
    idx = index
    proof: list[tuple[str, str]] = []
    while len(level) > 1:
        is_right = (idx % 2 == 1)
        sib_idx = idx - 1 if is_right else (idx + 1 if idx + 1 < len(level) else idx)
        proof.append(('L' if is_right else 'R', level[sib_idx]))
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(digest(MERKLE_NODE_DOMAIN, bytes.fromhex(left) + bytes.fromhex(right)))
        level = nxt
        idx //= 2
    return proof


def verify_merkle_inclusion(leaf: str, root: str, proof: Sequence[tuple[str, str]]) -> bool:
    cur = leaf
    for side, sib in proof:
        if side == 'L':
            cur = digest(MERKLE_NODE_DOMAIN, bytes.fromhex(sib) + bytes.fromhex(cur))
        elif side == 'R':
            cur = digest(MERKLE_NODE_DOMAIN, bytes.fromhex(cur) + bytes.fromhex(sib))
        else:
            return False
    return hmac.compare_digest(cur, root)


@dataclass(frozen=True)
class CohortAggregate:
    cohort_id: str
    contract_id: str
    model_digest: str
    generation: int
    shard_ids: tuple[str, ...]
    member_count: int
    total_correct: int
    merkle_root: str
    failure_domains: frozenset[str]
    signature_scheme: str = 'ed25519_merkle_cohort_attestation'
    is_cryptographic_aggregate_signature: bool = False
    key_id: str = ''
    node: str = ''
    group: str = ''
    signature: str = ''

    def body_dict(self) -> dict[str, object]:
        return {
            'cohort_id': self.cohort_id,
            'contract_id': self.contract_id,
            'failure_domains': sorted(self.failure_domains),
            'generation': self.generation,
            'member_count': self.member_count,
            'merkle_root': self.merkle_root,
            'model_digest': self.model_digest,
            'shard_ids': list(self.shard_ids),
            'signature_scheme': self.signature_scheme,
            'total_correct': self.total_correct,
        }


def aggregate_cohort(
    cohort_id: str,
    reports: Sequence[BinaryScoreReport],
    client_registry: KeyRegistry,
    *,
    aggregator_private_key,
    agg_key_id: str,
    agg_node: str,
    agg_group: str,
    cohort_domain: str,
    expected_shard_ids: frozenset[str] | None = None,
) -> tuple[CohortAggregate, dict[str, list[tuple[str, str]]]]:
    """Verify every client Ed25519 report and produce a signed Merkle-bound cohort aggregate."""
    _require_backend()
    validate_id(cohort_id, name='cohort_id')
    validate_id(cohort_domain, name='cohort_domain')
    if not reports:
        raise ValueError('cohort requires at least one client report')
    if not isinstance(aggregator_private_key, Ed25519PrivateKey):
        raise ValueError('Ed25519PrivateKey required')

    ordered = sorted(reports, key=lambda r: r.shard_id)
    seen_shards: set[str] = set()
    ref = ordered[0]
    total_n = 0
    total_r = 0
    domains: set[str] = {cohort_domain}
    leaves: list[str] = []
    for rep in ordered:
        if type(rep) is not BinaryScoreReport:
            raise ValueError('BinaryScoreReport required')
        if rep.shard_id in seen_shards:
            raise ValueError(f'duplicate shard_id in cohort: {rep.shard_id}')
        seen_shards.add(rep.shard_id)
        if rep.contract_id != ref.contract_id or rep.model_digest != ref.model_digest or rep.generation != ref.generation:
            raise ValueError('heterogeneous contract/model/generation rejected in cohort')
        if not verify_report_signature(rep, client_registry):
            raise ValueError(f'unauthenticated or tampered client report: {rep.shard_id}')
        total_n += rep.sample_count
        total_r += rep.claimed_correct
        domains.update((rep.runtime_domain, rep.commitment_domain, rep.manifest_domain))
        leaves.append(_leaf_hash(rep))

    if expected_shard_ids is not None and seen_shards != expected_shard_ids:
        raise ValueError('omitted or substituted shard_id in cohort')

    m_root = build_merkle_root(leaves)
    proofs = {rep.shard_id: merkle_inclusion_proof(leaves, idx) for idx, rep in enumerate(ordered)}
    unsigned = CohortAggregate(
        cohort_id=cohort_id, contract_id=ref.contract_id, model_digest=ref.model_digest,
        generation=ref.generation, shard_ids=tuple(r.shard_id for r in ordered),
        member_count=total_n, total_correct=total_r, merkle_root=m_root,
        failure_domains=frozenset(domains),
    )
    msg = digest(COHORT_SIGN_DOMAIN, canonical_bytes(unsigned.body_dict())).encode('ascii')
    sig_hex = aggregator_private_key.sign(msg).hex()
    signed = CohortAggregate(**{**unsigned.body_dict(), 'failure_domains': unsigned.failure_domains,
                                'key_id': agg_key_id, 'node': agg_node, 'group': agg_group, 'signature': sig_hex})
    return signed, proofs


def verify_cohort_aggregate(cohort: CohortAggregate, agg_registry: KeyRegistry) -> bool:
    if type(cohort) is not CohortAggregate or not isinstance(agg_registry, KeyRegistry):
        return False
    if cohort.is_cryptographic_aggregate_signature is not False:
        return False
    if not (cohort.key_id and cohort.node and cohort.group and cohort.signature):
        return False
    msg = digest(COHORT_SIGN_DOMAIN, canonical_bytes(cohort.body_dict())).encode('ascii')
    return agg_registry.verify_bytes(cohort.key_id, cohort.node, cohort.group, msg, cohort.signature)


def verify_client_inclusion_in_cohort(report: BinaryScoreReport, cohort: CohortAggregate, proof: Sequence[tuple[str, str]]) -> bool:
    if report.shard_id not in cohort.shard_ids:
        return False
    return verify_merkle_inclusion(_leaf_hash(report), cohort.merkle_root, proof)


@dataclass(frozen=True)
class CoordinatorAggregate:
    contract_id: str
    model_digest: str
    generation: int
    cohort_ids: tuple[str, ...]
    unique_shard_ids: tuple[str, ...]
    unique_population_n: int
    total_correct: int
    cohorts_merkle_root: str
    failure_domains: frozenset[str]
    signature_scheme: str = 'ed25519_merkle_hierarchical_attestation'
    is_cryptographic_aggregate_signature: bool = False
    key_id: str = ''
    node: str = ''
    group: str = ''
    signature: str = ''

    def body_dict(self) -> dict[str, object]:
        return {
            'cohort_ids': list(self.cohort_ids),
            'cohorts_merkle_root': self.cohorts_merkle_root,
            'contract_id': self.contract_id,
            'failure_domains': sorted(self.failure_domains),
            'generation': self.generation,
            'model_digest': self.model_digest,
            'signature_scheme': self.signature_scheme,
            'total_correct': self.total_correct,
            'unique_population_n': self.unique_population_n,
            'unique_shard_ids': list(self.unique_shard_ids),
        }


def aggregate_coordinator(
    cohorts: Sequence[CohortAggregate],
    agg_registry: KeyRegistry,
    *,
    coord_private_key,
    coord_key_id: str,
    coord_node: str,
    coord_group: str,
    expected_cohort_ids: frozenset[str] | None = None,
) -> CoordinatorAggregate:
    _require_backend()
    if not cohorts:
        raise ValueError('coordinator requires at least one cohort')
    ordered = sorted(cohorts, key=lambda c: c.cohort_id)
    ref = ordered[0]
    seen_cohorts: set[str] = set()
    seen_shards: set[str] = set()
    total_n = 0
    total_r = 0
    domains: set[str] = set()
    leaves: list[str] = []
    for coh in ordered:
        if coh.cohort_id in seen_cohorts:
            raise ValueError(f'duplicate cohort_id: {coh.cohort_id}')
        seen_cohorts.add(coh.cohort_id)
        if not verify_cohort_aggregate(coh, agg_registry):
            raise ValueError(f'invalid cohort signature: {coh.cohort_id}')
        if coh.contract_id != ref.contract_id or coh.model_digest != ref.model_digest or coh.generation != ref.generation:
            raise ValueError('cohort contract/model/generation mismatch')
        overlap = seen_shards.intersection(coh.shard_ids)
        if overlap:
            raise ValueError(f'overlapping shards across cohorts: {sorted(overlap)}')
        seen_shards.update(coh.shard_ids)
        total_n += coh.member_count
        total_r += coh.total_correct
        domains.update(coh.failure_domains)
        leaves.append(digest(MERKLE_LEAF_DOMAIN, canonical_bytes(coh.body_dict())))
    if expected_cohort_ids is not None and seen_cohorts != expected_cohort_ids:
        raise ValueError('omitted or substituted cohort_id')
    unsigned = CoordinatorAggregate(
        contract_id=ref.contract_id, model_digest=ref.model_digest, generation=ref.generation,
        cohort_ids=tuple(c.cohort_id for c in ordered),
        unique_shard_ids=tuple(sorted(seen_shards)),
        unique_population_n=total_n, total_correct=total_r,
        cohorts_merkle_root=build_merkle_root(leaves),
        failure_domains=frozenset(domains),
    )
    msg = digest(COORD_SIGN_DOMAIN, canonical_bytes(unsigned.body_dict())).encode('ascii')
    sig_hex = coord_private_key.sign(msg).hex()
    return CoordinatorAggregate(**{**unsigned.body_dict(), 'failure_domains': unsigned.failure_domains,
                                     'key_id': coord_key_id, 'node': coord_node, 'group': coord_group, 'signature': sig_hex})


def verify_coordinator_aggregate(coord: CoordinatorAggregate, coord_registry: KeyRegistry) -> bool:
    if type(coord) is not CoordinatorAggregate or not isinstance(coord_registry, KeyRegistry):
        return False
    if coord.is_cryptographic_aggregate_signature is not False:
        return False
    if not (coord.key_id and coord.node and coord.group and coord.signature):
        return False
    msg = digest(COORD_SIGN_DOMAIN, canonical_bytes(coord.body_dict())).encode('ascii')
    return coord_registry.verify_bytes(coord.key_id, coord.node, coord.group, msg, coord.signature)
