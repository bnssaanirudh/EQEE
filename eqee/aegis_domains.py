"""EQEE-X Aegis common-cause failure domains and unique-shard lineage (C61-C62).

Ensures alternate evidence paths for one shard never inflate registered N and
forces mandatory shared data lineage to stay explicit across paths.
"""
from dataclasses import dataclass
from typing import Mapping, Sequence

from .aegis_canonical import is_sha256_hex
from .aegis_types import validate_id

VALID_DOMAIN_KINDS = frozenset({
    'runtime', 'hardware', 'auditor', 'data', 'key', 'rng',
    'proof_verifier', 'reference_evaluator', 'commitment', 'manifest',
})
VALID_FAILURE_POLICIES = frozenset({'revocable', 'global_trust', 'monotone_removal'})


@dataclass(frozen=True)
class DomainSpec:
    domain_id: str
    kind: str
    architecture: str
    ownership: str
    failure_policy: str = 'revocable'

    def __post_init__(self) -> None:
        for nm in ('domain_id', 'architecture', 'ownership'):
            validate_id(getattr(self, nm), name=nm)
        if self.kind not in VALID_DOMAIN_KINDS:
            raise ValueError(f'unknown domain kind: {self.kind}')
        if self.failure_policy not in VALID_FAILURE_POLICIES:
            raise ValueError(f'unknown domain failure_policy: {self.failure_policy}')


class DomainRegistry:
    """Registry rejecting duplicate or unknown failure domains."""

    def __init__(self, domains: Sequence[DomainSpec] = ()) -> None:
        self._domains: dict[str, DomainSpec] = {}
        for dom in domains:
            self.register(dom)

    def register(self, domain: DomainSpec) -> None:
        if type(domain) is not DomainSpec:
            raise ValueError('DomainSpec required')
        if domain.domain_id in self._domains:
            raise ValueError(f'duplicate domain_id: {domain.domain_id}')
        self._domains[domain.domain_id] = domain

    def get(self, domain_id: str) -> DomainSpec:
        if domain_id not in self._domains:
            raise ValueError(f'unknown domain_id: {domain_id}')
        return self._domains[domain_id]

    def validate_deps(self, deps: Sequence[str] | frozenset[str]) -> frozenset[str]:
        if not deps:
            raise ValueError('dependency set must be nonempty')
        result = frozenset(deps)
        for d in result:
            if d not in self._domains:
                raise ValueError(f'unknown dependency domain: {d}')
        return result

    @property
    def ids(self) -> frozenset[str]:
        return frozenset(self._domains)


def validate_unique_shard_manifest(
    shards: Mapping[str, Sequence[str]],
    expected_members: Sequence[str],
    *,
    data_lineage: Mapping[str, str],
) -> int:
    """Validate disjoint shard membership and mandatory shared data lineage; return N.

    Multiple evidence paths attached to one shard ID share the same registered
    members and never double-count N.
    """
    if not isinstance(shards, Mapping) or not shards:
        raise ValueError('nonempty shard manifest required')
    expected_list = list(expected_members)
    if not expected_list or len(set(expected_list)) != len(expected_list):
        raise ValueError('nonempty unique expected_members required')
    expected_set = set(expected_list)
    assigned: set[str] = set()
    for sid, members in shards.items():
        validate_id(sid, name='shard_id')
        if sid not in data_lineage or not is_sha256_hex(data_lineage[sid]):
            raise ValueError(f'shard {sid} missing mandatory SHA-256 data_lineage')
        if not members:
            raise ValueError(f'shard {sid} has empty membership')
        for m in members:
            validate_id(m, name='member_id')
            if m not in expected_set:
                raise ValueError(f'unregistered member {m} in shard {sid}')
            if m in assigned:
                raise ValueError(f'overlapping member {m} across shards')
            assigned.add(m)
    missing = expected_set - assigned
    if missing:
        raise ValueError(f'registered members missing: {len(missing)}')
    return len(expected_set)
