"""EQEE-X Aegis multi-path evidence, independence checks, and path framing (C63-C65, C76-C78).

Enforces unique-shard intersection, mandatory shared data lineage, explicit
contradiction/equivocation detection (no convenient witness selection),
path/epoch-bound Ed25519 frames, and untrusted fixture recompute labeling.
"""
from dataclasses import dataclass
from fractions import Fraction
from typing import Mapping, Sequence

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex
from .aegis_frames import FrameHeader, PROTOCOL_VERSION, SignedEnvelope, verify_envelope
from .aegis_types import Interval, intersect, validate_id
from .signing import KeyRegistry

PATH_FRAME_DOMAIN = 'eqee-aegis/1:path-frame'


@dataclass(frozen=True)
class EvidencePath:
    """One evidence route for a single unique shard with explicit dependencies."""

    path_id: str
    shard_id: str
    version: int
    cells: Mapping[str, Interval]
    requires: frozenset[str]
    provenance: str
    data_lineage: str
    audit_ids: tuple[str, ...] = ()
    expires_at: int = 10**9
    trust_mode: str = 'research_fixture'
    evidence_kind: str = 'deterministic'
    alpha_allocation: Fraction = Fraction(0)
    risk_event_id: str | None = None

    def __post_init__(self) -> None:
        validate_id(self.path_id, name='path_id')
        validate_id(self.shard_id, name='shard_id')
        validate_id(self.provenance, name='provenance')
        if type(self.version) is not int or self.version < 1:
            raise ValueError('version must be positive strict int')
        if not isinstance(self.cells, Mapping) or not self.cells:
            raise ValueError('cells must be a nonempty mapping')
        for field_name, iv in self.cells.items():
            validate_id(field_name, name='field_name')
            if type(iv) is not Interval:
                raise ValueError('cell values must be Interval instances')
        deps = frozenset(self.requires)
        if not deps:
            raise ValueError('requires dependency set must be nonempty')
        for d in deps:
            validate_id(d, name='domain_id')
        object.__setattr__(self, 'requires', deps)
        if not is_sha256_hex(self.data_lineage):
            raise ValueError('data_lineage must be lowercase SHA-256 hex')
        if type(self.expires_at) is not int or self.expires_at <= 0:
            raise ValueError('expires_at must be positive strict int')
        if self.trust_mode not in ('research_fixture', 'authenticated'):
            raise ValueError('invalid trust_mode')
        if self.evidence_kind not in ('deterministic', 'statistical'):
            raise ValueError('invalid evidence_kind')
        if type(self.alpha_allocation) is not Fraction:
            raise ValueError('alpha_allocation must be an exact Fraction')
        if self.evidence_kind == 'deterministic':
            if self.alpha_allocation != Fraction(0):
                raise ValueError('deterministic path must have zero alpha_allocation')
            if self.risk_event_id is not None:
                validate_id(self.risk_event_id, name='risk_event_id')
        else:
            if not (Fraction(0) < self.alpha_allocation < Fraction(1)):
                raise ValueError('statistical path requires alpha_allocation strictly in (0, 1)')
            if self.risk_event_id is None:
                raise ValueError('statistical path requires explicit risk_event_id')
            validate_id(self.risk_event_id, name='risk_event_id')
        object.__setattr__(self, 'cells', dict(sorted(self.cells.items())))
        object.__setattr__(self, 'audit_ids', tuple(sorted(set(self.audit_ids))))


def check_independent_reference(primary: EvidencePath, candidate: EvidencePath) -> tuple[bool, str]:
    """Verify candidate is an independent reference for the same shard and data lineage.

    Rejects duplicate provenance (e.g., same signer/route), mismatched shard, or
    different data lineage (cannot count a different dataset as backup evidence).
    """
    if type(primary) is not EvidencePath or type(candidate) is not EvidencePath:
        raise ValueError('EvidencePath instances required')
    if primary.shard_id != candidate.shard_id:
        return False, 'shard_mismatch'
    if primary.data_lineage != candidate.data_lineage:
        return False, 'data_lineage_mismatch'
    if primary.path_id == candidate.path_id or primary.provenance == candidate.provenance:
        return False, 'duplicate_provenance'
    if primary.requires == candidate.requires:
        return False, 'identical_failure_domains'
    return True, 'independent'


def intersect_surviving_paths(
    paths: Sequence[EvidencePath],
    *,
    field_name: str,
    hard_domain: Interval,
    failed_domains: frozenset[str] = frozenset(),
    now: int | None = None,
) -> tuple[Interval | None, str]:
    """Intersect all non-invalidated surviving paths with hard_domain.

    Returns (interval, 'ok' | 'missing_domain') or (None, 'contradiction').
    Contradictory surviving paths ALWAYS return (None, 'contradiction') so the
    caller abstains rather than cherry-picking a convenient witness.
    """
    if type(hard_domain) is not Interval:
        raise ValueError('hard_domain must be Interval')
    surviving = []
    for path in paths:
        if path.requires & failed_domains:
            continue
        if now is not None and now >= path.expires_at:
            continue
        if field_name in path.cells:
            surviving.append(path.cells[field_name])
    if not surviving:
        return hard_domain, 'missing_domain'
    acc = hard_domain
    for iv in surviving:
        try:
            acc = intersect(acc, iv)
        except ValueError:
            return None, 'contradiction'
    return acc, 'ok'


def detect_equivocation(paths: Sequence[EvidencePath]) -> list[str]:
    """Detect duplicate path_id with conflicting versions, cells, or lineages."""
    seen: dict[str, EvidencePath] = {}
    conflicts: list[str] = []
    for path in paths:
        prev = seen.get(path.path_id)
        if prev is None:
            seen[path.path_id] = path
        elif prev != path:
            conflicts.append(path.path_id)
    return sorted(set(conflicts))


def path_frame_binding(path: EvidencePath, contract_id: str, generation: int) -> bytes:
    return canonical_bytes({
        'contract_id': contract_id,
        'data_lineage': path.data_lineage,
        'generation': generation,
        'path_id': path.path_id,
        'requires': sorted(path.requires),
        'shard_id': path.shard_id,
        'version': path.version,
    })


def verify_path_envelope(
    envelope: SignedEnvelope,
    key_registry: KeyRegistry,
    *,
    path: EvidencePath,
    expected_contract_id: str,
    expected_generation: int,
) -> bool:
    """Authenticate a path-specific signed frame; rejects cross-path/epoch tamper."""
    if not verify_envelope(
        envelope,
        key_registry,
        expected_contract_id=expected_contract_id,
        expected_generation=expected_generation,
        min_source_version=path.version,
    ):
        return False
    expected_payload_tag = digest(PATH_FRAME_DOMAIN, path_frame_binding(path, expected_contract_id, expected_generation))
    return envelope.header.source_id == path.shard_id and expected_payload_tag == envelope.payload.decode('ascii', errors='ignore')


@dataclass(frozen=True)
class RecomputeResult:
    shard_id: str
    path_id: str
    value_interval: Interval
    trust_mode: str
    is_real_reference_certificate: bool


class FixtureRecomputeAdapter:
    """Explicitly untrusted mock recompute adapter; never issues real reference certs."""

    def recompute(self, shard_id: str, path_id: str, value: int) -> RecomputeResult:
        validate_id(shard_id, name='shard_id')
        validate_id(path_id, name='path_id')
        if type(value) is not int:
            raise ValueError('value must be strict int')
        return RecomputeResult(
            shard_id=shard_id,
            path_id=path_id,
            value_interval=Interval(value, value),
            trust_mode='research_fixture',
            is_real_reference_certificate=False,
        )
