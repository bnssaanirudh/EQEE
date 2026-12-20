"""EQEE-X Aegis authenticated binary score reports and AuditSpec (C101-C105).

Uses full packed binary vector verification (zero unverified ZK/sum-tree proof
claims). Strictly separates computational runtime domains from report-integrity
and manifest domains so a disqualified primary runtime does not invalidate a
validly committed report's eligibility for independent sampling.
"""
from dataclasses import dataclass
from fractions import Fraction
import hmac
from typing import Sequence

from .aegis_canonical import canonical_bytes, digest, fraction_pair, is_sha256_hex
from .aegis_commitment import pack_plane_bits, unpack_plane_bits
from .aegis_types import validate_id
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

REPORT_MEMBERS_DOMAIN = 'eqee-aegis/1:report-members'
REPORT_ROOT_DOMAIN = 'eqee-aegis/1:report-root'
REPORT_SIGN_DOMAIN = 'eqee-aegis/1:report-sign'
AUDIT_SPEC_DOMAIN = 'eqee-aegis/1:audit-spec'


def members_digest(members: Sequence[str]) -> str:
    """Compute canonical digest of unique ordered member IDs (rejects duplicates/empty)."""
    if not isinstance(members, (tuple, list)) or not members:
        raise ValueError('members must be a nonempty sequence')
    for m in members:
        validate_id(m, name='member_id')
    if len(set(members)) != len(members):
        raise ValueError('duplicate member index rejected')
    return digest(REPORT_MEMBERS_DOMAIN, canonical_bytes(list(members)))


def _compute_report_root(
    *,
    shard_id: str,
    contract_id: str,
    model_digest: str,
    dataset_manifest_digest: str,
    evaluator_digest: str,
    preprocessing_digest: str,
    generation: int,
    sample_count: int,
    claimed_correct: int,
    members_hash: str,
    packed_bits: bytes,
    runtime_domain: str,
    commitment_domain: str,
    manifest_domain: str,
    commitments_root: str = '',
) -> str:
    payload: dict[str, object] = {
        'bits_hex': packed_bits.hex(),
        'claimed_correct': claimed_correct,
        'commitment_domain': commitment_domain,
        'contract_id': contract_id,
        'dataset_manifest_digest': dataset_manifest_digest,
        'evaluator_digest': evaluator_digest,
        'generation': generation,
        'manifest_domain': manifest_domain,
        'members_digest': members_hash,
        'model_digest': model_digest,
        'preprocessing_digest': preprocessing_digest,
        'runtime_domain': runtime_domain,
        'sample_count': sample_count,
        'shard_id': shard_id,
    }
    # Preserve exact historical hashes when commitments_root is empty.
    if commitments_root:
        if not is_sha256_hex(commitments_root):
            raise ValueError('commitments_root must be lowercase SHA-256 hex')
        payload['commitments_root'] = commitments_root
    return digest(REPORT_ROOT_DOMAIN, canonical_bytes(payload))


@dataclass(frozen=True)
class BinaryScoreReport:
    """Committed complete binary score vector with exact R/N consistency binding."""

    shard_id: str
    contract_id: str
    model_digest: str
    dataset_manifest_digest: str
    evaluator_digest: str
    preprocessing_digest: str
    generation: int
    sample_count: int
    claimed_correct: int
    members_hash: str
    packed_bits: bytes
    report_root: str
    runtime_domain: str
    commitment_domain: str
    manifest_domain: str
    sum_proof_mode: str = 'full_vector_verified'
    uses_zk_sum_proof: bool = False
    commitments_root: str = ''
    key_id: str = ''
    node: str = ''
    group: str = ''
    signature: str = ''

    def signing_body(self) -> bytes:
        payload: dict[str, object] = {
            'claimed_correct': self.claimed_correct,
            'commitment_domain': self.commitment_domain,
            'contract_id': self.contract_id,
            'dataset_manifest_digest': self.dataset_manifest_digest,
            'evaluator_digest': self.evaluator_digest,
            'generation': self.generation,
            'manifest_domain': self.manifest_domain,
            'members_digest': self.members_hash,
            'model_digest': self.model_digest,
            'preprocessing_digest': self.preprocessing_digest,
            'report_root': self.report_root,
            'runtime_domain': self.runtime_domain,
            'sample_count': self.sample_count,
            'shard_id': self.shard_id,
        }
        if self.commitments_root:
            payload['commitments_root'] = self.commitments_root
            payload['sum_proof_mode'] = self.sum_proof_mode
            payload['uses_zk_sum_proof'] = self.uses_zk_sum_proof
        return digest(REPORT_SIGN_DOMAIN, canonical_bytes(payload)).encode('ascii')

    def unpacked_bits(self) -> tuple[int, ...]:
        return unpack_plane_bits(self.packed_bits, self.sample_count)


def build_binary_score_report(
    *,
    shard_id: str,
    members: Sequence[str],
    scores: Sequence[int],
    contract_id: str,
    model_digest: str,
    dataset_manifest_digest: str,
    evaluator_digest: str,
    preprocessing_digest: str,
    generation: int,
    runtime_domain: str,
    commitment_domain: str,
    manifest_domain: str,
) -> BinaryScoreReport:
    validate_id(shard_id, name='shard_id')
    for nm, val in (
        ('runtime_domain', runtime_domain),
        ('commitment_domain', commitment_domain),
        ('manifest_domain', manifest_domain),
    ):
        validate_id(val, name=nm)
    for nm, val in (
        ('contract_id', contract_id),
        ('model_digest', model_digest),
        ('dataset_manifest_digest', dataset_manifest_digest),
        ('evaluator_digest', evaluator_digest),
        ('preprocessing_digest', preprocessing_digest),
    ):
        if not is_sha256_hex(val):
            raise ValueError(f'{nm} must be lowercase SHA-256 hex')
    if type(generation) is not int or generation < 0:
        raise ValueError('generation must be nonnegative strict int')
    m_hash = members_digest(members)
    if len(scores) != len(members):
        raise ValueError('scores length must equal registered member count')
    packed = pack_plane_bits(scores)
    claimed = sum(scores)
    n = len(scores)
    root = _compute_report_root(
        shard_id=shard_id, contract_id=contract_id, model_digest=model_digest,
        dataset_manifest_digest=dataset_manifest_digest, evaluator_digest=evaluator_digest,
        preprocessing_digest=preprocessing_digest, generation=generation,
        sample_count=n, claimed_correct=claimed, members_hash=m_hash,
        packed_bits=packed, runtime_domain=runtime_domain,
        commitment_domain=commitment_domain, manifest_domain=manifest_domain,
    )
    return BinaryScoreReport(
        shard_id=shard_id, contract_id=contract_id, model_digest=model_digest,
        dataset_manifest_digest=dataset_manifest_digest, evaluator_digest=evaluator_digest,
        preprocessing_digest=preprocessing_digest, generation=generation,
        sample_count=n, claimed_correct=claimed, members_hash=m_hash,
        packed_bits=packed, report_root=root, runtime_domain=runtime_domain,
        commitment_domain=commitment_domain, manifest_domain=manifest_domain,
    )


def verify_report_consistency(
    report: BinaryScoreReport,
    expected_members: Sequence[str],
    *,
    expected_contract_id: str | None = None,
    expected_model_digest: str | None = None,
    expected_dataset_digest: str | None = None,
    expected_evaluator_digest: str | None = None,
    expected_preprocessing_digest: str | None = None,
    expected_generation: int | None = None,
) -> tuple[int, ...]:
    """Authenticate membership, canonical padding, root digest, and exact R == sum(bits)."""
    if type(report) is not BinaryScoreReport:
        raise ValueError('BinaryScoreReport required')
    if report.uses_zk_sum_proof or report.sum_proof_mode != 'full_vector_verified':
        raise ValueError('unsupported or unverified sum proof mode')
    m_hash = members_digest(expected_members)
    if not hmac.compare_digest(m_hash, report.members_hash):
        raise ValueError('registered member manifest mismatch')
    if len(expected_members) != report.sample_count:
        raise ValueError('sample_count does not match registered members')
    for expected, actual, label in (
        (expected_contract_id, report.contract_id, 'contract_id'),
        (expected_model_digest, report.model_digest, 'model_digest'),
        (expected_dataset_digest, report.dataset_manifest_digest, 'dataset_manifest_digest'),
        (expected_evaluator_digest, report.evaluator_digest, 'evaluator_digest'),
        (expected_preprocessing_digest, report.preprocessing_digest, 'preprocessing_digest'),
        (expected_generation, report.generation, 'generation'),
    ):
        if expected is not None and actual != expected:
            raise ValueError(f'report {label} mismatch')
    bits = unpack_plane_bits(report.packed_bits, report.sample_count)
    actual_sum = sum(bits)
    if type(report.claimed_correct) is not int or report.claimed_correct != actual_sum:
        raise ValueError(
            f'claimed aggregate {report.claimed_correct} contradicts vector sum {actual_sum}'
        )
    expected_root = _compute_report_root(
        shard_id=report.shard_id, contract_id=report.contract_id,
        model_digest=report.model_digest, dataset_manifest_digest=report.dataset_manifest_digest,
        evaluator_digest=report.evaluator_digest, preprocessing_digest=report.preprocessing_digest,
        generation=report.generation, sample_count=report.sample_count,
        claimed_correct=report.claimed_correct, members_hash=report.members_hash,
        packed_bits=report.packed_bits, runtime_domain=report.runtime_domain,
        commitment_domain=report.commitment_domain, manifest_domain=report.manifest_domain,
    )
    if not hmac.compare_digest(expected_root, report.report_root):
        raise ValueError('report_root commitment mismatch')
    return bits


def build_zk_bound_report(
    *,
    shard_id: str,
    members: Sequence[str],
    sample_count: int,
    claimed_correct: int,
    commitments_root: str,
    contract_id: str,
    model_digest: str,
    dataset_manifest_digest: str,
    evaluator_digest: str,
    preprocessing_digest: str,
    generation: int,
    runtime_domain: str,
    commitment_domain: str,
    manifest_domain: str,
    sum_proof_mode: str = 'nistp256_pedersen_cds94_hvzk',
) -> BinaryScoreReport:
    """Build a hiding ZK-bound report whose report_root and signature commit to commitments_root.

    packed_bits is intentionally empty (b'') because the binary vector is hidden
    inside the Pedersen commitment vector committed by commitments_root.
    """
    validate_id(shard_id, name='shard_id')
    for nm, val in (
        ('runtime_domain', runtime_domain),
        ('commitment_domain', commitment_domain),
        ('manifest_domain', manifest_domain),
    ):
        validate_id(val, name=nm)
    for nm, val in (
        ('contract_id', contract_id),
        ('model_digest', model_digest),
        ('dataset_manifest_digest', dataset_manifest_digest),
        ('evaluator_digest', evaluator_digest),
        ('preprocessing_digest', preprocessing_digest),
        ('commitments_root', commitments_root),
    ):
        if not is_sha256_hex(val):
            raise ValueError(f'{nm} must be lowercase SHA-256 hex')
    if type(generation) is not int or generation < 0:
        raise ValueError('generation must be nonnegative strict int')
    if type(sample_count) is not int or type(claimed_correct) is not int:
        raise ValueError('counts must be strict ints')
    if sample_count <= 0 or not (0 <= claimed_correct <= sample_count):
        raise ValueError('invalid count bounds')
    if len(members) != sample_count:
        raise ValueError('members length must equal sample_count')
    m_hash = members_digest(members)
    root = _compute_report_root(
        shard_id=shard_id, contract_id=contract_id, model_digest=model_digest,
        dataset_manifest_digest=dataset_manifest_digest, evaluator_digest=evaluator_digest,
        preprocessing_digest=preprocessing_digest, generation=generation,
        sample_count=sample_count, claimed_correct=claimed_correct, members_hash=m_hash,
        packed_bits=b'', runtime_domain=runtime_domain,
        commitment_domain=commitment_domain, manifest_domain=manifest_domain,
        commitments_root=commitments_root,
    )
    return BinaryScoreReport(
        shard_id=shard_id, contract_id=contract_id, model_digest=model_digest,
        dataset_manifest_digest=dataset_manifest_digest, evaluator_digest=evaluator_digest,
        preprocessing_digest=preprocessing_digest, generation=generation,
        sample_count=sample_count, claimed_correct=claimed_correct, members_hash=m_hash,
        packed_bits=b'', report_root=root, runtime_domain=runtime_domain,
        commitment_domain=commitment_domain, manifest_domain=manifest_domain,
        sum_proof_mode=sum_proof_mode, uses_zk_sum_proof=True,
        commitments_root=commitments_root,
    )


def sign_report(
    report: BinaryScoreReport, private_key, *, key_id: str, node: str, group: str
) -> BinaryScoreReport:
    _require_backend()
    if type(report) is not BinaryScoreReport:
        raise ValueError('BinaryScoreReport required')
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError('Ed25519PrivateKey required')
    for nm, val in (('key_id', key_id), ('node', node), ('group', group)):
        validate_id(val, name=nm)
    sig_hex = private_key.sign(report.signing_body()).hex()
    return BinaryScoreReport(
        shard_id=report.shard_id, contract_id=report.contract_id,
        model_digest=report.model_digest, dataset_manifest_digest=report.dataset_manifest_digest,
        evaluator_digest=report.evaluator_digest, preprocessing_digest=report.preprocessing_digest,
        generation=report.generation, sample_count=report.sample_count,
        claimed_correct=report.claimed_correct, members_hash=report.members_hash,
        packed_bits=report.packed_bits, report_root=report.report_root,
        runtime_domain=report.runtime_domain, commitment_domain=report.commitment_domain,
        manifest_domain=report.manifest_domain, sum_proof_mode=report.sum_proof_mode,
        uses_zk_sum_proof=report.uses_zk_sum_proof,
        commitments_root=report.commitments_root,
        key_id=key_id, node=node, group=group, signature=sig_hex,
    )


def verify_report_signature(report: BinaryScoreReport, key_registry: KeyRegistry) -> bool:
    if type(report) is not BinaryScoreReport or not isinstance(key_registry, KeyRegistry):
        return False
    if not (report.key_id and report.node and report.group and report.signature):
        return False
    return key_registry.verify_bytes(
        report.key_id, report.node, report.group, report.signing_body(), report.signature
    )


def evaluate_audit_eligibility(
    *,
    runtime_failed: bool,
    integrity_failed: bool,
    manifest_valid: bool,
    reference_valid: bool,
) -> tuple[bool, str]:
    """Separate runtime semantic failure from commitment/manifest/reference integrity."""
    if any(type(v) is not bool for v in (runtime_failed, integrity_failed, manifest_valid, reference_valid)):
        raise ValueError('eligibility flags must be strict bools')
    if integrity_failed:
        return False, 'report_integrity_failed'
    if not manifest_valid:
        return False, 'manifest_invalid'
    if not reference_valid:
        return False, 'reference_invalid'
    if runtime_failed:
        return True, 'audit_eligible_runtime_disqualified'
    return True, 'audit_eligible'


@dataclass(frozen=True)
class AuditSpec:
    """Canonical specification binding report commitment, sample policy, alpha, and dependencies."""

    audit_id: str
    contract_id: str
    report_root: str
    shard_id: str
    sample_count: int
    sample_size: int
    alpha: Fraction
    risk_horizon: str
    evaluator_id: str
    evaluator_digest: str
    reference_domain: str
    auditor_domain: str
    rng_domain: str
    commitment_domain: str
    manifest_domain: str
    generation: int
    expires_at: int
    sampling_policy: str = 'uniform_without_replacement'
    max_cdf_work: int = 50_000
    trust_mode: str = 'research_fixture'

    def __post_init__(self) -> None:
        for nm in (
            'audit_id', 'shard_id', 'risk_horizon', 'evaluator_id',
            'reference_domain', 'auditor_domain', 'rng_domain',
            'commitment_domain', 'manifest_domain',
        ):
            validate_id(getattr(self, nm), name=nm)
        for nm in ('contract_id', 'report_root', 'evaluator_digest'):
            if not is_sha256_hex(getattr(self, nm)):
                raise ValueError(f'{nm} must be lowercase SHA-256 hex')
        if type(self.sample_count) is not int or self.sample_count <= 0:
            raise ValueError('sample_count must be positive strict int')
        if type(self.sample_size) is not int or not (0 <= self.sample_size <= self.sample_count):
            raise ValueError('sample_size must be in [0, sample_count]')
        if type(self.alpha) is not Fraction or not (Fraction(0) < self.alpha < Fraction(1)):
            raise ValueError('alpha must be a Fraction strictly in (0, 1)')
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('generation must be nonnegative strict int')
        if type(self.expires_at) is not int or self.expires_at <= 0:
            raise ValueError('expires_at must be positive strict int')
        if self.sampling_policy != 'uniform_without_replacement':
            raise ValueError(f'unsupported sampling_policy: {self.sampling_policy}')
        if type(self.max_cdf_work) is not int or self.max_cdf_work <= 0:
            raise ValueError('max_cdf_work must be positive strict int')
        if self.trust_mode not in ('research_fixture', 'authenticated'):
            raise ValueError('invalid trust_mode')

    @property
    def required_domains(self) -> frozenset[str]:
        return frozenset({
            self.reference_domain,
            self.auditor_domain,
            self.rng_domain,
            self.commitment_domain,
            self.manifest_domain,
        })

    def context_digest(self) -> str:
        return digest(AUDIT_SPEC_DOMAIN, canonical_bytes({
            'alpha': fraction_pair(self.alpha),
            'audit_id': self.audit_id,
            'auditor_domain': self.auditor_domain,
            'commitment_domain': self.commitment_domain,
            'contract_id': self.contract_id,
            'evaluator_digest': self.evaluator_digest,
            'evaluator_id': self.evaluator_id,
            'expires_at': self.expires_at,
            'generation': self.generation,
            'manifest_domain': self.manifest_domain,
            'reference_domain': self.reference_domain,
            'report_root': self.report_root,
            'risk_horizon': self.risk_horizon,
            'rng_domain': self.rng_domain,
            'sample_count': self.sample_count,
            'sample_size': self.sample_size,
            'sampling_policy': self.sampling_policy,
            'shard_id': self.shard_id,
        }))

    def validate_against_report(self, report: BinaryScoreReport) -> None:
        if type(report) is not BinaryScoreReport:
            raise ValueError('BinaryScoreReport required')
        for a, b, name in (
            (self.contract_id, report.contract_id, 'contract_id'),
            (self.report_root, report.report_root, 'report_root'),
            (self.shard_id, report.shard_id, 'shard_id'),
            (self.sample_count, report.sample_count, 'sample_count'),
            (self.evaluator_digest, report.evaluator_digest, 'evaluator_digest'),
            (self.commitment_domain, report.commitment_domain, 'commitment_domain'),
            (self.manifest_domain, report.manifest_domain, 'manifest_domain'),
            (self.generation, report.generation, 'generation'),
        ):
            if a != b:
                raise ValueError(f'AuditSpec {name} mismatch against report')
