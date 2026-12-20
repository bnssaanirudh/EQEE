"""EQEE-X Aegis verification providers, exact reference, attestation, proof, and privacy gates (C121-C125).

Every unavailable hardware root-of-trust or cryptographic proof backend fails
closed (UNSUPPORTED / REJECTED) instead of faking trust. Mock fixtures are
explicitly labeled and forbidden from certifying deployment.
"""
from dataclasses import dataclass
from fractions import Fraction
import hmac
import time
from typing import Mapping, Sequence

from .aegis_canonical import is_sha256_hex
from .aegis_report import BinaryScoreReport, verify_report_consistency
from .aegis_types import Interval, validate_id


@dataclass(frozen=True)
class ProviderResult:
    provider_id: str
    status: str  # 'VERIFIED_LOCAL_EXACT' | 'VERIFIED_FIXTURE' | 'UNSUPPORTED' | 'REJECTED'
    shard_id: str
    interval: Interval | None
    trust_mode: str
    trusted_for_deployment: bool
    is_external_framework_run: bool
    evaluated_count: int = 0
    observed_disagreements: int = 0
    reason: str = ''


class FixtureMockProvider:
    """Explicitly untrusted mock route provider; never certifies deployment."""

    def __init__(self, provider_id: str, shard_id: str, interval: Interval) -> None:
        validate_id(provider_id, name='provider_id')
        validate_id(shard_id, name='shard_id')
        if type(interval) is not Interval:
            raise ValueError('Interval required')
        self.provider_id = provider_id
        self.shard_id = shard_id
        self.interval = interval

    def verify_route(self, *, require_deployment_trust: bool = True) -> ProviderResult:
        if require_deployment_trust:
            return ProviderResult(
                provider_id=self.provider_id,
                status='UNSUPPORTED',
                shard_id=self.shard_id,
                interval=None,
                trust_mode='research_fixture',
                trusted_for_deployment=False,
                is_external_framework_run=False,
                reason='mock_fixture_cannot_certify_deployment',
            )
        return ProviderResult(
            provider_id=self.provider_id,
            status='VERIFIED_FIXTURE',
            shard_id=self.shard_id,
            interval=self.interval,
            trust_mode='research_fixture',
            trusted_for_deployment=False,
            is_external_framework_run=False,
            reason='untrusted_fixture_only',
        )


def select_provider_route(
    providers: Sequence[FixtureMockProvider],
    *,
    require_deployment_trust: bool = True,
) -> ProviderResult:
    """Select first eligible provider; returns UNSUPPORTED fail-closed if none qualify."""
    for provider in providers:
        res = provider.verify_route(require_deployment_trust=require_deployment_trust)
        if require_deployment_trust and res.trusted_for_deployment:
            return res
        if not require_deployment_trust and res.status != 'UNSUPPORTED':
            return res
    return ProviderResult(
        provider_id='none',
        status='UNSUPPORTED',
        shard_id='unknown',
        interval=None,
        trust_mode='research_fixture',
        trusted_for_deployment=False,
        is_external_framework_run=False,
        reason='no_eligible_verification_provider',
    )


class LocalExactReferenceExecutor:
    """Local authorized exact binary correctness executor over registered shard members.

    Computes ground-truth binary correctness directly from registered labels and
    predictions, authenticates the committed report vector, and reports any
    disagreements without claiming external multi-host or Flower execution.
    """

    def __init__(
        self,
        provider_id: str,
        evaluator_digest: str,
        *,
        authorized: bool = False,
    ) -> None:
        validate_id(provider_id, name='provider_id')
        if not is_sha256_hex(evaluator_digest):
            raise ValueError('evaluator_digest must be lowercase SHA-256 hex')
        if type(authorized) is not bool:
            raise ValueError('authorized must be strict bool')
        self.provider_id = provider_id
        self.evaluator_digest = evaluator_digest
        self.authorized = authorized

    def execute_exact(
        self,
        report: BinaryScoreReport,
        *,
        members: Sequence[str],
        labels: Mapping[str, int],
        predictions: Mapping[str, int],
    ) -> ProviderResult:
        if not self.authorized:
            return ProviderResult(
                provider_id=self.provider_id,
                status='UNSUPPORTED',
                shard_id=report.shard_id,
                interval=None,
                trust_mode='research_fixture',
                trusted_for_deployment=False,
                is_external_framework_run=False,
                reason='reference_executor_not_authorized',
            )
        bits = verify_report_consistency(
            report,
            members,
            expected_evaluator_digest=self.evaluator_digest,
        )
        member_set = set(members)
        if set(labels) != member_set or set(predictions) != member_set:
            raise ValueError('labels and predictions must exactly cover registered members')
        exact_correct = 0
        disagreements = 0
        for idx, member in enumerate(members):
            lbl = labels[member]
            pred = predictions[member]
            if type(lbl) is not int or type(pred) is not int:
                raise ValueError('labels and predictions must be strict ints')
            truth_bit = 1 if pred == lbl else 0
            exact_correct += truth_bit
            if truth_bit != bits[idx]:
                disagreements += 1
        return ProviderResult(
            provider_id=self.provider_id,
            status='VERIFIED_LOCAL_EXACT',
            shard_id=report.shard_id,
            interval=Interval(exact_correct, exact_correct),
            trust_mode='authenticated_local_reference',
            trusted_for_deployment=True,
            is_external_framework_run=False,
            evaluated_count=len(members),
            observed_disagreements=disagreements,
            reason='exact_local_binary_oracle_completed',
        )


@dataclass(frozen=True)
class AttestationEvidence:
    quote_id: str
    nonce: str
    firmware_measurement: str
    evaluator_digest: str
    issued_at: int
    expires_at: int
    quote_bytes: bytes
    is_mock: bool = True

    def __post_init__(self) -> None:
        validate_id(self.quote_id, name='quote_id')
        validate_id(self.nonce, name='nonce')
        if not is_sha256_hex(self.firmware_measurement):
            raise ValueError('firmware_measurement must be lowercase SHA-256 hex')
        if not is_sha256_hex(self.evaluator_digest):
            raise ValueError('evaluator_digest must be lowercase SHA-256 hex')
        if type(self.issued_at) is not int or type(self.expires_at) is not int or self.issued_at >= self.expires_at:
            raise ValueError('invalid attestation validity window')
        if type(self.quote_bytes) is not bytes or not self.quote_bytes:
            raise ValueError('quote_bytes must be nonempty bytes')
        if type(self.is_mock) is not bool:
            raise ValueError('is_mock must be strict bool')


@dataclass(frozen=True)
class AttestationResult:
    status: str  # 'MOCK_UNTRUSTED' | 'UNSUPPORTED_NO_HARDWARE_ROOT' | 'REJECTED'
    trusted_hardware_chain: bool
    proves_metric_truth: bool = False
    reason: str = ''


class AttestationVerifier:
    """Fail-closed hardware attestation adapter (no TEE chain enabled in local build)."""

    def __init__(
        self,
        *,
        trusted_measurements: frozenset[str],
        trusted_evaluator_digests: frozenset[str],
        hardware_root_enabled: bool = False,
    ) -> None:
        if hardware_root_enabled is not False:
            raise ValueError('no hardware attestation root-of-trust verifier is installed in this build')
        self.trusted_measurements = frozenset(trusted_measurements)
        self.trusted_evaluator_digests = frozenset(trusted_evaluator_digests)
        self.hardware_root_enabled = False

    def verify(
        self,
        evidence: AttestationEvidence,
        *,
        expected_nonce: str,
        expected_evaluator: str,
        now: int,
    ) -> AttestationResult:
        if type(evidence) is not AttestationEvidence:
            return AttestationResult('REJECTED', False, False, 'invalid_evidence_type')
        if type(now) is not int:
            raise ValueError('now must be strict int')
        if now < evidence.issued_at or now >= evidence.expires_at:
            return AttestationResult('REJECTED', False, False, 'attestation_expired_or_not_yet_valid')
        if not hmac.compare_digest(evidence.nonce, expected_nonce):
            return AttestationResult('REJECTED', False, False, 'nonce_mismatch')
        if not hmac.compare_digest(evidence.evaluator_digest, expected_evaluator):
            return AttestationResult('REJECTED', False, False, 'evaluator_digest_mismatch')
        if evidence.firmware_measurement not in self.trusted_measurements:
            return AttestationResult('REJECTED', False, False, 'untrusted_firmware_measurement')
        if evidence.evaluator_digest not in self.trusted_evaluator_digests:
            return AttestationResult('REJECTED', False, False, 'untrusted_evaluator_digest')
        if evidence.is_mock:
            return AttestationResult('MOCK_UNTRUSTED', False, False, 'mock_attestation_never_trusted')
        return AttestationResult(
            'UNSUPPORTED_NO_HARDWARE_ROOT',
            False,
            False,
            'hardware_root_chain_verifier_absent',
        )


@dataclass(frozen=True)
class ProofStatement:
    contract_id: str
    model_digest: str
    report_root: str
    claimed_correct: int
    sample_count: int

    def __post_init__(self) -> None:
        for nm in ('contract_id', 'model_digest', 'report_root'):
            if not is_sha256_hex(getattr(self, nm)):
                raise ValueError(f'{nm} must be lowercase SHA-256 hex')
        if type(self.claimed_correct) is not int or type(self.sample_count) is not int:
            raise ValueError('counts must be strict ints')
        if not (0 <= self.claimed_correct <= self.sample_count) or self.sample_count <= 0:
            raise ValueError('invalid statement count bounds')


@dataclass(frozen=True)
class ProofVerifyResult:
    status: str  # 'UNSUPPORTED_NO_PROOF_BACKEND' | 'REJECTED_EMPTY_PROOF'
    verified: bool
    elapsed_ns: int
    reason: str


class UnavailableProofBackend:
    """Fail-closed placeholder proof backend; no ZK/SNARK verifier is installed."""

    def verify(self, statement: ProofStatement, proof_bytes: bytes) -> ProofVerifyResult:
        t0 = time.perf_counter_ns()
        if type(statement) is not ProofStatement:
            raise ValueError('ProofStatement required')
        if type(proof_bytes) is not bytes or not proof_bytes:
            return ProofVerifyResult(
                'REJECTED_EMPTY_PROOF', False, time.perf_counter_ns() - t0, 'empty_or_invalid_proof_bytes'
            )
        return ProofVerifyResult(
            'UNSUPPORTED_NO_PROOF_BACKEND', False, time.perf_counter_ns() - t0, 'no_proof_backend_installed'
        )


@dataclass(frozen=True)
class PrivacyPolicy:
    policy_id: str
    allow_raw_sample_disclosure: bool
    allow_group_membership_disclosure: bool
    max_audit_sample_fraction: Fraction
    approved_recipients: frozenset[str]
    dp_mechanism: str | None = None

    def __post_init__(self) -> None:
        validate_id(self.policy_id, name='policy_id')
        if type(self.allow_raw_sample_disclosure) is not bool or type(self.allow_group_membership_disclosure) is not bool:
            raise ValueError('disclosure flags must be strict bools')
        if type(self.max_audit_sample_fraction) is not Fraction or not (Fraction(0) <= self.max_audit_sample_fraction <= Fraction(1)):
            raise ValueError('max_audit_sample_fraction must be Fraction in [0, 1]')
        for r in self.approved_recipients:
            validate_id(r, name='recipient')
        object.__setattr__(self, 'approved_recipients', frozenset(self.approved_recipients))
        # No formal DP mechanism is implemented in this build; refuse unverified DP claims.
        if self.dp_mechanism is not None:
            raise ValueError('no formal DP mechanism implemented; dp_mechanism must be None')

    @property
    def dp_enabled(self) -> bool:
        return False


@dataclass(frozen=True)
class DisclosureRequest:
    recipient: str
    payload_kind: str  # 'aggregate_counts' | 'binary_score_subset' | 'raw_sample'
    sample_count: int
    population_count: int
    contains_group_ids: bool


@dataclass(frozen=True)
class DisclosureDecision:
    approved: bool
    dp_enabled: bool
    reason: str
    leakage_notes: tuple[str, ...]


def evaluate_disclosure(policy: PrivacyPolicy, request: DisclosureRequest) -> DisclosureDecision:
    """Deny unapproved raw-sample, group-ID, recipient, or oversized-fraction disclosures."""
    if type(policy) is not PrivacyPolicy or type(request) is not DisclosureRequest:
        raise ValueError('PrivacyPolicy and DisclosureRequest required')
    if type(request.sample_count) is not int or type(request.population_count) is not int:
        raise ValueError('counts must be strict ints')
    if request.population_count <= 0 or not (0 <= request.sample_count <= request.population_count):
        raise ValueError('invalid sample/population counts')
    if request.recipient not in policy.approved_recipients:
        return DisclosureDecision(False, False, 'recipient_not_approved', ('no_dp_guarantee',))
    if request.payload_kind == 'raw_sample' and not policy.allow_raw_sample_disclosure:
        return DisclosureDecision(False, False, 'raw_sample_disclosure_denied', ('no_dp_guarantee',))
    if request.payload_kind not in ('aggregate_counts', 'binary_score_subset', 'raw_sample'):
        return DisclosureDecision(False, False, 'unknown_payload_kind', ('no_dp_guarantee',))
    if request.contains_group_ids and not policy.allow_group_membership_disclosure:
        return DisclosureDecision(False, False, 'group_membership_disclosure_denied', ('no_dp_guarantee',))
    if Fraction(request.sample_count, request.population_count) > policy.max_audit_sample_fraction:
        return DisclosureDecision(False, False, 'sample_fraction_exceeds_policy', ('no_dp_guarantee',))
    notes = ('no_dp_guarantee', 'scores_and_timing_may_leak_aggregate_properties')
    return DisclosureDecision(True, False, 'approved_bounded_disclosure', notes)
