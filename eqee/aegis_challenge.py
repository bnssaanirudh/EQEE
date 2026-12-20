"""EQEE-X Aegis unbiased challenge generation and response verification (C107-C109).

Enforces atomic risk reservation BEFORE drawing any sample index, separates
verifier-controlled OS CSPRNG from deterministic reproducibility fixtures, and
rejects omitted, duplicated, extra, out-of-range, tampered, expired, or
replayed challenge responses.
"""
from dataclasses import dataclass
from fractions import Fraction
import hmac
import random
import secrets
from typing import Sequence

from .aegis_canonical import canonical_bytes, digest, fraction_pair, is_sha256_hex
from .aegis_report import AuditSpec, BinaryScoreReport
from .aegis_risk import RiskLedger
from .aegis_types import validate_id

CHALLENGE_DIGEST_DOMAIN = 'eqee-aegis/1:challenge-transcript'
FIXTURE_NONCE_DOMAIN = 'eqee-aegis/1:fixture-nonce'
VALID_RNG_SOURCES = frozenset({'os_urandom', 'fixture_deterministic'})


def _compute_transcript_digest(
    *,
    audit_id: str,
    contract_id: str,
    report_root: str,
    shard_id: str,
    risk_horizon: str,
    generation: int,
    sample_count: int,
    sample_size: int,
    alpha: Fraction,
    context_digest: str,
    indices: tuple[int, ...],
    nonce_hex: str,
    rng_source: str,
    is_fixture_rng: bool,
    issued_at: int,
    expires_at: int,
) -> str:
    return digest(CHALLENGE_DIGEST_DOMAIN, canonical_bytes({
        'alpha': fraction_pair(alpha),
        'audit_id': audit_id,
        'context_digest': context_digest,
        'contract_id': contract_id,
        'expires_at': expires_at,
        'generation': generation,
        'indices': list(indices),
        'is_fixture_rng': is_fixture_rng,
        'issued_at': issued_at,
        'nonce_hex': nonce_hex,
        'report_root': report_root,
        'risk_horizon': risk_horizon,
        'rng_source': rng_source,
        'sample_count': sample_count,
        'sample_size': sample_size,
        'shard_id': shard_id,
    }))


@dataclass(frozen=True)
class ChallengeTranscript:
    audit_id: str
    contract_id: str
    report_root: str
    shard_id: str
    risk_horizon: str
    generation: int
    sample_count: int
    sample_size: int
    alpha: Fraction
    context_digest: str
    indices: tuple[int, ...]
    nonce_hex: str
    rng_source: str
    is_fixture_rng: bool
    issued_at: int
    expires_at: int
    transcript_digest: str

    def verify_self(self) -> None:
        expected = _compute_transcript_digest(
            audit_id=self.audit_id, contract_id=self.contract_id,
            report_root=self.report_root, shard_id=self.shard_id,
            risk_horizon=self.risk_horizon, generation=self.generation,
            sample_count=self.sample_count, sample_size=self.sample_size,
            alpha=self.alpha, context_digest=self.context_digest,
            indices=self.indices, nonce_hex=self.nonce_hex,
            rng_source=self.rng_source, is_fixture_rng=self.is_fixture_rng,
            issued_at=self.issued_at, expires_at=self.expires_at,
        )
        if not hmac.compare_digest(expected, self.transcript_digest):
            raise ValueError('challenge transcript digest mismatch')
        if len(self.indices) != self.sample_size or len(set(self.indices)) != self.sample_size:
            raise ValueError('challenge indices invalid or duplicated')
        if any(type(i) is not int or not (0 <= i < self.sample_count) for i in self.indices):
            raise ValueError('challenge index out of range')


@dataclass(frozen=True)
class ChallengeResponse:
    audit_id: str
    transcript_digest: str
    index: int
    reported_bit: int
    reference_bit: int


def generate_challenge(
    spec: AuditSpec,
    risk_ledger: RiskLedger,
    *,
    rng_source: str = 'os_urandom',
    fixture_seed: int | None = None,
    now: int,
) -> ChallengeTranscript:
    """Reserve alpha irrevocably BEFORE drawing uniform-without-replacement indices."""
    if type(spec) is not AuditSpec:
        raise ValueError('AuditSpec required')
    if not isinstance(risk_ledger, RiskLedger):
        raise ValueError('RiskLedger required')
    if type(now) is not int or now < 0:
        raise ValueError('now must be nonnegative strict int')
    if now >= spec.expires_at:
        raise ValueError('AuditSpec already expired')
    if rng_source not in VALID_RNG_SOURCES:
        raise ValueError(f'unsupported rng_source: {rng_source}')
    if rng_source == 'os_urandom':
        if fixture_seed is not None:
            raise ValueError('fixture_seed forbidden with os_urandom CSPRNG')
        is_fixture_rng = False
    else:
        if type(fixture_seed) is not int:
            raise ValueError('fixture_deterministic requires strict int fixture_seed')
        if spec.trust_mode == 'authenticated':
            raise ValueError('deterministic fixture RNG forbidden for authenticated audits')
        is_fixture_rng = True

    ctx_digest = spec.context_digest()
    # Critical invariant: atomically reserve alpha BEFORE any index draw.
    reserved = risk_ledger.reserve(
        spec.audit_id,
        risk_horizon=spec.risk_horizon,
        contract_id=spec.contract_id,
        generation=spec.generation,
        alpha=spec.alpha,
        sample_size=spec.sample_size,
        context_digest=ctx_digest,
        expires_at=spec.expires_at,
    )
    if not reserved:
        raise ValueError(f'challenge already reserved/generated for audit_id: {spec.audit_id}')

    if rng_source == 'os_urandom':
        indices = tuple(secrets.SystemRandom().sample(range(spec.sample_count), spec.sample_size))
        nonce_hex = secrets.token_bytes(32).hex()
    else:
        indices = tuple(random.Random(fixture_seed).sample(range(spec.sample_count), spec.sample_size))
        nonce_hex = digest(FIXTURE_NONCE_DOMAIN, canonical_bytes([spec.audit_id, fixture_seed]))

    t_digest = _compute_transcript_digest(
        audit_id=spec.audit_id, contract_id=spec.contract_id,
        report_root=spec.report_root, shard_id=spec.shard_id,
        risk_horizon=spec.risk_horizon, generation=spec.generation,
        sample_count=spec.sample_count, sample_size=spec.sample_size,
        alpha=spec.alpha, context_digest=ctx_digest,
        indices=indices, nonce_hex=nonce_hex,
        rng_source=rng_source, is_fixture_rng=is_fixture_rng,
        issued_at=now, expires_at=spec.expires_at,
    )
    return ChallengeTranscript(
        audit_id=spec.audit_id, contract_id=spec.contract_id,
        report_root=spec.report_root, shard_id=spec.shard_id,
        risk_horizon=spec.risk_horizon, generation=spec.generation,
        sample_count=spec.sample_count, sample_size=spec.sample_size,
        alpha=spec.alpha, context_digest=ctx_digest,
        indices=indices, nonce_hex=nonce_hex,
        rng_source=rng_source, is_fixture_rng=is_fixture_rng,
        issued_at=now, expires_at=spec.expires_at,
        transcript_digest=t_digest,
    )


def verify_challenge_responses(
    transcript: ChallengeTranscript,
    report: BinaryScoreReport,
    responses: Sequence[ChallengeResponse],
    *,
    consumed_transcripts: set[str] | None = None,
    now: int | None = None,
) -> tuple[tuple[int, int, int], ...]:
    """Validate completeness, uniqueness, commitment consistency, and freshness."""
    if type(transcript) is not ChallengeTranscript:
        raise ValueError('ChallengeTranscript required')
    if type(report) is not BinaryScoreReport:
        raise ValueError('BinaryScoreReport required')
    transcript.verify_self()
    if now is not None:
        if type(now) is not int:
            raise ValueError('now must be strict int')
        if now >= transcript.expires_at:
            raise ValueError('challenge transcript expired')
    if consumed_transcripts is not None and transcript.transcript_digest in consumed_transcripts:
        raise ValueError('replayed challenge transcript rejected')
    for a, b, label in (
        (transcript.contract_id, report.contract_id, 'contract_id'),
        (transcript.report_root, report.report_root, 'report_root'),
        (transcript.shard_id, report.shard_id, 'shard_id'),
        (transcript.sample_count, report.sample_count, 'sample_count'),
        (transcript.generation, report.generation, 'generation'),
    ):
        if a != b:
            raise ValueError(f'challenge {label} mismatch against report')
    if not isinstance(responses, (list, tuple)):
        raise ValueError('responses must be a sequence')
    if len(responses) != transcript.sample_size:
        raise ValueError(
            f'incomplete or extra responses: expected {transcript.sample_size}, got {len(responses)}'
        )
    expected_indices = set(transcript.indices)
    bits = report.unpacked_bits()
    seen: set[int] = set()
    validated: list[tuple[int, int, int]] = []
    for resp in responses:
        if type(resp) is not ChallengeResponse:
            raise ValueError('ChallengeResponse required')
        if resp.audit_id != transcript.audit_id:
            raise ValueError('response audit_id mismatch')
        if not hmac.compare_digest(resp.transcript_digest, transcript.transcript_digest):
            raise ValueError('response transcript_digest mismatch')
        if type(resp.index) is not int or not (0 <= resp.index < transcript.sample_count):
            raise ValueError('response index out of bounds')
        if resp.index in seen:
            raise ValueError(f'duplicate response index: {resp.index}')
        if resp.index not in expected_indices:
            raise ValueError(f'unchallenged response index: {resp.index}')
        if type(resp.reported_bit) is not int or resp.reported_bit not in (0, 1):
            raise ValueError('reported_bit must be strict int 0 or 1')
        if type(resp.reference_bit) is not int or resp.reference_bit not in (0, 1):
            raise ValueError('reference_bit must be strict int 0 or 1')
        if resp.reported_bit != bits[resp.index]:
            raise ValueError(
                f'reported bit mismatch against committed report at index {resp.index}'
            )
        seen.add(resp.index)
        validated.append((resp.index, resp.reported_bit, resp.reference_bit))
    if seen != expected_indices:
        raise ValueError('response set does not match challenged indices')
    if consumed_transcripts is not None:
        consumed_transcripts.add(transcript.transcript_digest)
    return tuple(sorted(validated, key=lambda t: t[0]))
