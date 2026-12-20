"""EQEE-X Aegis expanded hardware-backed attestation policy & verifier (C151).

Supports structured policies for Intel TDX, AMD SEV-SNP, and Arm CCA quotes
with nonce replay protection, firmware/model/runtime binding, and expiry.
Zero mock attestation may authorize deployment; without a genuine platform
root-of-trust certificate chain verifier, non-mock quotes fail closed with
UNSUPPORTED_NO_HARDWARE_ROOT (keeping C123 honestly PARTIAL).
"""
from dataclasses import dataclass
import hmac

from .aegis_canonical import is_sha256_hex
from .aegis_types import validate_id

SUPPORTED_TEE_PLATFORMS = frozenset({'intel_tdx', 'amd_sev_snp', 'arm_cca'})


@dataclass(frozen=True)
class PlatformAttestationQuote:
    platform: str
    quote_id: str
    nonce: str
    firmware_measurement: str
    model_digest: str
    runtime_digest: str
    issued_at: int
    expires_at: int
    quote_bytes: bytes
    is_mock: bool = True

    def __post_init__(self) -> None:
        if self.platform not in SUPPORTED_TEE_PLATFORMS:
            raise ValueError(f'unsupported TEE platform: {self.platform}')
        for nm in ('quote_id', 'nonce'):
            validate_id(getattr(self, nm), name=nm)
        for nm in ('firmware_measurement', 'model_digest', 'runtime_digest'):
            if not is_sha256_hex(getattr(self, nm)):
                raise ValueError(f'{nm} must be lowercase SHA-256 hex')
        if type(self.issued_at) is not int or type(self.expires_at) is not int or self.issued_at >= self.expires_at:
            raise ValueError('invalid quote validity window')
        if type(self.quote_bytes) is not bytes or not self.quote_bytes:
            raise ValueError('quote_bytes must be nonempty bytes')
        if type(self.is_mock) is not bool:
            raise ValueError('is_mock must be strict bool')


@dataclass(frozen=True)
class PlatformAttestationPolicy:
    policy_id: str
    allowed_platforms: frozenset[str]
    trusted_measurements: frozenset[str]
    trusted_runtime_digests: frozenset[str]
    allow_mock_for_deployment: bool = False

    def __post_init__(self) -> None:
        validate_id(self.policy_id, name='policy_id')
        if not self.allowed_platforms or not (self.allowed_platforms <= SUPPORTED_TEE_PLATFORMS):
            raise ValueError('invalid allowed_platforms')
        if self.allow_mock_for_deployment is not False:
            raise ValueError('mock attestation is permanently forbidden from deployment authorization')


@dataclass(frozen=True)
class PlatformAttestationDecision:
    status: str  # 'REJECTED' | 'MOCK_UNTRUSTED' | 'UNSUPPORTED_NO_HARDWARE_ROOT'
    deploy_authorized: bool
    trusted_hardware_chain: bool
    proves_metric_truth: bool
    reason: str


class HardwareAttestationEngine:
    """Fail-closed TEE verifier with persistent-in-instance nonce replay protection."""

    def __init__(self, policy: PlatformAttestationPolicy) -> None:
        if type(policy) is not PlatformAttestationPolicy:
            raise ValueError('PlatformAttestationPolicy required')
        self.policy = policy
        self._seen_nonces: set[str] = set()

    def verify_quote(
        self,
        quote: PlatformAttestationQuote,
        *,
        expected_nonce: str,
        expected_model_digest: str,
        now: int,
    ) -> PlatformAttestationDecision:
        if type(quote) is not PlatformAttestationQuote:
            return PlatformAttestationDecision('REJECTED', False, False, False, 'invalid_quote_type')
        if quote.platform not in self.policy.allowed_platforms:
            return PlatformAttestationDecision('REJECTED', False, False, False, 'platform_disallowed')
        if now < quote.issued_at or now >= quote.expires_at:
            return PlatformAttestationDecision('REJECTED', False, False, False, 'quote_expired')
        if not hmac.compare_digest(quote.nonce, expected_nonce):
            return PlatformAttestationDecision('REJECTED', False, False, False, 'nonce_mismatch')
        if quote.nonce in self._seen_nonces:
            return PlatformAttestationDecision('REJECTED', False, False, False, 'replayed_quote_nonce')
        if not hmac.compare_digest(quote.model_digest, expected_model_digest):
            return PlatformAttestationDecision('REJECTED', False, False, False, 'model_digest_mismatch')
        if quote.firmware_measurement not in self.policy.trusted_measurements:
            return PlatformAttestationDecision('REJECTED', False, False, False, 'untrusted_measurement')
        if quote.runtime_digest not in self.policy.trusted_runtime_digests:
            return PlatformAttestationDecision('REJECTED', False, False, False, 'untrusted_runtime')
        self._seen_nonces.add(quote.nonce)
        if quote.is_mock:
            return PlatformAttestationDecision('MOCK_UNTRUSTED', False, False, False, 'mock_never_authorizes_deploy')
        return PlatformAttestationDecision(
            'UNSUPPORTED_NO_HARDWARE_ROOT', False, False, False,
            'platform_root_cert_chain_absent_in_this_host',
        )
