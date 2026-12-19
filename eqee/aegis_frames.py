"""EQEE-X Aegis bounded protocol frames and domain-separated Ed25519 envelopes.

Protocol: eqee-aegis/1 (magic b"AEG1", no compression in Phase 01).
Legacy b"EQEE" frames are rejected explicitly. Valid signatures establish
provenance relative to KeyRegistry — never private metric truthfulness.
"""
from dataclasses import dataclass
import hmac
import struct

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex, parse_canonical
from .aegis_types import Limits, validate_id
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

PROTOCOL_VERSION = 'eqee-aegis/1'
MAGIC = b'AEG1'
WIRE_PREFIX = struct.Struct('!4sII')
FRAME_KINDS = frozenset({
    'CONTRACT', 'ROOT', 'OPEN_REQUEST', 'OPEN_RESPONSE', 'REVOKE', 'RECEIPT',
})
FRAME_PAYLOAD_DOMAIN = 'eqee-aegis/1:payload'
FRAME_SIGNING_DOMAIN = 'eqee-aegis/1:envelope'

_HEADER_KEYS = frozenset({
    'protocol', 'kind', 'contract_id', 'source_id', 'source_version',
    'challenge', 'request_id', 'sequence', 'generation',
})


@dataclass(frozen=True)
class FrameHeader:
    protocol: str
    kind: str
    contract_id: str
    source_id: str
    source_version: int
    challenge: str
    request_id: str
    sequence: int
    generation: int

    def __post_init__(self) -> None:
        if self.protocol != PROTOCOL_VERSION:
            raise ValueError(f'unsupported protocol: {self.protocol}')
        if type(self.kind) is not str or self.kind not in FRAME_KINDS:
            raise ValueError(f'unknown frame kind: {self.kind}')
        if not is_sha256_hex(self.contract_id):
            raise ValueError('contract_id must be lowercase SHA-256 hex')
        for name in ('source_id', 'challenge', 'request_id'):
            validate_id(getattr(self, name), name=name)
        if type(self.source_version) is not int or self.source_version < 0:
            raise ValueError('source_version must be a nonnegative strict int')
        if type(self.sequence) is not int or self.sequence < 1:
            raise ValueError('sequence must be a positive strict int')
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('generation must be a nonnegative strict int')

    def to_dict(self) -> dict[str, object]:
        return {
            'challenge': self.challenge,
            'contract_id': self.contract_id,
            'generation': self.generation,
            'kind': self.kind,
            'protocol': self.protocol,
            'request_id': self.request_id,
            'sequence': self.sequence,
            'source_id': self.source_id,
            'source_version': self.source_version,
        }

    @classmethod
    def from_dict(cls, value: object) -> 'FrameHeader':
        if type(value) is not dict or set(value) != _HEADER_KEYS:
            raise ValueError('header keys do not match eqee-aegis/1 schema')
        return cls(**value)


def encode_frame(
    header: FrameHeader, payload: bytes, limits: Limits | None = None
) -> bytes:
    """Encode an uncompressed eqee-aegis/1 frame within limits.max_wire_bytes."""
    if type(header) is not FrameHeader:
        raise ValueError('FrameHeader required')
    if type(payload) is not bytes:
        raise ValueError('payload must be bytes')
    lim = limits or Limits()
    for name in ('source_id', 'challenge', 'request_id'):
        validate_id(getattr(header, name), lim, name=name)
    header_bytes = canonical_bytes(header.to_dict())
    total = WIRE_PREFIX.size + len(header_bytes) + len(payload)
    if total > lim.max_wire_bytes:
        raise ValueError(f'frame exceeds max_wire_bytes ({total} > {lim.max_wire_bytes})')
    return WIRE_PREFIX.pack(MAGIC, len(header_bytes), len(payload)) + header_bytes + payload


def decode_frame(
    wire: bytes, limits: Limits | None = None
) -> tuple[FrameHeader, bytes]:
    """Strictly parse a bounded, complete eqee-aegis/1 frame with no trailing bytes."""
    lim = limits or Limits()
    if type(wire) is not bytes:
        raise ValueError('wire must be bytes')
    if len(wire) < WIRE_PREFIX.size or len(wire) > lim.max_wire_bytes:
        raise ValueError('frame length out of bounds')
    magic, header_len, payload_len = WIRE_PREFIX.unpack_from(wire, 0)
    if magic != MAGIC:
        raise ValueError('unsupported frame magic (legacy EQEE frames rejected)')
    if header_len <= 0 or WIRE_PREFIX.size + header_len + payload_len != len(wire):
        raise ValueError('truncated, trailing, or inconsistent frame length')
    header_start = WIRE_PREFIX.size
    header_end = header_start + header_len
    header_obj = parse_canonical(wire[header_start:header_end], max_bytes=header_len)
    header = FrameHeader.from_dict(header_obj)
    for name in ('source_id', 'challenge', 'request_id'):
        validate_id(getattr(header, name), lim, name=name)
    return header, wire[header_end:]


def signing_bytes(header: FrameHeader, payload_digest: str) -> bytes:
    """Return length-delimited domain-separated bytes for Ed25519 envelope signing."""
    if type(header) is not FrameHeader:
        raise ValueError('FrameHeader required')
    if not is_sha256_hex(payload_digest):
        raise ValueError('payload_digest must be lowercase SHA-256 hex')
    body = canonical_bytes({
        'header': header.to_dict(),
        'payload_digest': payload_digest,
    })
    return digest(FRAME_SIGNING_DOMAIN, body).encode('ascii')


@dataclass(frozen=True)
class SignedEnvelope:
    header: FrameHeader
    payload: bytes
    payload_digest: str
    key_id: str
    node: str
    group: str
    signature: str


@dataclass(frozen=True)
class UnsignedFixtureEnvelope:
    """Explicitly untrusted research fixture; forbidden from deployment authorization."""

    header: FrameHeader
    payload: bytes
    payload_digest: str
    trust_mode: str = 'research_fixture'
    deploy_authorized: bool = False

    def __post_init__(self) -> None:
        if type(self.header) is not FrameHeader or type(self.payload) is not bytes:
            raise ValueError('invalid fixture envelope')
        if self.trust_mode != 'research_fixture' or self.deploy_authorized is not False:
            raise ValueError('unsigned fixtures must stay research_fixture and deploy_authorized=False')


def sign_envelope(
    header: FrameHeader,
    payload: bytes,
    private_key,
    *,
    key_id: str,
    node: str,
    group: str,
) -> SignedEnvelope:
    """Sign an eqee-aegis/1 envelope using the existing optional Ed25519 backend."""
    _require_backend()
    if type(header) is not FrameHeader or type(payload) is not bytes:
        raise ValueError('FrameHeader and bytes payload required')
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError('valid Ed25519 private key required')
    for name, val in (('key_id', key_id), ('node', node), ('group', group)):
        validate_id(val, name=name)
    p_digest = digest(FRAME_PAYLOAD_DOMAIN, payload)
    sig_hex = private_key.sign(signing_bytes(header, p_digest)).hex()
    return SignedEnvelope(
        header=header,
        payload=payload,
        payload_digest=p_digest,
        key_id=key_id,
        node=node,
        group=group,
        signature=sig_hex,
    )


def verify_envelope(
    envelope: object,
    key_registry: KeyRegistry,
    *,
    expected_contract_id: str | None = None,
    expected_challenge: str | None = None,
    expected_generation: int | None = None,
    min_source_version: int | None = None,
) -> bool:
    """Verify Ed25519 signature, payload digest, and context bindings before decoding.

    UnsignedFixtureEnvelope and unknown/retired signers always return False.
    """
    if type(envelope) is not SignedEnvelope or not isinstance(key_registry, KeyRegistry):
        return False
    if type(envelope.header) is not FrameHeader or type(envelope.payload) is not bytes:
        return False
    if not is_sha256_hex(envelope.payload_digest):
        return False
    header = envelope.header
    if expected_contract_id is not None and header.contract_id != expected_contract_id:
        return False
    if expected_challenge is not None and header.challenge != expected_challenge:
        return False
    if expected_generation is not None and header.generation != expected_generation:
        return False
    if min_source_version is not None and header.source_version < min_source_version:
        return False
    # Verify signature over header + claimed payload_digest BEFORE hashing payload.
    try:
        message = signing_bytes(header, envelope.payload_digest)
    except ValueError:
        return False
    if not key_registry.verify_bytes(
        envelope.key_id, envelope.node, envelope.group, message, envelope.signature
    ):
        return False
    actual_digest = digest(FRAME_PAYLOAD_DOMAIN, envelope.payload)
    return hmac.compare_digest(actual_digest, envelope.payload_digest)
