"""EQEE-X Aegis authenticated shared-context dictionaries and batched envelopes (C143).

Eliminates repeated contract/model/dataset/evaluator/preprocessing digests
across N client reports in a round while preserving strict context isolation,
replay protection, maximum frame bounds, and fail-closed verification.
"""
from dataclasses import dataclass
import hmac
import struct
from typing import Sequence

from .aegis_binary import BINARY_MAGIC, BINARY_VERSION, encode_report_bin, decode_report_bin
from .aegis_canonical import canonical_bytes, digest, is_sha256_hex
from .aegis_types import Limits, validate_id
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

CONTEXT_DICT_DOMAIN = 'eqee-aegis/2:shared-context'
BATCH_SIGN_DOMAIN = 'eqee-aegis/2:batch-envelope'
BATCH_MAGIC = b'AGB2'


@dataclass(frozen=True)
class ContextDictionary:
    contract_id: str
    model_digest: str
    dataset_manifest_digest: str
    evaluator_digest: str
    preprocessing_digest: str
    generation: int
    commitment_domain: str
    manifest_domain: str
    runtime_domain: str

    def __post_init__(self) -> None:
        for nm in ('contract_id', 'model_digest', 'dataset_manifest_digest', 'evaluator_digest', 'preprocessing_digest'):
            if not is_sha256_hex(getattr(self, nm)):
                raise ValueError(f'invalid {nm}')
        for nm in ('commitment_domain', 'manifest_domain', 'runtime_domain'):
            validate_id(getattr(self, nm), name=nm)
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('invalid generation')

    def to_dict(self) -> dict[str, object]:
        return {
            'commitment_domain': self.commitment_domain,
            'contract_id': self.contract_id,
            'dataset_manifest_digest': self.dataset_manifest_digest,
            'evaluator_digest': self.evaluator_digest,
            'generation': self.generation,
            'manifest_domain': self.manifest_domain,
            'model_digest': self.model_digest,
            'preprocessing_digest': self.preprocessing_digest,
            'runtime_domain': self.runtime_domain,
        }

    @property
    def context_id(self) -> str:
        return digest(CONTEXT_DICT_DOMAIN, canonical_bytes(self.to_dict()))


class ContextRegistry:
    """Per-scope registry rejecting unknown or conflicting context IDs."""

    def __init__(self) -> None:
        self._dicts: dict[str, ContextDictionary] = {}

    def register(self, ctx: ContextDictionary) -> str:
        if type(ctx) is not ContextDictionary:
            raise ValueError('ContextDictionary required')
        cid = ctx.context_id
        prev = self._dicts.get(cid)
        if prev is not None and prev != ctx:
            raise ValueError('context_id collision rejected')
        self._dicts[cid] = ctx
        return cid

    def resolve(self, context_id: str) -> ContextDictionary:
        if not is_sha256_hex(context_id) or context_id not in self._dicts:
            raise ValueError(f'unknown shared context_id: {context_id}')
        return self._dicts[context_id]


def encode_batched_reports(
    ctx: ContextDictionary,
    entries: Sequence[tuple[str, int, int, bytes]],
    *,
    batch_nonce: bytes,
    private_key=None,
    key_id: str = '',
    limits: Limits | None = None,
) -> bytes:
    """Encode N client (shard_id, sample_count, claimed_correct, packed_bits) sharing one context_id."""
    lim = limits or Limits()
    if type(ctx) is not ContextDictionary:
        raise ValueError('ContextDictionary required')
    if len(batch_nonce) != 16:
        raise ValueError('batch_nonce must be 16 bytes')
    if not entries:
        raise ValueError('batched envelope requires >= 1 entry')
    seen: set[str] = set()
    body = bytearray()
    body.extend(bytes.fromhex(ctx.context_id))
    body.extend(batch_nonce)
    body.extend(struct.pack('!I', len(entries)))
    for sid, sc, cc, pbits in entries:
        validate_id(sid, name='shard_id')
        if sid in seen:
            raise ValueError(f'duplicate shard_id in batch: {sid}')
        seen.add(sid)
        expected_bytes = (sc + 7) // 8
        if len(pbits) != expected_bytes:
            raise ValueError('packed_bits length mismatch')
        sid_b = sid.encode('utf-8')
        if len(sid_b) > 255:
            raise ValueError('shard_id exceeds 255 UTF-8 bytes')
        body.append(len(sid_b))
        body.extend(sid_b)
        body.extend(struct.pack('!II', sc, cc))
        body.extend(pbits)
    if private_key is not None:
        _require_backend()
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError('Ed25519PrivateKey required')
        msg = digest(BATCH_SIGN_DOMAIN, bytes(body)).encode('ascii')
        sig = private_key.sign(msg)
        kid_b = key_id.encode('utf-8')
        body.append(1)
        body.extend(sig)
        body.append(len(kid_b))
        body.extend(kid_b)
    else:
        body.append(0)
    wire = struct.pack('!4sBI', BATCH_MAGIC, BINARY_VERSION, len(body)) + bytes(body)
    if len(wire) > lim.max_wire_bytes:
        raise ValueError(f'batched frame exceeds max_wire_bytes ({len(wire)} > {lim.max_wire_bytes})')
    return wire


def decode_batched_reports(
    wire: bytes,
    ctx_registry: ContextRegistry,
    *,
    key_registry: KeyRegistry | None = None,
    expected_node: str = '',
    expected_group: str = '',
    seen_nonces: set[bytes] | None = None,
    limits: Limits | None = None,
) -> tuple[ContextDictionary, list[dict[str, object]], bool]:
    """Decode & authenticate a batched envelope; rejects unknown context, replay, and trailing bytes."""
    lim = limits or Limits()
    if type(wire) is not bytes or len(wire) < 9 or len(wire) > lim.max_wire_bytes:
        raise ValueError('invalid batched frame size')
    magic, ver, blen = struct.unpack_from('!4sBI', wire, 0)
    if magic != BATCH_MAGIC or ver != BINARY_VERSION or 9 + blen != len(wire):
        raise ValueError('invalid batched header or trailing bytes')
    body = wire[9:]
    pos = 0
    ctx_id = body[pos:pos + 32].hex(); pos += 32
    ctx = ctx_registry.resolve(ctx_id)
    nonce = body[pos:pos + 16]; pos += 16
    if seen_nonces is not None and nonce in seen_nonces:
        raise ValueError('replayed batch_nonce rejected')
    count = struct.unpack_from('!I', body, pos)[0]; pos += 4
    if count == 0 or count > lim.max_shards:
        raise ValueError('invalid entry count in batch')
    entries: list[dict[str, object]] = []
    seen_shards: set[str] = set()
    for _ in range(count):
        if pos >= len(body):
            raise ValueError('truncated batch entry')
        slen = body[pos]; pos += 1
        sid = body[pos:pos + slen].decode('utf-8'); pos += slen
        if sid in seen_shards:
            raise ValueError(f'duplicate shard_id in batch: {sid}')
        seen_shards.add(sid)
        sc, cc = struct.unpack_from('!II', body, pos); pos += 8
        nbytes = (sc + 7) // 8
        if pos + nbytes > len(body):
            raise ValueError('truncated packed_bits in batch')
        pbits = body[pos:pos + nbytes]; pos += nbytes
        entries.append({'shard_id': sid, 'sample_count': sc, 'claimed_correct': cc, 'packed_bits': pbits})
    signed_end = pos
    if pos >= len(body):
        raise ValueError('missing signature flag')
    has_sig = body[pos]; pos += 1
    sig_ok = False
    if has_sig == 1:
        sig_raw = body[pos:pos + 64]; pos += 64
        klen = body[pos]; pos += 1
        kid = body[pos:pos + klen].decode('utf-8'); pos += klen
        if pos != len(body):
            raise ValueError('trailing bytes in signed batch')
        if key_registry is None:
            raise ValueError('key_registry required to verify signed batch')
        msg = digest(BATCH_SIGN_DOMAIN, body[:signed_end]).encode('ascii')
        sig_ok = key_registry.verify_bytes(kid, expected_node, expected_group, msg, sig_raw.hex())
        if not sig_ok:
            raise ValueError('invalid or retired batch signature')
    elif has_sig == 0:
        if pos != len(body):
            raise ValueError('trailing bytes in unsigned batch')
    else:
        raise ValueError('invalid signature flag in batch')
    if seen_nonces is not None:
        seen_nonces.add(nonce)
    return ctx, entries, sig_ok
