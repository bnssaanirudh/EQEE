"""EQEE-X Aegis progressive precision frontiers, opening verification, and CAS registry.

Covers CERT C23-C27. Uses C14 Ed25519 envelope verification for signed roots
and strictly validates padding, nesting, chain continuity, terminal digests,
support domains, typed ROOT/OPEN payloads, version CAS, and quarantine.
"""
from dataclasses import dataclass
import hmac
import struct
from typing import Sequence

from .aegis_canonical import canonical_bytes, is_sha256_hex, parse_canonical
from .aegis_commitment import (
    DIGEST_BYTES,
    SALT_BYTES,
    BlockDescriptor,
    PlaneChunk,
    plane_bit_bytes,
    plane_digest,
    prefix_interval,
    tail_digest,
    unpack_plane_bits,
)
from .aegis_contract import ShardSpec
from .aegis_frames import SignedEnvelope, verify_envelope
from .aegis_types import Interval, Limits, intersect, validate_id
from .signing import KeyRegistry

_OPEN_RESP_PREFIX = struct.Struct('!I')


@dataclass(frozen=True)
class Frontier:
    """Immutable progressive verification state for one committed bit-plane block."""

    descriptor: BlockDescriptor
    root: str
    opened_planes: int
    next_digest: bytes
    prefixes: tuple[int, ...]
    trust_eligible: bool = True

    def __post_init__(self) -> None:
        if type(self.descriptor) is not BlockDescriptor:
            raise ValueError('BlockDescriptor required')
        if not is_sha256_hex(self.root):
            raise ValueError('root must be lowercase SHA-256 hex')
        if type(self.opened_planes) is not int or not (0 <= self.opened_planes <= self.descriptor.width):
            raise ValueError('opened_planes out of range')
        if type(self.next_digest) is not bytes or len(self.next_digest) != DIGEST_BYTES:
            raise ValueError('next_digest must be 32 bytes')
        if type(self.prefixes) is not tuple or len(self.prefixes) != self.descriptor.count:
            raise ValueError('prefixes length must match descriptor.count')
        if type(self.trust_eligible) is not bool:
            raise ValueError('trust_eligible must be bool')

    @classmethod
    def initial(
        cls, descriptor: BlockDescriptor, root: str, *, trust_eligible: bool = True
    ) -> 'Frontier':
        if not is_sha256_hex(root):
            raise ValueError('root must be lowercase SHA-256 hex')
        return cls(
            descriptor=descriptor,
            root=root,
            opened_planes=0,
            next_digest=bytes.fromhex(root),
            prefixes=(0,) * descriptor.count,
            trust_eligible=trust_eligible,
        )

    @property
    def intervals(self) -> tuple[Interval, ...]:
        return tuple(
            prefix_interval(self.descriptor, prefix_bits=self.opened_planes, prefix_value=p)
            for p in self.prefixes
        )

    @property
    def complete(self) -> bool:
        return self.opened_planes == self.descriptor.width


def verify_opening(frontier: Frontier, chunks: Sequence[PlaneChunk]) -> Frontier:
    """Verify sequential reverse-chained bit-plane openings and narrow intervals."""
    if type(frontier) is not Frontier:
        raise ValueError('Frontier required')
    if not isinstance(chunks, (tuple, list)) or not chunks:
        raise ValueError('at least one PlaneChunk required')
    desc = frontier.descriptor
    expected_plane = frontier.opened_planes
    expected_hash = frontier.next_digest
    prefixes = list(frontier.prefixes)
    prev_intervals = frontier.intervals
    for chunk in chunks:
        if type(chunk) is not PlaneChunk:
            raise ValueError('all openings must be PlaneChunk instances')
        if expected_plane >= desc.width or chunk.plane_index != expected_plane:
            raise ValueError('duplicate, skipped, or out-of-order bit-plane opening')
        bits = unpack_plane_bits(chunk.bits, desc.count)
        recomputed = plane_digest(desc, chunk.plane_index, chunk.bits, chunk.salt, chunk.next_digest)
        if not hmac.compare_digest(recomputed, expected_hash):
            raise ValueError('bit-plane commitment verification failed')
        next_plane = expected_plane + 1
        if next_plane == desc.width:
            if not hmac.compare_digest(chunk.next_digest, tail_digest(desc)):
                raise ValueError('terminal digest does not match descriptor context')
        new_prefixes = [(p << 1) | b for p, b in zip(prefixes, bits)]
        for old_iv, np in zip(prev_intervals, new_prefixes):
            cur_iv = prefix_interval(desc, prefix_bits=next_plane, prefix_value=np)
            if cur_iv.lo < old_iv.lo or cur_iv.hi > old_iv.hi:
                raise ValueError('non-nested interval transition rejected')
            # Keep prev_intervals synchronized for next plane.
        prefixes = new_prefixes
        prev_intervals = tuple(
            prefix_interval(desc, prefix_bits=next_plane, prefix_value=np) for np in prefixes
        )
        expected_plane = next_plane
        expected_hash = chunk.next_digest
    return Frontier(
        descriptor=desc,
        root=frontier.root,
        opened_planes=expected_plane,
        next_digest=expected_hash,
        prefixes=tuple(prefixes),
        trust_eligible=frontier.trust_eligible,
    )


def verify_signed_root(
    envelope: SignedEnvelope,
    key_registry: KeyRegistry,
    *,
    expected_contract_id: str,
    expected_root: str,
    expected_generation: int,
    expected_challenge: str | None = None,
) -> bool:
    """Verify a C14 signed ROOT envelope binds the expected commitment root."""
    if not is_sha256_hex(expected_root):
        return False
    if not verify_envelope(
        envelope,
        key_registry,
        expected_contract_id=expected_contract_id,
        expected_challenge=expected_challenge,
        expected_generation=expected_generation,
    ):
        return False
    if envelope.header.kind != 'ROOT':
        return False
    return hmac.compare_digest(envelope.payload, expected_root.encode('ascii'))


def validate_root_support(
    frontier: Frontier,
    shard: ShardSpec,
    field_names: Sequence[str],
    *,
    require_trusted: bool = False,
) -> None:
    """Check opened frontier intervals intersect declared shard hard domains."""
    if type(frontier) is not Frontier or type(shard) is not ShardSpec:
        raise ValueError('Frontier and ShardSpec required')
    if require_trusted and not frontier.trust_eligible:
        raise ValueError('unverified commitment cannot serve as trusted metric')
    names = tuple(field_names)
    if len(names) != frontier.descriptor.count:
        raise ValueError('field_names length does not match frontier count')
    field_map = {f.name: f for f in shard.fields}
    for name, iv in zip(names, frontier.intervals):
        if name not in field_map:
            raise ValueError(f'unknown field {name} for shard {shard.shard_id}')
        spec = field_map[name]
        # Throws ValueError if interval is completely disjoint from hard domain.
        intersect(iv, spec.domain)


def encode_root_payload(
    descriptor: BlockDescriptor,
    root: str,
    *,
    source_version: int,
    support: int,
    limits: Limits | None = None,
) -> bytes:
    lim = limits or Limits()
    if not is_sha256_hex(root):
        raise ValueError('invalid root digest')
    if type(source_version) is not int or source_version < 0:
        raise ValueError('invalid source_version')
    if type(support) is not int or support <= 0:
        raise ValueError('invalid support')
    data = canonical_bytes({
        'descriptor': descriptor.to_dict(),
        'root': root,
        'source_version': source_version,
        'support': support,
    })
    if len(data) > lim.max_wire_bytes:
        raise ValueError('root payload exceeds max_wire_bytes')
    return data


def decode_root_payload(
    payload: bytes,
    *,
    expected_context: str,
    expected_version: int,
    limits: Limits | None = None,
) -> dict[str, object]:
    lim = limits or Limits()
    obj = parse_canonical(payload, max_bytes=lim.max_wire_bytes)
    if type(obj) is not dict or set(obj) != {'descriptor', 'root', 'source_version', 'support'}:
        raise ValueError('invalid ROOT payload schema')
    desc = BlockDescriptor.from_dict(obj['descriptor'])
    if desc.context != expected_context:
        raise ValueError('ROOT descriptor context mismatch')
    if type(obj['source_version']) is not int or obj['source_version'] != expected_version:
        raise ValueError('ROOT source_version mismatch')
    if type(obj['support']) is not int or obj['support'] <= 0:
        raise ValueError('invalid ROOT support')
    if not is_sha256_hex(obj['root']):
        raise ValueError('invalid ROOT digest')
    return {'descriptor': desc, 'root': obj['root'], 'source_version': obj['source_version'], 'support': obj['support']}


def encode_open_request(
    *,
    request_id: str,
    start_plane: int,
    end_plane: int,
    expected_root: str,
    limits: Limits | None = None,
) -> bytes:
    lim = limits or Limits()
    validate_id(request_id, lim, name='request_id')
    if not is_sha256_hex(expected_root):
        raise ValueError('invalid expected_root')
    if type(start_plane) is not int or type(end_plane) is not int or not (0 <= start_plane < end_plane <= lim.max_bit_width):
        raise ValueError('invalid plane range')
    data = canonical_bytes({
        'end_plane': end_plane,
        'expected_root': expected_root,
        'request_id': request_id,
        'start_plane': start_plane,
    })
    if len(data) > lim.max_wire_bytes:
        raise ValueError('OPEN_REQUEST exceeds max_wire_bytes')
    return data


def decode_open_request(
    payload: bytes,
    *,
    expected_request_id: str,
    expected_root: str,
    limits: Limits | None = None,
) -> dict[str, object]:
    lim = limits or Limits()
    obj = parse_canonical(payload, max_bytes=lim.max_wire_bytes)
    if type(obj) is not dict or set(obj) != {'request_id', 'start_plane', 'end_plane', 'expected_root'}:
        raise ValueError('invalid OPEN_REQUEST schema')
    if obj['request_id'] != expected_request_id or obj['expected_root'] != expected_root:
        raise ValueError('OPEN_REQUEST identity/root mismatch')
    sp, ep = obj['start_plane'], obj['end_plane']
    if type(sp) is not int or type(ep) is not int or not (0 <= sp < ep <= lim.max_bit_width):
        raise ValueError('invalid OPEN_REQUEST plane range')
    return obj


def encode_open_response(
    *,
    request_id: str,
    expected_root: str,
    chunks: Sequence[PlaneChunk],
    limits: Limits | None = None,
) -> bytes:
    lim = limits or Limits()
    validate_id(request_id, lim, name='request_id')
    if not is_sha256_hex(expected_root):
        raise ValueError('invalid expected_root')
    if not isinstance(chunks, (tuple, list)) or not chunks:
        raise ValueError('chunks must be nonempty')
    if any(type(c) is not PlaneChunk for c in chunks):
        raise ValueError('PlaneChunk instances required')
    meta = canonical_bytes({
        'count': len(chunks),
        'expected_root': expected_root,
        'request_id': request_id,
        'start_plane': chunks[0].plane_index,
    })
    body = b''.join(c.body_bytes for c in chunks)
    wire = _OPEN_RESP_PREFIX.pack(len(meta)) + meta + body
    if len(wire) > lim.max_wire_bytes:
        raise ValueError('OPEN_RESPONSE exceeds max_wire_bytes')
    return wire


def decode_open_response(
    payload: bytes,
    *,
    expected_request_id: str,
    expected_root: str,
    descriptor: BlockDescriptor,
    limits: Limits | None = None,
) -> dict[str, object]:
    lim = limits or Limits()
    if type(payload) is not bytes or len(payload) < _OPEN_RESP_PREFIX.size or len(payload) > lim.max_wire_bytes:
        raise ValueError('OPEN_RESPONSE length out of bounds')
    meta_len = _OPEN_RESP_PREFIX.unpack_from(payload, 0)[0]
    if meta_len <= 0 or _OPEN_RESP_PREFIX.size + meta_len > len(payload):
        raise ValueError('OPEN_RESPONSE malformed meta length')
    meta_start = _OPEN_RESP_PREFIX.size
    meta_end = meta_start + meta_len
    meta = parse_canonical(payload[meta_start:meta_end], max_bytes=meta_len)
    if type(meta) is not dict or set(meta) != {'request_id', 'expected_root', 'start_plane', 'count'}:
        raise ValueError('invalid OPEN_RESPONSE metadata schema')
    if meta['request_id'] != expected_request_id or meta['expected_root'] != expected_root:
        raise ValueError('OPEN_RESPONSE request_id or root mismatch')
    start, count = meta['start_plane'], meta['count']
    if type(start) is not int or type(count) is not int or count <= 0 or start < 0 or start + count > descriptor.width:
        raise ValueError('invalid OPEN_RESPONSE plane range')
    bit_len = plane_bit_bytes(descriptor.count)
    chunk_len = bit_len + SALT_BYTES + DIGEST_BYTES
    body = payload[meta_end:]
    if len(body) != count * chunk_len:
        raise ValueError('OPEN_RESPONSE body length mismatch (truncated or trailing bytes)')
    chunks = []
    for i in range(count):
        off = i * chunk_len
        bits = body[off:off + bit_len]
        salt = body[off + bit_len:off + bit_len + SALT_BYTES]
        nxt = body[off + bit_len + SALT_BYTES:off + chunk_len]
        chunks.append(PlaneChunk(start + i, bits, salt, nxt))
    return {'meta': meta, 'chunks': tuple(chunks)}


class FrontierRegistry:
    """In-memory version-CAS frontier tracker with new-epoch widening and quarantine."""

    def __init__(self) -> None:
        self._entries: dict[str, dict[str, object]] = {}

    def register_root(
        self,
        shard_id: str,
        *,
        version: int,
        descriptor: BlockDescriptor,
        root: str,
        hard_domains: Sequence[Interval],
        trust_eligible: bool = True,
    ) -> Frontier:
        validate_id(shard_id, name='shard_id')
        if type(version) is not int or version < 1:
            raise ValueError('version must be a positive strict int')
        domains = tuple(hard_domains)
        if len(domains) != descriptor.count or any(type(d) is not Interval for d in domains):
            raise ValueError('hard_domains must match descriptor.count')
        if shard_id in self._entries:
            current_ver = self._entries[shard_id]['version']
            if version <= current_ver:
                raise ValueError('stale or duplicate root version')
        frontier = Frontier.initial(descriptor, root, trust_eligible=trust_eligible)
        self._entries[shard_id] = {
            'version': version,
            'frontier': frontier,
            'hard_domains': domains,
            'quarantined': False,
            'reason': '',
        }
        return frontier

    def apply_opening(
        self, shard_id: str, *, expected_version: int, chunks: Sequence[PlaneChunk]
    ) -> Frontier:
        if shard_id not in self._entries:
            raise ValueError(f'unknown shard {shard_id}')
        entry = self._entries[shard_id]
        if entry['version'] != expected_version:
            raise ValueError('stale opening version rejected by CAS')
        if entry['quarantined']:
            raise ValueError('shard is quarantined; register a new version to recover')
        updated = verify_opening(entry['frontier'], chunks)
        # Ensure opened cells stay consistent with declared hard domains.
        for iv, dom in zip(updated.intervals, entry['hard_domains']):
            intersect(iv, dom)
        entry['frontier'] = updated
        return updated

    def quarantine(self, shard_id: str, *, reason: str) -> None:
        if shard_id not in self._entries:
            raise ValueError(f'unknown shard {shard_id}')
        validate_id(reason, name='reason')
        entry = self._entries[shard_id]
        entry['quarantined'] = True
        entry['reason'] = reason

    def version(self, shard_id: str) -> int:
        if shard_id not in self._entries:
            raise ValueError(f'unknown shard {shard_id}')
        return self._entries[shard_id]['version']

    def frontier(self, shard_id: str) -> Frontier:
        if shard_id not in self._entries:
            raise ValueError(f'unknown shard {shard_id}')
        return self._entries[shard_id]['frontier']

    def effective_intervals(self, shard_id: str) -> tuple[Interval, ...]:
        if shard_id not in self._entries:
            raise ValueError(f'unknown shard {shard_id}')
        entry = self._entries[shard_id]
        if entry['quarantined']:
            return entry['hard_domains']
        return tuple(
            intersect(iv, dom)
            for iv, dom in zip(entry['frontier'].intervals, entry['hard_domains'])
        )
