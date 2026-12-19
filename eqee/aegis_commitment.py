"""EQEE-X Aegis salted reverse SHA-256 bit-plane commitments (CERT C21-C22).

Standard-library only. A commitment root binds a fixed-point vector's bit
planes to canonical context, 16-byte per-plane salts, and a 32-byte terminal
digest. It does NOT prove the committed values were honestly computed.
"""
from dataclasses import dataclass
from fractions import Fraction
import hashlib
from typing import Callable, Sequence

from .aegis_canonical import canonical_bytes, digest, fraction_pair, parse_fraction
from .aegis_types import DEFAULT_MAX_ABS_ENDPOINT, Interval, Limits, validate_id

BITPLANE_DOMAIN = 'eqee-aegis/1:bitplane'
BITPLANE_TAIL_DOMAIN = 'eqee-aegis/1:bitplane-tail'
SALT_BYTES = 16
DIGEST_BYTES = 32


def plane_bit_bytes(count: int) -> int:
    if type(count) is not int or count <= 0:
        raise ValueError('count must be a positive strict int')
    return (count + 7) // 8


@dataclass(frozen=True)
class BlockDescriptor:
    """Fixed-point unsigned-offset representation for a vector of count fields."""

    width: int
    offset: int = 0
    scale: Fraction = Fraction(1, 1)
    count: int = 1
    context: str = 'default'

    def __post_init__(self) -> None:
        defaults = Limits()
        if type(self.width) is not int or not (defaults.min_bit_width <= self.width <= defaults.max_bit_width):
            raise ValueError('width must be a strict int in [1, 64]')
        if type(self.offset) is not int or abs(self.offset) > DEFAULT_MAX_ABS_ENDPOINT:
            raise ValueError('offset must be a bounded strict int')
        if type(self.scale) is not Fraction or self.scale <= 0:
            raise ValueError('scale must be a positive Fraction')
        if type(self.count) is not int or not (1 <= self.count <= defaults.max_fields_per_block):
            raise ValueError(f'count must be a strict int in [1, {defaults.max_fields_per_block}]')
        validate_id(self.context, defaults, name='context')
        # Verify upper endpoint fits within configured cap.
        max_val = self.offset + (1 << self.width) - 1
        if abs(max_val) > DEFAULT_MAX_ABS_ENDPOINT:
            raise ValueError('descriptor range exceeds endpoint cap')

    @property
    def domain(self) -> Interval:
        return Interval(self.offset, self.offset + (1 << self.width) - 1)

    def to_dict(self) -> dict[str, object]:
        return {
            'context': self.context,
            'count': self.count,
            'offset': self.offset,
            'scale': fraction_pair(self.scale),
            'width': self.width,
        }

    @classmethod
    def from_dict(cls, value: object) -> 'BlockDescriptor':
        if type(value) is not dict or set(value) != {'width', 'offset', 'scale', 'count', 'context'}:
            raise ValueError('invalid BlockDescriptor object')
        return cls(
            width=value['width'],
            offset=value['offset'],
            scale=parse_fraction(value['scale']),
            count=value['count'],
            context=value['context'],
        )


def prefix_interval(descriptor: BlockDescriptor, *, prefix_bits: int, prefix_value: int) -> Interval:
    """Return exact integer interval for a k-bit MSB prefix of an encoded value."""
    if type(descriptor) is not BlockDescriptor:
        raise ValueError('BlockDescriptor required')
    if type(prefix_bits) is not int or not (0 <= prefix_bits <= descriptor.width):
        raise ValueError('prefix_bits out of range')
    if type(prefix_value) is not int or not (0 <= prefix_value < (1 << prefix_bits)):
        raise ValueError('prefix_value out of range for prefix_bits')
    shift = descriptor.width - prefix_bits
    z_lo = prefix_value << shift
    z_hi = ((prefix_value + 1) << shift) - 1
    return Interval(descriptor.offset + z_lo, descriptor.offset + z_hi)


def pack_plane_bits(bits: Sequence[int]) -> bytes:
    """Pack binary bits (0/1) MSB-first into bytes with canonical zero padding."""
    if not bits:
        raise ValueError('bits must be nonempty')
    out = bytearray((len(bits) + 7) // 8)
    for idx, bit in enumerate(bits):
        if type(bit) is not int or bit not in (0, 1):
            raise ValueError('plane bits must be strict int 0 or 1')
        if bit:
            out[idx // 8] |= 1 << (7 - (idx % 8))
    return bytes(out)


def unpack_plane_bits(data: bytes, count: int) -> tuple[int, ...]:
    """Unpack count bits MSB-first and reject non-zero canonical padding bits."""
    expected_len = plane_bit_bytes(count)
    if type(data) is not bytes or len(data) != expected_len:
        raise ValueError('plane bit byte length mismatch')
    rem = count % 8
    if rem:
        pad_mask = (1 << (8 - rem)) - 1
        if data[-1] & pad_mask:
            raise ValueError('non-zero padding bits rejected')
    return tuple((data[idx // 8] >> (7 - (idx % 8))) & 1 for idx in range(count))


def tail_digest(descriptor: BlockDescriptor) -> bytes:
    """Compute canonical 32-byte terminal digest bound to descriptor context."""
    return bytes.fromhex(digest(BITPLANE_TAIL_DOMAIN, canonical_bytes(descriptor.to_dict())))


def plane_digest(
    descriptor: BlockDescriptor,
    plane_index: int,
    bits: bytes,
    salt: bytes,
    next_digest: bytes,
) -> bytes:
    """Compute one reverse-chain link SHA-256 raw digest (32 bytes)."""
    if type(plane_index) is not int or not (0 <= plane_index < descriptor.width):
        raise ValueError('plane_index out of range')
    if type(bits) is not bytes or len(bits) != plane_bit_bytes(descriptor.count):
        raise ValueError('invalid plane bits length')
    if type(salt) is not bytes or len(salt) != SALT_BYTES:
        raise ValueError('salt must be exactly 16 bytes')
    if type(next_digest) is not bytes or len(next_digest) != DIGEST_BYTES:
        raise ValueError('next_digest must be exactly 32 bytes')
    ctx = canonical_bytes(descriptor.to_dict())
    payload = len(ctx).to_bytes(4, 'big') + ctx + plane_index.to_bytes(2, 'big') + salt + bits + next_digest
    return bytes.fromhex(digest(BITPLANE_DOMAIN, payload))


@dataclass(frozen=True)
class PlaneChunk:
    plane_index: int
    bits: bytes
    salt: bytes
    next_digest: bytes

    def __post_init__(self) -> None:
        if type(self.plane_index) is not int or self.plane_index < 0:
            raise ValueError('plane_index must be nonnegative strict int')
        if type(self.bits) is not bytes or not self.bits:
            raise ValueError('bits must be nonempty bytes')
        if type(self.salt) is not bytes or len(self.salt) != SALT_BYTES:
            raise ValueError('salt must be 16 bytes')
        if type(self.next_digest) is not bytes or len(self.next_digest) != DIGEST_BYTES:
            raise ValueError('next_digest must be 32 bytes')

    @property
    def body_bytes(self) -> bytes:
        return self.bits + self.salt + self.next_digest


@dataclass(frozen=True)
class BlockCommitment:
    descriptor: BlockDescriptor
    root: str
    chunks: tuple[PlaneChunk, ...]


def commit_block(
    descriptor: BlockDescriptor,
    values: Sequence[int],
    salt_source: Callable[[int], bytes],
    *,
    limits: Limits | None = None,
) -> BlockCommitment:
    """Build a salted reverse SHA-256 chain from plane width-1 (LSB) up to 0 (MSB)."""
    if type(descriptor) is not BlockDescriptor:
        raise ValueError('BlockDescriptor required')
    lim = limits or Limits()
    if descriptor.count > lim.max_fields_per_block:
        raise ValueError('descriptor count exceeds limits.max_fields_per_block')
    if not (lim.min_bit_width <= descriptor.width <= lim.max_bit_width):
        raise ValueError('descriptor width violates limits')
    if not isinstance(values, (tuple, list)) or len(values) != descriptor.count:
        raise ValueError('values length must match descriptor.count')
    if not callable(salt_source):
        raise ValueError('salt_source must be callable')
    encoded = []
    upper = (1 << descriptor.width) - 1
    for val in values:
        if type(val) is not int:
            raise ValueError('committed values must be strict ints')
        z = val - descriptor.offset
        if not (0 <= z <= upper):
            raise ValueError('value outside descriptor fixed-point domain')
        encoded.append(z)
    # Build salts first and validate before hashing chain.
    salts = []
    for p in range(descriptor.width):
        salt = salt_source(p)
        if type(salt) is not bytes or len(salt) != SALT_BYTES:
            raise ValueError('salt_source must return exactly 16 bytes per plane')
        salts.append(salt)
    next_hash = tail_digest(descriptor)
    rev_chunks = []
    for p in range(descriptor.width - 1, -1, -1):
        shift = descriptor.width - 1 - p
        bits = pack_plane_bits(tuple((z >> shift) & 1 for z in encoded))
        rev_chunks.append(PlaneChunk(p, bits, salts[p], next_hash))
        next_hash = plane_digest(descriptor, p, bits, salts[p], next_hash)
    chunks = tuple(reversed(rev_chunks))
    return BlockCommitment(descriptor=descriptor, root=next_hash.hex(), chunks=chunks)
