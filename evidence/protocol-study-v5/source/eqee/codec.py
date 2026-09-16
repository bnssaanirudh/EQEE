"""Typed codecs with serialized cost and honest-encoder reconstruction bounds."""
import math
import struct
from collections import Counter
from dataclasses import dataclass

MODES = {'f64': (0, 'd'), 'f32': (1, 'f'), 'f16': (2, 'e'), 'u8': (3, 'B'), 'count': (4, 'Q')}
HEADER = struct.Struct('!BI')


def _finite_number(value):
    try:
        return math.isfinite(value)
    except (OverflowError, TypeError, ValueError):
        return False


@dataclass(frozen=True)
class Packet:
    wire: bytes
    error: float
    entropy: float

    @property
    def nbytes(self):
        # Error certificate is included in the wire, not free side information.
        return len(self.wire)


def entropy_bytes(data):
    counts = Counter(data)
    return -sum((n/len(data))*math.log2(n/len(data)) for n in counts.values()) if data else 0.0


def encode(values, mode):
    values = list(values)
    if mode not in MODES or not values:
        raise ValueError('unsupported mode or empty values')
    if mode == 'count':
        if any(type(v) is not int or not 0 <= v < 2**64 for v in values):
            raise ValueError('counts must be uint64 integers')
    elif any(not _finite_number(v) for v in values):
        raise ValueError('numeric values must be finite')
    tag, fmt = MODES[mode]
    extra = b''
    try:
        if mode == 'u8':
            low, high = min(values), max(values)
            scale = (high-low)/255
            if not math.isfinite(scale):
                raise ValueError('quantization range overflow')
            codes = [0 if scale == 0 else min(255, max(0, round((v-low)/scale))) for v in values]
            extra = struct.pack('!dd', low, scale)
            payload = bytes(codes)
            reconstructed = [low+c*scale for c in codes]
        else:
            payload = struct.pack('!'+fmt*len(values), *values)
            reconstructed = list(struct.unpack('!'+fmt*len(values), payload))
    except (OverflowError, struct.error) as exc:
        raise ValueError('value outside codec range') from exc
    error = max(abs(a-b) for a,b in zip(values, reconstructed))
    if error:
        error = math.nextafter(error, math.inf)
    wire = HEADER.pack(tag, len(values)) + struct.pack('!d', error) + extra + payload
    return Packet(wire, error, entropy_bytes(payload))


def decode(packet):
    data = packet.wire
    if len(data) < 13:
        raise ValueError('truncated packet')
    tag, count = HEADER.unpack(data[:5])
    if count == 0 or tag not in range(5):
        raise ValueError('invalid packet header')
    error = struct.unpack('!d', data[5:13])[0]
    if not math.isfinite(error) or error < 0 or error != packet.error:
        raise ValueError('invalid error certificate')
    mode = list(MODES)[tag]
    fmt = MODES[mode][1]
    offset = 29 if mode == 'u8' else 13
    if len(data) != offset + count*struct.calcsize('!'+fmt):
        raise ValueError('packet length mismatch')
    if mode == 'u8':
        low, scale = struct.unpack('!dd', data[13:29])
        if not math.isfinite(low) or not math.isfinite(scale) or scale < 0:
            raise ValueError('invalid quantizer')
        values = [low+v*scale for v in data[29:]]
    else:
        values = list(struct.unpack('!'+fmt*count, data[offset:]))
    if mode != 'count' and any(not math.isfinite(v) for v in values):
        raise ValueError('decoded nonfinite value')
    return values


def allocate(blocks, importance, budget):
    """Greedy numeric-only allocation using actual bytes; exact fields travel separately."""
    if not blocks or not isinstance(budget, int) or budget < 0:
        raise ValueError('invalid blocks or budget')
    if set(importance) != set(blocks) or any(not _finite_number(v) or v < 0 for v in importance.values()):
        raise ValueError('importance must be finite nonnegative and cover every block')
    options = {}
    for key, values in blocks.items():
        candidates = []
        for mode in ('f16', 'u8', 'f32', 'f64'):
            try:
                candidates.append(encode(values, mode))
            except ValueError:
                continue
        if not candidates:
            raise ValueError('no legal encoding')
        options[key] = sorted(candidates, key=lambda p: (p.nbytes, p.error))
    chosen = {k: ps[0] for k,ps in options.items()}
    used = sum(p.nbytes for p in chosen.values())
    if used > budget:
        raise ValueError('budget below legal minimum')
    while True:
        upgrades = []
        for key in sorted(blocks):
            old = chosen[key]
            for packet in options[key]:
                delta = packet.nbytes-old.nbytes
                gain = importance[key]*(old.error-packet.error)
                if gain > 0 and delta >= 0 and used+delta <= budget:
                    upgrades.append((gain/max(1, delta), key, packet, delta))
        if not upgrades:
            return chosen
        _, key, packet, delta = max(upgrades, key=lambda x: (x[0], x[1]))
        chosen[key] = packet
        used += delta
