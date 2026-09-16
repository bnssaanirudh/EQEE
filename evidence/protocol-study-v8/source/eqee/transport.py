"""Bounded numeric state frames with measured, optional zlib compression.

The error certificates describe honest encoder reconstruction error. A
signature authenticates the certificate's author, not its truth.
"""

import base64
import binascii
import itertools
import json
import math
import struct
import zlib

from .codec import MODES, Packet, decode, encode
from .precision import (EXACT_FIELDS, LOSSY_FIELDS, EncodedEvaluationState,
                        FieldPolicy, _blocks, _mode, decode_state)
from .schema import DEFAULT_MAX_PAYLOAD_BYTES, _unique_object, _reject_constant
from .state import EvaluationState


MAGIC = b'EQEE'
HEADER = struct.Struct('!4sBBI')


def pack_transport(encoded: EncodedEvaluationState, *, entropy: bool = True) -> bytes:
    if type(entropy) is not bool:
        raise ValueError('entropy must be boolean')
    decode_state(encoded)
    document = {
        'classes': encoded.class_count,
        'bins': encoded.calibration_bins,
        'packets': {name: base64.b64encode(packet.wire).decode('ascii')
                    for name, packet in encoded.packets.items()},
    }
    body = json.dumps(document, sort_keys=True, separators=(',', ':')).encode('ascii')
    payload = zlib.compress(body, level=9) if entropy else body
    return HEADER.pack(MAGIC, 1, int(entropy), len(body)) + payload


def unpack_transport(
    wire: bytes, *, max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
    max_decoded_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES,
) -> EncodedEvaluationState:
    for limit in (max_bytes, max_decoded_bytes):
        if type(limit) is not int or limit < HEADER.size:
            raise ValueError('transport limits must be integers >= header size')
    if type(wire) is not bytes or not HEADER.size < len(wire) <= max_bytes:
        raise ValueError('invalid frame length')
    magic, version, compression, decoded_length = HEADER.unpack_from(wire)
    if magic != MAGIC or version != 1 or compression not in (0, 1):
        raise ValueError('unsupported frame format')
    if not 0 < decoded_length <= max_decoded_bytes:
        raise ValueError('expanded payload exceeds limit')
    payload = wire[HEADER.size:]
    if compression:
        inflater = zlib.decompressobj()
        try:
            body = inflater.decompress(payload, decoded_length + 1)
        except zlib.error as exc:
            raise ValueError('invalid compressed frame') from exc
        if not inflater.eof or inflater.unused_data or inflater.unconsumed_tail:
            raise ValueError('incomplete, trailing or oversized compressed stream')
    else:
        body = payload
    if len(body) != decoded_length:
        raise ValueError('expanded length mismatch')
    try:
        document = json.loads(body, object_pairs_hook=_unique_object,
                              parse_constant=_reject_constant)
        if type(document) is not dict or set(document) != {'classes', 'bins', 'packets'}:
            raise ValueError('invalid frame fields')
        blocks = document['packets']
        if type(blocks) is not dict or set(blocks) != set(EXACT_FIELDS + LOSSY_FIELDS):
            raise ValueError('invalid packet fields')
        packets = {}
        for name, value in blocks.items():
            if type(value) is not str:
                raise ValueError('packet must be base64 text')
            packet_wire = base64.b64decode(value, validate=True)
            if len(packet_wire) < 13:
                raise ValueError('truncated numeric packet')
            error = struct.unpack('!d', packet_wire[5:13])[0]
            packet = Packet(packet_wire, error, 0.0)
            decode(packet)
            packets[name] = packet
        result = EncodedEvaluationState(
            packets, {name: _mode(packet) for name, packet in packets.items()},
            document['classes'], document['bins'],
        )
        decode_state(result)
        return result
    except (TypeError, UnicodeError, binascii.Error, RecursionError,
            OverflowError, struct.error) as exc:
        raise ValueError('malformed numeric frame') from exc


def encode_transport(state, policies, *, budget: int, entropy: bool = True) -> bytes:
    """Minimize weighted codec error using actual complete-frame byte cost.

    There are three lossy semantic fields, hence at most 4**3 combinations.
    Exhaustive selection avoids treating compressed block sizes as additive.
    This is a small-state reference algorithm; dense schemas need a different
    allocator. Invalid decoded semantic states are excluded from candidates.
    """
    if type(state) is not EvaluationState or type(budget) is not int or budget < 1:
        raise ValueError('valid state and positive byte budget are required')
    if set(policies) != set(LOSSY_FIELDS) or any(
        type(value) is not FieldPolicy for value in policies.values()
    ):
        raise ValueError('policies must cover every lossy field')
    if type(entropy) is not bool:
        raise ValueError('entropy must be boolean')
    lossy, exact = _blocks(state)
    exact_packets = {name: encode(values, 'count') for name, values in exact.items()}
    options = []
    for name in LOSSY_FIELDS:
        candidates = []
        for mode in ('f16', 'u8', 'f32', 'f64'):
            try:
                candidates.append(encode(lossy[name], mode))
            except ValueError:
                continue
        options.append(candidates)
    best, best_key = None, None
    for choice in itertools.product(*options):
        packets = {**exact_packets, **dict(zip(LOSSY_FIELDS, choice))}
        encoded = EncodedEvaluationState(
            packets, {name: _mode(packet) for name, packet in packets.items()},
            len(state.class_support), len(state.calibration_count),
        )
        try:
            wire = pack_transport(encoded, entropy=entropy)
        except ValueError:
            continue
        if len(wire) > budget:
            continue
        distortion = math.fsum(policies[name].importance * packets[name].error
                               for name in LOSSY_FIELDS)
        if not math.isfinite(distortion):
            raise ValueError('weighted distortion overflow')
        key = (distortion, len(wire), wire)
        if best_key is None or key < best_key:
            best, best_key = wire, key
    if best is None:
        raise ValueError('budget below legal complete-frame minimum')
    return best


def metric_error_bound(encoded: EncodedEvaluationState, metric: str) -> float:
    state = decode_state(encoded)
    if metric == 'accuracy':
        return 0.0
    if metric == 'mean_loss':
        numerator = encoded.packets['loss_sum'].error
    elif metric == 'brier_score':
        numerator = encoded.packets['brier_sum'].error
    elif metric == 'expected_calibration_error':
        numerator = encoded.calibration_bins * encoded.packets['calibration_confidence_sum'].error
    else:
        raise ValueError('unsupported metric')
    bound = numerator / state.sample_count
    return math.nextafter(bound, math.inf) if bound else 0.0
