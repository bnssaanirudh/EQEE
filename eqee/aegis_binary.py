"""EQEE-X Aegis compact canonical binary evidence protocol AEG2 (C142).

Eliminates redundant JSON keys and hexadecimal digest/bit/signature expansion
while enforcing strict magic/version/type headers, length caps prior to decode,
exact trailing-byte rejection, and full context binding.

Supported message types: REPORT, OPENING, CHALLENGE, RESPONSE, RECEIPT, RECOVERY.
"""
import struct
from typing import Mapping, Sequence

from .aegis_types import Limits

BINARY_MAGIC = b'AEG2'
BINARY_VERSION = 2
MSG_REPORT = 1
MSG_OPENING = 2
MSG_CHALLENGE = 3
MSG_RESPONSE = 4
MSG_RECEIPT = 5
MSG_RECOVERY = 6

VALID_MSG_TYPES = frozenset({
    MSG_REPORT, MSG_OPENING, MSG_CHALLENGE, MSG_RESPONSE, MSG_RECEIPT, MSG_RECOVERY,
})
_HEADER = struct.Struct('!4sBBI')  # magic(4) version(1) msg_type(1) payload_len(4) = 10 B
RECOVERY_ACTIONS = {'EXACT_FALLBACK': 1, 'AUDIT_SAMPLE': 2, 'ALT_PATH': 3, 'OPEN_PLANE': 4, 'ROLLBACK': 5}
_RECOVERY_REV = {v: k for k, v in RECOVERY_ACTIONS.items()}


def _put_bytes(buf: bytearray, raw: bytes) -> None:
    if type(raw) is not bytes or len(raw) > 65535:
        raise ValueError('binary field must be bytes <= 65535')
    buf.extend(struct.pack('!H', len(raw)))
    buf.extend(raw)


def _put_bytes_u32(buf: bytearray, raw: bytes) -> None:
    if type(raw) is not bytes or len(raw) > 1_048_576:
        raise ValueError('binary field must be bytes <= 1 MiB')
    buf.extend(struct.pack('!I', len(raw)))
    buf.extend(raw)


def _put_str(buf: bytearray, text: str) -> None:
    raw = text.encode('utf-8')
    if len(raw) > 255:
        raise ValueError('short identifier exceeds 255 UTF-8 bytes')
    buf.append(len(raw))
    buf.extend(raw)


def _put_digest(buf: bytearray, hex_digest: str) -> None:
    raw = bytes.fromhex(hex_digest)
    if len(raw) != 32:
        raise ValueError('SHA-256 digest must be exactly 32 bytes')
    buf.extend(raw)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError('truncated AEG2 binary payload')
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return struct.unpack('!B', self.take(1))[0]

    def u16(self) -> int:
        return struct.unpack('!H', self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack('!I', self.take(4))[0]

    def i64(self) -> int:
        return struct.unpack('!q', self.take(8))[0]

    def digest_hex(self) -> str:
        return self.take(32).hex()

    def short_str(self) -> str:
        ln = self.u8()
        return self.take(ln).decode('utf-8')

    def var_bytes(self) -> bytes:
        ln = self.u16()
        return self.take(ln)

    def var_bytes_u32(self) -> bytes:
        ln = self.u32()
        return self.take(ln)

    def finish(self) -> None:
        if self.pos != len(self.data):
            raise ValueError('trailing bytes in AEG2 binary frame')


def _wrap(msg_type: int, payload: bytes, limits: Limits | None = None) -> bytes:
    lim = limits or Limits()
    if msg_type not in VALID_MSG_TYPES:
        raise ValueError(f'unknown AEG2 msg_type: {msg_type}')
    total = _HEADER.size + len(payload)
    if total > lim.max_wire_bytes:
        raise ValueError(f'AEG2 frame exceeds max_wire_bytes ({total} > {lim.max_wire_bytes})')
    return _HEADER.pack(BINARY_MAGIC, BINARY_VERSION, msg_type, len(payload)) + payload


def unwrap_binary_frame(wire: bytes, limits: Limits | None = None) -> tuple[int, bytes]:
    lim = limits or Limits()
    if type(wire) is not bytes or len(wire) < _HEADER.size:
        raise ValueError('AEG2 frame too short or not bytes')
    if len(wire) > lim.max_wire_bytes:
        raise ValueError('AEG2 frame exceeds max_wire_bytes')
    magic, ver, mtype, plen = _HEADER.unpack_from(wire, 0)
    if magic != BINARY_MAGIC or ver != BINARY_VERSION:
        raise ValueError('invalid AEG2 magic or version')
    if mtype not in VALID_MSG_TYPES:
        raise ValueError(f'unknown AEG2 msg_type: {mtype}')
    if _HEADER.size + plen != len(wire):
        raise ValueError('AEG2 length mismatch or trailing bytes')
    return mtype, wire[_HEADER.size:]


def encode_report_bin(report: Mapping[str, object], *, context_id: str | None = None, limits: Limits | None = None) -> bytes:
    """Compact binary report; omits 5x32-byte digests when shared context_id is supplied."""
    buf = bytearray()
    has_ctx = context_id is not None
    buf.append(1 if has_ctx else 0)
    _put_str(buf, str(report['shard_id']))
    if has_ctx:
        _put_digest(buf, str(context_id))
    else:
        for k in ('contract_id', 'model_digest', 'dataset_manifest_digest', 'evaluator_digest', 'preprocessing_digest'):
            _put_digest(buf, str(report[k]))
    _put_digest(buf, str(report['members_hash']))
    _put_digest(buf, str(report['report_root']))
    buf.extend(struct.pack('!III', int(report['generation']), int(report['sample_count']), int(report['claimed_correct'])))
    bits = report['packed_bits']
    _put_bytes_u32(buf, bytes(bits) if isinstance(bits, (bytes, bytearray)) else bytes.fromhex(str(bits)))
    sig_hex = str(report.get('signature', ''))
    if sig_hex:
        sig_raw = bytes.fromhex(sig_hex)
        if len(sig_raw) != 64:
            raise ValueError('Ed25519 signature must be 64 raw bytes')
        buf.append(1)
        buf.extend(sig_raw)
        _put_str(buf, str(report.get('key_id', '')))
    else:
        buf.append(0)
    return _wrap(MSG_REPORT, bytes(buf), limits)


def decode_report_bin(wire: bytes, limits: Limits | None = None) -> dict[str, object]:
    mtype, payload = unwrap_binary_frame(wire, limits)
    if mtype != MSG_REPORT:
        raise ValueError('expected AEG2 REPORT frame')
    rd = _Reader(payload)
    has_ctx = rd.u8()
    if has_ctx not in (0, 1):
        raise ValueError('invalid context flag')
    out: dict[str, object] = {'shard_id': rd.short_str()}
    if has_ctx:
        out['context_id'] = rd.digest_hex()
    else:
        for k in ('contract_id', 'model_digest', 'dataset_manifest_digest', 'evaluator_digest', 'preprocessing_digest'):
            out[k] = rd.digest_hex()
    out['members_hash'] = rd.digest_hex()
    out['report_root'] = rd.digest_hex()
    out['generation'] = rd.u32()
    out['sample_count'] = rd.u32()
    out['claimed_correct'] = rd.u32()
    out['packed_bits'] = rd.var_bytes_u32()
    has_sig = rd.u8()
    if has_sig == 1:
        out['signature'] = rd.take(64).hex()
        out['key_id'] = rd.short_str()
    elif has_sig == 0:
        out['signature'] = ''
        out['key_id'] = ''
    else:
        raise ValueError('invalid signature flag')
    rd.finish()
    return out


def encode_opening_bin(shard_id: str, plane: int, count: int, salt: bytes, next_digest: bytes, plane_bits: bytes, limits: Limits | None = None) -> bytes:
    if len(salt) != 16 or len(next_digest) != 32:
        raise ValueError('salt must be 16 B and next_digest 32 B')
    buf = bytearray()
    _put_str(buf, shard_id)
    buf.extend(struct.pack('!HI', plane, count))
    buf.extend(salt)
    buf.extend(next_digest)
    _put_bytes(buf, plane_bits)
    return _wrap(MSG_OPENING, bytes(buf), limits)


def decode_opening_bin(wire: bytes, limits: Limits | None = None) -> dict[str, object]:
    mtype, payload = unwrap_binary_frame(wire, limits)
    if mtype != MSG_OPENING:
        raise ValueError('expected AEG2 OPENING frame')
    rd = _Reader(payload)
    out = {
        'shard_id': rd.short_str(),
        'plane': rd.u16(),
        'count': rd.u32(),
        'salt': rd.take(16),
        'next_digest': rd.take(32),
        'plane_bits': rd.var_bytes(),
    }
    rd.finish()
    return out


def encode_challenge_bin(audit_id: str, transcript_digest: str, report_root: str, generation: int, sample_count: int, nonce_hex: str, indices: Sequence[int], limits: Limits | None = None) -> bytes:
    nonce = bytes.fromhex(nonce_hex)
    if len(nonce) != 32:
        raise ValueError('nonce must be 32 bytes')
    buf = bytearray()
    _put_str(buf, audit_id)
    _put_digest(buf, transcript_digest)
    _put_digest(buf, report_root)
    buf.extend(struct.pack('!III', generation, sample_count, len(indices)))
    buf.extend(nonce)
    for idx in indices:
        if type(idx) is not int or not (0 <= idx < sample_count):
            raise ValueError('challenge index out of range')
        buf.extend(struct.pack('!I', idx))
    return _wrap(MSG_CHALLENGE, bytes(buf), limits)


def decode_challenge_bin(wire: bytes, limits: Limits | None = None) -> dict[str, object]:
    mtype, payload = unwrap_binary_frame(wire, limits)
    if mtype != MSG_CHALLENGE:
        raise ValueError('expected AEG2 CHALLENGE frame')
    rd = _Reader(payload)
    audit_id = rd.short_str()
    tdig = rd.digest_hex()
    root = rd.digest_hex()
    gen = rd.u32()
    sc = rd.u32()
    m = rd.u32()
    nonce_hex = rd.take(32).hex()
    indices = tuple(rd.u32() for _ in range(m))
    rd.finish()
    return {
        'audit_id': audit_id, 'transcript_digest': tdig, 'report_root': root,
        'generation': gen, 'sample_count': sc, 'nonce_hex': nonce_hex, 'indices': indices,
    }


def encode_response_bin(transcript_digest: str, sample: Sequence[tuple[int, int, int]], limits: Limits | None = None) -> bytes:
    """Packs (index, reported_bit, reference_bit) with 1-bit bitfields (vs JSON objects)."""
    m = len(sample)
    nbytes = (m + 7) // 8
    rep_packed = bytearray(nbytes)
    ref_packed = bytearray(nbytes)
    buf = bytearray()
    _put_digest(buf, transcript_digest)
    buf.extend(struct.pack('!I', m))
    for pos, (idx, r_bit, t_bit) in enumerate(sample):
        if type(idx) is not int or idx < 0 or r_bit not in (0, 1) or t_bit not in (0, 1):
            raise ValueError('invalid sample entry')
        buf.extend(struct.pack('!I', idx))
        if r_bit:
            rep_packed[pos // 8] |= 1 << (pos % 8)
        if t_bit:
            ref_packed[pos // 8] |= 1 << (pos % 8)
    buf.extend(rep_packed)
    buf.extend(ref_packed)
    return _wrap(MSG_RESPONSE, bytes(buf), limits)


def decode_response_bin(wire: bytes, limits: Limits | None = None) -> tuple[str, tuple[tuple[int, int, int], ...]]:
    mtype, payload = unwrap_binary_frame(wire, limits)
    if mtype != MSG_RESPONSE:
        raise ValueError('expected AEG2 RESPONSE frame')
    rd = _Reader(payload)
    tdig = rd.digest_hex()
    m = rd.u32()
    indices = [rd.u32() for _ in range(m)]
    nbytes = (m + 7) // 8
    rep_b = rd.take(nbytes)
    ref_b = rd.take(nbytes)
    rd.finish()
    sample = tuple(
        (idx, (rep_b[pos // 8] >> (pos % 8)) & 1, (ref_b[pos // 8] >> (pos % 8)) & 1)
        for pos, idx in enumerate(indices)
    )
    return tdig, sample


def encode_receipt_bin(receipt: Mapping[str, object], limits: Limits | None = None) -> bytes:
    dec_code = {'PASS': 1, 'FAIL': 2, 'ABSTAIN': 3}[str(receipt['decision'])]
    trust_code = {'research_fixture': 0, 'authenticated': 1}[str(receipt['trust_mode'])]
    buf = bytearray()
    _put_digest(buf, str(receipt['contract_id']))
    buf.extend(struct.pack('!III', int(receipt['generation']), int(receipt['registered_denominator']), int(receipt['k_failures'])))
    rl = receipt['risk_limit']
    rs = receipt['total_risk_spent']
    buf.extend(struct.pack('!qqqq', int(rl[0]), int(rl[1]), int(rs[0]), int(rs[1])))
    bb = receipt['before_bounds']
    ab = receipt['after_bounds']
    buf.extend(struct.pack('!qqqq', int(bb[0]), int(bb[1]), int(ab[0]), int(ab[1])))
    buf.extend(struct.pack('!BBB', dec_code, trust_code, 1 if receipt.get('deploy_authorized') else 0))
    sig_hex = str(receipt.get('signature', ''))
    if sig_hex:
        sig_raw = bytes.fromhex(sig_hex)
        if len(sig_raw) != 64:
            raise ValueError('Ed25519 signature must be 64 raw bytes')
        buf.append(1)
        buf.extend(sig_raw)
        _put_str(buf, str(receipt.get('key_id', '')))
    else:
        buf.append(0)
    return _wrap(MSG_RECEIPT, bytes(buf), limits)


def decode_receipt_bin(wire: bytes, limits: Limits | None = None) -> dict[str, object]:
    mtype, payload = unwrap_binary_frame(wire, limits)
    if mtype != MSG_RECEIPT:
        raise ValueError('expected AEG2 RECEIPT frame')
    rd = _Reader(payload)
    cid = rd.digest_hex()
    gen, denom, k_f = rd.u32(), rd.u32(), rd.u32()
    rl = [rd.i64(), rd.i64()]
    rs = [rd.i64(), rd.i64()]
    bb = [rd.i64(), rd.i64()]
    ab = [rd.i64(), rd.i64()]
    dec_code, trust_code, dep = rd.u8(), rd.u8(), rd.u8()
    has_sig = rd.u8()
    sig = ''
    kid = ''
    if has_sig == 1:
        sig = rd.take(64).hex()
        kid = rd.short_str()
    elif has_sig != 0:
        raise ValueError('invalid receipt sig flag')
    rd.finish()
    return {
        'contract_id': cid, 'generation': gen, 'registered_denominator': denom, 'k_failures': k_f,
        'risk_limit': rl, 'total_risk_spent': rs, 'before_bounds': bb, 'after_bounds': ab,
        'decision': {1: 'PASS', 2: 'FAIL', 3: 'ABSTAIN'}[dec_code],
        'trust_mode': {0: 'research_fixture', 1: 'authenticated'}[trust_code],
        'deploy_authorized': bool(dep),
        'signature': sig, 'key_id': kid,
    }


def encode_recovery_bin(action: str, contract_id: str, generation: int, target_id: str, reason: str, limits: Limits | None = None) -> bytes:
    if action not in RECOVERY_ACTIONS:
        raise ValueError(f'unknown recovery action: {action}')
    buf = bytearray()
    buf.append(RECOVERY_ACTIONS[action])
    _put_digest(buf, contract_id)
    buf.extend(struct.pack('!I', generation))
    _put_str(buf, target_id)
    _put_str(buf, reason)
    return _wrap(MSG_RECOVERY, bytes(buf), limits)


def decode_recovery_bin(wire: bytes, limits: Limits | None = None) -> dict[str, object]:
    mtype, payload = unwrap_binary_frame(wire, limits)
    if mtype != MSG_RECOVERY:
        raise ValueError('expected AEG2 RECOVERY frame')
    rd = _Reader(payload)
    out = {
        'action': _RECOVERY_REV[rd.u8()],
        'contract_id': rd.digest_hex(),
        'generation': rd.u32(),
        'target_id': rd.short_str(),
        'reason': rd.short_str(),
    }
    rd.finish()
    return out
