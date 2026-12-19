"""EQEE-X Aegis canonical JSON/UTF-8 encoding, reduced rationals, and domain digests.

Standard-library only. Enforces strict canonical byte identity on parse so
whitespace, unsorted keys, duplicate keys, NaN/Inf, and nonreduced rationals
fail closed before downstream verification.
"""
from fractions import Fraction
import hashlib
import json
import math
import re

DEFAULT_MAX_CANONICAL_BYTES = 1_048_576
_HEX64 = re.compile(r'^[0-9a-f]{64}$')


def _reject_constant(value: str) -> None:
    raise ValueError(f'non-finite JSON constant rejected: {value}')


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key rejected: {key}')
        result[key] = value
    return result


def _validate_json_value(value: object, *, _depth: int = 0) -> None:
    if _depth > 64:
        raise ValueError('JSON nesting depth limit exceeded')
    kind = type(value)
    if kind is dict:
        for k, v in value.items():
            if type(k) is not str:
                raise ValueError('JSON object keys must be strings')
            _validate_json_value(v, _depth=_depth + 1)
    elif kind is list:
        for item in value:
            _validate_json_value(item, _depth=_depth + 1)
    elif kind is float:
        if not math.isfinite(value):
            raise ValueError('non-finite float rejected')
    elif kind not in (str, int, bool, type(None)):
        raise ValueError(f'unsupported canonical JSON type: {kind.__name__}')


def canonical_bytes(value: object) -> bytes:
    """Serialize a strict JSON value to sorted, compact UTF-8 bytes."""
    _validate_json_value(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    ).encode('utf-8')


def parse_canonical(data: bytes, max_bytes: int = DEFAULT_MAX_CANONICAL_BYTES) -> object:
    """Parse strictly canonical, bounded compact UTF-8 JSON bytes."""
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError('max_bytes must be a positive integer')
    if type(data) is not bytes or not data or len(data) > max_bytes:
        raise ValueError('canonical input must be nonempty bytes within max_bytes')
    try:
        text = data.decode('utf-8')
        parsed = json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f'invalid canonical JSON: {exc}') from exc
    if canonical_bytes(parsed) != data:
        raise ValueError('input bytes are not in canonical sorted compact UTF-8 form')
    return parsed


def fraction_pair(value: Fraction) -> list[int]:
    """Serialize a Fraction as canonical reduced [numerator, denominator]."""
    if type(value) is not Fraction:
        raise ValueError('value must be a Fraction')
    return [int(value.numerator), int(value.denominator)]


def parse_fraction(pair: object) -> Fraction:
    """Parse a strictly reduced [numerator, denominator] list with denominator > 0."""
    if type(pair) is not list or len(pair) != 2:
        raise ValueError('fraction must be a two-element list [numerator, denominator]')
    num, den = pair
    if type(num) is not int or type(den) is not int:
        raise ValueError('fraction numerator and denominator must be strict ints')
    if den <= 0:
        raise ValueError('fraction denominator must be positive')
    if math.gcd(abs(num), den) != 1:
        raise ValueError('fraction pair must be reduced (gcd == 1)')
    return Fraction(num, den)


def digest(tag: str, payload: bytes) -> str:
    """Compute a length-delimited, domain-separated lowercase SHA-256 hex digest."""
    if type(tag) is not str or not tag.strip() or tag != tag.strip():
        raise ValueError('digest tag must be a nonempty trimmed string')
    tag_bytes = tag.encode('utf-8')
    if len(tag_bytes) > 128:
        raise ValueError('digest tag exceeds 128 UTF-8 bytes')
    if type(payload) is not bytes:
        raise ValueError('digest payload must be bytes')
    hasher = hashlib.sha256()
    hasher.update(len(tag_bytes).to_bytes(4, 'big'))
    hasher.update(tag_bytes)
    hasher.update(len(payload).to_bytes(8, 'big'))
    hasher.update(payload)
    return hasher.hexdigest()


def is_sha256_hex(value: object) -> bool:
    """Return True iff value is a 64-character lowercase hex SHA-256 digest."""
    return type(value) is str and _HEX64.match(value) is not None
