"""Canonical, bounded serialization for :class:`EvaluationState`."""

from dataclasses import asdict, fields
import hashlib
import hmac
import json

from .state import EvaluationState


STATE_FIELDS = frozenset(field.name for field in fields(EvaluationState))
DEFAULT_MAX_PAYLOAD_BYTES = 1_000_000


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def state_to_payload(state: EvaluationState) -> bytes:
    if type(state) is not EvaluationState:
        raise ValueError("state must be an EvaluationState")
    return json.dumps(
        asdict(state),
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def state_from_payload(
    payload: bytes, *, max_bytes: int = DEFAULT_MAX_PAYLOAD_BYTES
) -> EvaluationState:
    if type(payload) is not bytes:
        raise ValueError("payload must be bytes")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if not payload or len(payload) > max_bytes:
        raise ValueError("payload is empty or exceeds the size limit")
    try:
        value = json.loads(
            payload.decode("utf-8"),
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_object,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError("malformed evaluation-state payload") from exc
    if type(value) is not dict or frozenset(value) != STATE_FIELDS:
        raise ValueError("payload fields do not match the evaluation-state schema")
    try:
        return EvaluationState(**value)
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError("invalid evaluation-state payload") from exc


def payload_digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise ValueError("payload must be bytes")
    return hashlib.sha256(payload).hexdigest()


def verify_payload(payload: bytes, expected_digest: str) -> bool:
    if type(payload) is not bytes or type(expected_digest) is not str:
        return False
    if len(expected_digest) != 64 or any(c not in '0123456789abcdefABCDEF' for c in expected_digest):
        return False
    return hmac.compare_digest(payload_digest(payload), expected_digest.lower())
