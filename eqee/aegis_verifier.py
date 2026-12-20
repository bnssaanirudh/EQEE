"""Independent standalone verifier for exported EQEE-X Aegis AuditReceipt JSON (C138).

Validates canonical formatting, exact reduced rational risk fields, receipt_hash,
optional Ed25519 signature against a supplied public-key JSON registry, and
strict policy checks (no secret material read or exported; fails closed).
"""
from fractions import Fraction
import hmac
import json
from pathlib import Path
from typing import Mapping

from .aegis_canonical import canonical_bytes, digest, parse_canonical, parse_fraction
from .aegis_promotion import AUDIT_RECEIPT_HASH_DOMAIN, AUDIT_RECEIPT_SIGN_DOMAIN, AuditReceipt
from .signing import Ed25519PublicKey, KeyRegistry, _require_backend


def load_public_key_registry(path: str | Path) -> KeyRegistry:
    """Load public Ed25519 keys from a bounded JSON array (never private keys)."""
    _require_backend()
    raw = Path(path).read_bytes()
    data = parse_canonical(raw, max_bytes=262_144)
    if type(data) is not list:
        raise ValueError('public key registry JSON must be a list')
    reg = KeyRegistry()
    for item in data:
        if type(item) is not dict:
            raise ValueError('registry entry must be an object')
        if 'private_key' in item or 'secret' in item:
            raise ValueError('refusing to load private key material into verifier')
        for k in ('key_id', 'node', 'group', 'public_key_hex'):
            if k not in item or type(item[k]) is not str:
                raise ValueError(f'missing or invalid field: {k}')
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(item['public_key_hex']))
        reg.add(item['key_id'], pub, node=item['node'], group=item['group'])
        if item.get('retired') is True:
            reg.retire(item['key_id'])
    return reg


def verify_receipt_document(
    receipt_data: Mapping[str, object],
    *,
    expected_receipt_hash: str | None = None,
    key_registry: KeyRegistry | None = None,
    require_signature: bool = False,
) -> dict[str, object]:
    """Independently check a parsed AuditReceipt dict without trusting producer metadata."""
    errors: list[str] = []
    if type(receipt_data) is not dict:
        return {'ok': False, 'errors': ['receipt must be a JSON object']}
    try:
        audit_refs = tuple(receipt_data.get('audit_refs', ()))
        rec = AuditReceipt(
            contract_id=receipt_data['contract_id'],
            generation=receipt_data['generation'],
            risk_horizon=receipt_data['risk_horizon'],
            risk_limit=receipt_data['risk_limit'],
            total_risk_spent=receipt_data['total_risk_spent'],
            unique_risk_events=receipt_data['unique_risk_events'],
            registered_denominator=receipt_data['registered_denominator'],
            k_failures=receipt_data['k_failures'],
            before_bounds=receipt_data['before_bounds'],
            after_bounds=receipt_data['after_bounds'],
            by_scenario=receipt_data['by_scenario'],
            decision=receipt_data['decision'],
            evidence_basis=receipt_data['evidence_basis'],
            audit_refs=audit_refs,
            trust_mode=receipt_data.get('trust_mode', 'research_fixture'),
            deploy_authorized=receipt_data.get('deploy_authorized', False),
            key_id=receipt_data.get('key_id', ''),
            node=receipt_data.get('node', ''),
            group=receipt_data.get('group', ''),
            signature=receipt_data.get('signature', ''),
        )
    except (KeyError, TypeError, ValueError) as exc:
        return {'ok': False, 'errors': [f'invalid_receipt_schema:{exc}']}

    try:
        r_lim = parse_fraction(rec.risk_limit)
        r_spent = parse_fraction(rec.total_risk_spent)
        ev_sum = Fraction(0)
        for eid, pair in rec.unique_risk_events.items():
            ev_sum += parse_fraction(pair)
        if not (Fraction(0) <= r_lim < Fraction(1)):
            errors.append('risk_limit_out_of_range')
        if r_spent > r_lim:
            errors.append('risk_spent_exceeds_limit')
        if ev_sum > r_spent:
            errors.append('unique_risk_events_exceed_total_spent')
    except ValueError as exc:
        errors.append(f'invalid_rational_field:{exc}')

    computed_hash = digest(AUDIT_RECEIPT_HASH_DOMAIN, canonical_bytes(rec.body_dict()))
    if expected_receipt_hash is not None and not hmac.compare_digest(computed_hash, expected_receipt_hash):
        errors.append('receipt_hash_mismatch')
    if 'receipt_hash' in receipt_data and type(receipt_data['receipt_hash']) is str:
        if not hmac.compare_digest(computed_hash, receipt_data['receipt_hash']):
            errors.append('embedded_receipt_hash_mismatch')

    sig_verified = False
    if key_registry is not None:
        if rec.key_id and rec.node and rec.group and rec.signature:
            msg = digest(AUDIT_RECEIPT_SIGN_DOMAIN, canonical_bytes(rec.body_dict())).encode('ascii')
            sig_verified = key_registry.verify_bytes(rec.key_id, rec.node, rec.group, msg, rec.signature)
            if not sig_verified:
                errors.append('invalid_or_retired_signature')
        elif require_signature:
            errors.append('missing_required_signature')
    elif require_signature:
        errors.append('key_registry_required_for_signature_check')

    return {
        'ok': not errors,
        'errors': errors,
        'receipt_hash': computed_hash,
        'decision': rec.decision,
        'trust_mode': rec.trust_mode,
        'deploy_authorized': rec.deploy_authorized,
        'signature_verified': sig_verified,
        'registered_denominator': rec.registered_denominator,
        'before_bounds': list(rec.before_bounds),
        'after_bounds': list(rec.after_bounds),
    }


def verify_receipt_file(
    receipt_path: str | Path,
    *,
    expected_receipt_hash: str | None = None,
    keys_path: str | Path | None = None,
    require_signature: bool = False,
) -> dict[str, object]:
    raw = Path(receipt_path).read_bytes()
    data = parse_canonical(raw, max_bytes=1_048_576)
    reg = load_public_key_registry(keys_path) if keys_path is not None else None
    return verify_receipt_document(
        data,
        expected_receipt_hash=expected_receipt_hash,
        key_registry=reg,
        require_signature=require_signature,
    )
