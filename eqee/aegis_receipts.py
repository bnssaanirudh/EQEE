"""EQEE-X Aegis canonical signed receipts, independent replay, and legacy bridge (C49-C52).

Validates predecessor hash chain, separate Ed25519 signing domain, independent
arithmetic replay against verified frontiers, current-head/expiry status vs
historical records, and a safe read-only adapter from existing DurableRound.
"""
from dataclasses import dataclass
from typing import Mapping, Sequence

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex, parse_canonical
from .aegis_contract import EvaluationContractV1
from .aegis_frontier import Frontier
from .aegis_reserve import FailureUnit, robust_evaluate
from .aegis_types import DecisionStatus, Interval, intersect
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

RECEIPT_HASH_DOMAIN = 'eqee-aegis/1:receipt-hash'
RECEIPT_SIGN_DOMAIN = 'eqee-aegis/1:receipt-sign'


@dataclass(frozen=True)
class AegisReceipt:
    contract_id: str
    generation: int
    parent_hash: str | None
    model_digest: str
    dataset_manifest_digest: str
    evaluator_digest: str
    baseline_digest: str
    preprocessing_digest: str
    registered_denominator: int
    k_reserve: int
    root_refs: dict[str, dict[str, object]]
    nominal_bounds: dict[str, list[int]]
    robust_bounds: dict[str, list[int]]
    nominal_status: str
    robust_status: str
    issued_at: int
    expires_at: int
    trust_mode: str = 'research_fixture'
    deploy_authorized: bool = False
    key_id: str = ''
    node: str = ''
    group: str = ''
    signature: str = ''

    def __post_init__(self) -> None:
        for nm in ('contract_id', 'model_digest', 'dataset_manifest_digest', 'evaluator_digest', 'baseline_digest', 'preprocessing_digest'):
            if not is_sha256_hex(getattr(self, nm)):
                raise ValueError(f'invalid {nm}')
        if self.parent_hash is not None and not is_sha256_hex(self.parent_hash):
            raise ValueError('invalid parent_hash')
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('invalid generation')
        if type(self.registered_denominator) is not int or self.registered_denominator <= 0:
            raise ValueError('invalid registered_denominator')
        if type(self.k_reserve) is not int or self.k_reserve < 0:
            raise ValueError('invalid k_reserve')
        if type(self.issued_at) is not int or type(self.expires_at) is not int or self.issued_at >= self.expires_at:
            raise ValueError('invalid receipt validity window')
        if self.nominal_status not in ('PASS', 'FAIL', 'ABSTAIN') or self.robust_status not in ('PASS', 'FAIL', 'ABSTAIN'):
            raise ValueError('invalid receipt status')
        if self.trust_mode not in ('research_fixture', 'authenticated'):
            raise ValueError('invalid trust_mode')
        # Phase 03 has no live release controller token; fixtures never authorize deployment.
        if self.trust_mode != 'authenticated' and self.deploy_authorized is not False:
            raise ValueError('research_fixture receipt cannot set deploy_authorized=True')

    def body_dict(self) -> dict[str, object]:
        return {
            'baseline_digest': self.baseline_digest,
            'contract_id': self.contract_id,
            'dataset_manifest_digest': self.dataset_manifest_digest,
            'deploy_authorized': self.deploy_authorized,
            'evaluator_digest': self.evaluator_digest,
            'expires_at': self.expires_at,
            'generation': self.generation,
            'issued_at': self.issued_at,
            'k_reserve': self.k_reserve,
            'model_digest': self.model_digest,
            'nominal_bounds': self.nominal_bounds,
            'nominal_status': self.nominal_status,
            'parent_hash': self.parent_hash,
            'preprocessing_digest': self.preprocessing_digest,
            'registered_denominator': self.registered_denominator,
            'robust_bounds': self.robust_bounds,
            'robust_status': self.robust_status,
            'root_refs': self.root_refs,
            'trust_mode': self.trust_mode,
        }

    def to_dict(self) -> dict[str, object]:
        data = self.body_dict()
        data.update({
            'group': self.group,
            'key_id': self.key_id,
            'node': self.node,
            'signature': self.signature,
        })
        return data

    def canonical_payload(self) -> bytes:
        return canonical_bytes(self.to_dict())

    @property
    def receipt_hash(self) -> str:
        return digest(RECEIPT_HASH_DOMAIN, canonical_bytes(self.body_dict()))

    @classmethod
    def from_bytes(cls, payload: bytes) -> 'AegisReceipt':
        obj = parse_canonical(payload)
        if type(obj) is not dict:
            raise ValueError('receipt must be an object')
        return cls(**obj)


def sign_receipt(
    receipt: AegisReceipt, private_key, *, key_id: str, node: str, group: str
) -> AegisReceipt:
    _require_backend()
    if type(receipt) is not AegisReceipt:
        raise ValueError('AegisReceipt required')
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError('Ed25519PrivateKey required')
    msg = digest(RECEIPT_SIGN_DOMAIN, canonical_bytes(receipt.body_dict())).encode('ascii')
    sig = private_key.sign(msg).hex()
    return AegisReceipt(
        **{**receipt.body_dict(), 'key_id': key_id, 'node': node, 'group': group, 'signature': sig}
    )


def verify_receipt(
    receipt: AegisReceipt,
    key_registry: KeyRegistry,
    *,
    expected_contract_id: str | None = None,
    expected_parent_hash: str | None = None,
    expected_generation: int | None = None,
) -> bool:
    if type(receipt) is not AegisReceipt or not isinstance(key_registry, KeyRegistry):
        return False
    if expected_contract_id is not None and receipt.contract_id != expected_contract_id:
        return False
    if expected_parent_hash is not None and receipt.parent_hash != expected_parent_hash:
        return False
    if expected_generation is not None and receipt.generation != expected_generation:
        return False
    if not (receipt.key_id and receipt.node and receipt.group and receipt.signature):
        return False
    msg = digest(RECEIPT_SIGN_DOMAIN, canonical_bytes(receipt.body_dict())).encode('ascii')
    return key_registry.verify_bytes(receipt.key_id, receipt.node, receipt.group, msg, receipt.signature)


def build_receipt_from_frontiers(
    contract: EvaluationContractV1,
    frontiers_by_shard: Mapping[str, Frontier],
    units: Sequence[FailureUnit],
    field_names: Sequence[str],
    *,
    generation: int,
    parent_hash: str | None,
    k_reserve: int,
    issued_at: int,
    expires_at: int,
    root_versions: Mapping[str, int] | None = None,
    quarantined: Sequence[str] = (),
    trust_mode: str = 'research_fixture',
) -> AegisReceipt:
    qset = set(quarantined)
    hard_domains = {(s.shard_id, f.name): f.domain for s in contract.shards for f in s.fields}
    cells = dict(hard_domains)
    root_refs: dict[str, dict[str, object]] = {}
    for shard in contract.shards:
        sid = shard.shard_id
        if sid in frontiers_by_shard:
            fr = frontiers_by_shard[sid]
            ver = 1 if root_versions is None else root_versions[sid]
            is_q = sid in qset
            if not is_q:
                for nm, iv in zip(field_names, fr.intervals):
                    cells[(sid, nm)] = intersect(iv, hard_domains[(sid, nm)])
            root_refs[sid] = {
                'opened_planes': fr.opened_planes,
                'quarantined': is_q,
                'root': fr.root,
                'version': ver,
            }
    res = robust_evaluate(contract.constraints, cells, hard_domains, units, k=k_reserve, limits=contract.limits)
    return AegisReceipt(
        contract_id=contract.contract_id,
        generation=generation,
        parent_hash=parent_hash,
        model_digest=contract.model_digest,
        dataset_manifest_digest=contract.dataset_manifest_digest,
        evaluator_digest=contract.evaluator_digest,
        baseline_digest=contract.baseline_digest,
        preprocessing_digest=contract.preprocessing_digest,
        registered_denominator=contract.total_support,
        k_reserve=k_reserve,
        root_refs=root_refs,
        nominal_bounds={k: v.to_list() for k, v in res.nominal_bounds.items()},
        robust_bounds={k: v.to_list() for k, v in res.robust_bounds.items()},
        nominal_status=res.nominal_status.value,
        robust_status=res.robust_status.value,
        issued_at=issued_at,
        expires_at=expires_at,
        trust_mode=trust_mode,
        deploy_authorized=False,
    )


def replay_receipt_arithmetic(
    receipt: AegisReceipt,
    contract: EvaluationContractV1,
    frontiers_by_shard: Mapping[str, Frontier],
    units: Sequence[FailureUnit],
    field_names: Sequence[str],
) -> bool:
    """Independently recompute bounds/statuses and reject any forged receipt values."""
    if receipt.contract_id != contract.contract_id:
        return False
    if receipt.registered_denominator != contract.total_support:
        return False
    for sid, ref in receipt.root_refs.items():
        if sid not in frontiers_by_shard:
            return False
        fr = frontiers_by_shard[sid]
        if fr.root != ref['root'] or fr.opened_planes != ref['opened_planes']:
            return False
    quarantined = [sid for sid, ref in receipt.root_refs.items() if ref.get('quarantined')]
    recomputed = build_receipt_from_frontiers(
        contract,
        frontiers_by_shard,
        units,
        field_names,
        generation=receipt.generation,
        parent_hash=receipt.parent_hash,
        k_reserve=receipt.k_reserve,
        issued_at=receipt.issued_at,
        expires_at=receipt.expires_at,
        root_versions={sid: ref['version'] for sid, ref in receipt.root_refs.items()},
        quarantined=quarantined,
        trust_mode=receipt.trust_mode,
    )
    return (
        recomputed.nominal_bounds == receipt.nominal_bounds
        and recomputed.robust_bounds == receipt.robust_bounds
        and recomputed.nominal_status == receipt.nominal_status
        and recomputed.robust_status == receipt.robust_status
    )


def receipt_validity(
    receipt: AegisReceipt,
    *,
    current_head_hash: str | None,
    current_generation: int,
    now: int,
) -> str:
    """Distinguish current-head valid receipts from superseded or expired history."""
    if type(now) is not int:
        raise ValueError('now must be strict int')
    if now >= receipt.expires_at:
        return 'EXPIRED'
    if receipt.receipt_hash != current_head_hash or receipt.generation != current_generation:
        return 'HISTORICAL_SUPERSEDED'
    return 'CURRENT_VALID'


def adapt_from_durable_round(
    durable_round,
    *,
    contract: EvaluationContractV1,
    now: int,
) -> dict[str, object]:
    """Read-only bridge from legacy DurableRound into Aegis registered summary.

    Never modifies RoundStore tables, never double-spends, and never upgrades
    legacy research runs to deployment authorization.
    """
    evidence, info = durable_round.evaluate_current(now=float(now))
    spent = durable_round.store.snapshot(durable_round.contract.contract_hash)['spent']
    return {
        'aegis_contract_id': contract.contract_id,
        'legacy_contract_hash': durable_round.contract.contract_hash,
        'registered_denominator': contract.total_support,
        'admitted_support': evidence.admitted_support,
        'quarantined_nodes': list(info['quarantined']),
        'legacy_spent_bytes': spent,
        'legacy_decision': evidence.decision,
        'trust_mode': 'research_fixture',
        'deploy_authorized': False,
    }
