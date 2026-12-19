"""Opt-in local CLI for EQEE-X Aegis Phase 01 (unsigned research fixtures only).

Does not alter eqee.cli or grant deployment authorization. Every demo output
explicitly sets trust_mode="research_fixture" and deploy_authorized=False.
"""
import argparse
from fractions import Fraction
import json
import sys

from .aegis_canonical import canonical_bytes, digest
from .aegis_commitment import BlockDescriptor, commit_block
from .aegis_constraints import (
    Constraint,
    Term,
    cells_with_missing,
    classify,
    compile_accuracy_constraint,
    constraint_bounds,
)
from .aegis_contract import EvaluationContractV1, FieldSpec, ShardSpec
from .aegis_controller import CertController
from .aegis_frames import (
    FRAME_PAYLOAD_DOMAIN,
    PROTOCOL_VERSION,
    FrameHeader,
    UnsignedFixtureEnvelope,
    decode_frame,
    encode_frame,
)
from .aegis_reserve import FailureUnit
from .aegis_store import AegisStore
from .aegis_types import DecisionStatus, Interval


def _build_demo_contract():
    s_obs = ShardSpec(
        'OBS',
        tuple(f'm-{i:04d}' for i in range(900)),
        (FieldSpec('correct_count', Interval(0, 900), Fraction(1), True),),
    )
    s_tail = ShardSpec(
        'TAIL',
        tuple(f'm-{i:04d}' for i in range(900, 1000)),
        (FieldSpec('correct_count', Interval(0, 100), Fraction(1), True),),
    )
    shards = (s_obs, s_tail)
    acc = compile_accuracy_constraint('acc_ge_4_5', shards, Fraction(4, 5))
    return EvaluationContractV1(
        tenant_id='local-demo',
        round_id='aegis-phase01-demo',
        generation=0,
        baseline_digest=digest('demo-baseline', b'phase01-baseline'),
        model_digest=digest('demo-model', b'phase01-unsigned-fixture-model'),
        dataset_manifest_digest=digest('demo-dataset', b'phase01-synthetic-1000'),
        evaluator_digest=digest('demo-evaluator', b'phase01-exact-int-evaluator'),
        preprocessing_digest=digest('demo-preproc', b'phase01-identity'),
        shards=shards,
        expected_members=s_obs.members + s_tail.members,
        constraints=(acc,),
        failure_policy='none',
        risk_horizon='phase01-fixture',
        risk_budget=Fraction(0),
        issued_at=1,
        expires_at=1000,
        trust_mode='research_fixture',
    )


def run_demo(scenario: str) -> dict[str, object]:
    contract = _build_demo_contract()
    if scenario == 'base':
        admitted = {
            ('OBS', 'correct_count'): Interval(730, 730),
            ('TAIL', 'correct_count'): Interval(80, 80),
        }
        admitted_support = 1000
    elif scenario == 'missing':
        admitted = {('OBS', 'correct_count'): Interval(790, 790)}
        admitted_support = 900
    elif scenario == 'fail':
        admitted = {
            ('OBS', 'correct_count'): Interval(719, 719),
            ('TAIL', 'correct_count'): Interval(80, 80),
        }
        admitted_support = 1000
    else:
        raise ValueError(f'unknown scenario: {scenario}')

    complete_cells = cells_with_missing(contract, admitted)
    bounds_by_id = {c.constraint_id: constraint_bounds(c, complete_cells) for c in contract.constraints}
    total_correct = constraint_bounds(
        Constraint(
            'total_correct',
            (Term('OBS', 'correct_count', 1), Term('TAIL', 'correct_count', 1)),
            0,
        ),
        complete_cells,
    )
    decision = classify(bounds_by_id)

    payload = canonical_bytes({
        'admitted_support': admitted_support,
        'bounds': {k: v.to_list() for k, v in bounds_by_id.items()},
        'decision': decision.value,
        'scenario': scenario,
    })
    header = FrameHeader(
        protocol=PROTOCOL_VERSION,
        kind='RECEIPT',
        contract_id=contract.contract_id,
        source_id='local-coordinator',
        source_version=0,
        challenge='phase01-demo',
        request_id=f'demo-{scenario}',
        sequence=1,
        generation=contract.generation,
    )
    wire = encode_frame(header, payload, contract.limits)
    decoded_header, decoded_payload = decode_frame(wire, contract.limits)
    assert decoded_header == header and decoded_payload == payload
    envelope = UnsignedFixtureEnvelope(
        header=header,
        payload=payload,
        payload_digest=digest(FRAME_PAYLOAD_DOMAIN, payload),
    )

    return {
        'protocol': PROTOCOL_VERSION,
        'scenario': scenario,
        'contract_id': contract.contract_id,
        'registered_denominator': contract.total_support,
        'admitted_support': admitted_support,
        'missing_support': contract.total_support - admitted_support,
        'threshold_rational': [4, 5],
        'total_correct_interval': total_correct.to_list(),
        'constraint_bounds': {k: v.to_list() for k, v in bounds_by_id.items()},
        'decision': decision.value,
        'frame_bytes': len(wire),
        'payload_digest': envelope.payload_digest,
        'trust_mode': envelope.trust_mode,
        'deploy_authorized': envelope.deploy_authorized,
        'limitations': [
            'Unsigned research fixture only; no Ed25519 trust or cryptographic proof of computation.',
            'Does not authorize deployment, claim TRL 4, or replace real Flower workloads.',
            'No progressive bit-plane commitments, failure-domain scenarios, or audit ledger in Phase 01.',
        ],
    }


def run_cert_demo() -> dict[str, object]:
    """Run C40 10-client CERT checkpoint verifying all 10 single revocations."""
    shards = tuple(
        ShardSpec(
            f'S{i}',
            tuple(f'm-{i}-{j:02d}' for j in range(100)),
            (FieldSpec('correct_count', Interval(0, 100), Fraction(1), True),),
        )
        for i in range(10)
    )
    acc = compile_accuracy_constraint('acc_ge_4_5', shards, Fraction(4, 5))
    contract = EvaluationContractV1(
        tenant_id='local-cert-demo',
        round_id='aegis-phase02-cert-10',
        generation=0,
        baseline_digest=digest('cert-baseline', b'phase02-baseline'),
        model_digest=digest('cert-model', b'phase02-toy-10-client'),
        dataset_manifest_digest=digest('cert-dataset', b'phase02-synthetic-1000'),
        evaluator_digest=digest('cert-evaluator', b'phase02-exact-int'),
        preprocessing_digest=digest('cert-preproc', b'phase02-identity'),
        shards=shards,
        expected_members=tuple(m for s in shards for m in s.members),
        constraints=(acc,),
        failure_policy='single_unit',
        risk_horizon='phase02-fixture',
        risk_budget=Fraction(0),
        issued_at=1,
        expires_at=1000,
        trust_mode='research_fixture',
    )
    units = tuple(FailureUnit(f'u{i}', (f'S{i}',)) for i in range(10))
    comms = {}
    for i in range(10):
        desc = BlockDescriptor(width=7, offset=0, scale=Fraction(1), count=1, context=f'cert10:S{i}:v1')
        comms[f'S{i}'] = commit_block(desc, (92,), lambda p, idx=i: bytes([idx + 1, p + 1]) + b'\x33' * 14)
    ctrl = CertController(contract, units, k=1, field_names=('correct_count',))
    for sid, comm in comms.items():
        ctrl.register_root(sid, version=1, descriptor=comm.descriptor, root=comm.root)
    openings = 0
    total_estimated_bytes = 0
    while True:
        ev = ctrl.evaluate()
        if ev.robust_status != DecisionStatus.ABSTAIN:
            break
        act = ctrl.plan_next(byte_budget=1_000_000, cpu_budget=60.0, seconds_left=60.0, iterations_left=100)
        if act is None:
            break
        sid = act.shard_id
        plane = ctrl.registry.frontier(sid).opened_planes
        ctrl.apply_opening(sid, expected_version=1, chunks=(comms[sid].chunks[plane],))
        openings += 1
        total_estimated_bytes += act.estimated_cost
    final_ev = ctrl.evaluate()
    # Independently check all 10 allowed single revocations using hard domains.
    base_cells = ctrl.cells()
    passed = 0
    for rev_i in range(10):
        rev_cells = dict(base_cells)
        rev_cells[(f'S{rev_i}', 'correct_count')] = Interval(0, 100)
        rev_bounds = {c.constraint_id: constraint_bounds(c, rev_cells) for c in contract.constraints}
        if classify(rev_bounds) == DecisionStatus.PASS:
            passed += 1
    return {
        'protocol': PROTOCOL_VERSION,
        'checkpoint': 'C40_cert_demo',
        'contract_id': contract.contract_id,
        'clients': 10,
        'registered_denominator': contract.total_support,
        'k': 1,
        'openings_performed': openings,
        'total_estimated_bytes': total_estimated_bytes,
        'nominal_bounds': {k: v.to_list() for k, v in final_ev.nominal_bounds.items()},
        'robust_bounds': {k: v.to_list() for k, v in final_ev.robust_bounds.items()},
        'robust_status': final_ev.robust_status.value,
        'single_revocations_verified': 10,
        'single_revocations_passed': passed,
        'trust_mode': final_ev.trust_mode,
        'deploy_authorized': final_ev.deploy_authorized,
        'limitations': [
            'Constructed 10-client toy fixture; no real model evaluation or network RPC.',
            'Unsigned research fixture only; deploy_authorized is always False.',
            'Single-unit withdrawal reserve assumes independent failure units declared by policy.',
        ],
    }


def _inspect_db(db_path: str, contract_id: str | None) -> dict[str, object]:
    from pathlib import Path
    from .aegis_store import read_receipts_ro
    target = Path(db_path).resolve()
    if not target.is_file():
        raise ValueError('aegis database file does not exist')
    receipts = read_receipts_ro(target, contract_id=contract_id, limit=20)
    return {
        'receipts': receipts,
        'count': len(receipts),
        'read_only': True,
        'note': 'Read-bounded summary; secrets and raw keys are excluded.',
    }


def _verify_db(db_path: str, contract_id: str) -> dict[str, object]:
    from pathlib import Path
    target = Path(db_path).resolve()
    if not target.is_file():
        raise ValueError('aegis database file does not exist')
    with AegisStore(target) as store:
        return store.verify_integrity(contract_id)


def run_x_demo() -> dict[str, object]:
    """Run C80 EQEE-X checkpoint demo: unique N=300, [185,291] after independent A/W path."""
    from .aegis_domains import DomainRegistry, DomainSpec
    from .aegis_paths import EvidencePath
    from .aegis_scenarios import ScenarioFamily, critical_deficit_map, evaluate_scenarios

    DomainRegistry((
        DomainSpec('R', 'runtime', 'gpu-a', 'org-1'),
        DomainSpec('Q', 'runtime', 'gpu-b', 'org-2'),
        DomainSpec('W', 'runtime', 'cpu-c', 'org-3'),
    ))
    lin = {s: digest('x-lineage', s.encode()) for s in ('A', 'B', 'C')}
    hard = {(s, 'correct_count'): Interval(0, 100) for s in ('A', 'B', 'C')}
    paths_before = {
        'A': [EvidencePath('pA', 'A', 1, {'correct_count': Interval(92, 94)}, frozenset({'R'}), 'run-r', lin['A'])],
        'B': [EvidencePath('pB', 'B', 1, {'correct_count': Interval(93, 95)}, frozenset({'R'}), 'run-r', lin['B'])],
        'C': [EvidencePath('pC', 'C', 1, {'correct_count': Interval(94, 96)}, frozenset({'Q'}), 'run-q', lin['C'])],
    }
    paths_after = {
        'A': paths_before['A'] + [EvidencePath('pAW', 'A', 1, {'correct_count': Interval(91, 95)}, frozenset({'W'}), 'run-w', lin['A'])],
        'B': paths_before['B'],
        'C': paths_before['C'],
    }
    sum_c = (Constraint('total_correct', (Term('A', 'correct_count', 1), Term('B', 'correct_count', 1), Term('C', 'correct_count', 1)), 0),)
    acc_c = (Constraint('acc_ge_180', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1), Term('C', 'correct_count', -1)), 180),)
    fam = ScenarioFamily(frozenset({'R', 'Q', 'W'}), max_failures=1)
    before_sum = evaluate_scenarios(sum_c, paths_before, hard, fam)
    before_acc = evaluate_scenarios(acc_c, paths_before, hard, fam)
    after_sum = evaluate_scenarios(sum_c, paths_after, hard, fam)
    after_acc = evaluate_scenarios(acc_c, paths_after, hard, fam)
    return {
        'protocol': PROTOCOL_VERSION,
        'checkpoint': 'C80_x_demo',
        'registered_unique_N': 300,
        'threshold': 180,
        'failure_policy': 'k=1 among {R,Q,W}',
        'before_robust_counts': before_sum.robust['total_correct'].to_list(),
        'before_status': before_acc.status.value,
        'before_critical_deficits': {','.join(k): v for k, v in critical_deficit_map(before_acc, paths_before).items()},
        'after_robust_counts': after_sum.robust['total_correct'].to_list(),
        'after_status': after_acc.status.value,
        'trust_mode': 'research_fixture',
        'deploy_authorized': False,
        'limitations': [
            'Constructed 3-shard illustration; alternate A/W path does not inflate N beyond 300.',
            'Unsigned research fixture only; deploy_authorized is always False.',
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='eqee.aegis_cli', description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    demo = sub.add_parser('demo', help='Run an unsigned Phase-01 mathematical demo fixture')
    demo.add_argument('--scenario', choices=('base', 'missing', 'fail'), default='base')
    sub.add_parser('cert-demo', help='Run the Phase-02 C40 10-client CERT checkpoint fixture')
    sub.add_parser('x-demo', help='Run the Phase-04 C80 EQEE-X multi-path checkpoint fixture')
    insp = sub.add_parser('inspect-db', help='Inspect bounded receipt summaries in a local Aegis DB')
    insp.add_argument('--db', required=True)
    insp.add_argument('--contract-id', default=None)
    ver = sub.add_parser('verify-db', help='Verify integrity of a contract inside a local Aegis DB')
    ver.add_argument('--db', required=True)
    ver.add_argument('--contract-id', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            output = run_demo(args.scenario)
        elif args.command == 'cert-demo':
            output = run_cert_demo()
        elif args.command == 'x-demo':
            output = run_x_demo()
        elif args.command == 'inspect-db':
            output = _inspect_db(args.db, args.contract_id)
        else:
            output = _verify_db(args.db, args.contract_id)
    except ValueError as exc:
        print(json.dumps({'error': str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(output, sort_keys=True, indent=2, allow_nan=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
