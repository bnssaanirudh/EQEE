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


def run_aegis_demo(
    *,
    persist_db: str | None = None,
    fixture_seed: int | None = 20261219,
    use_csprng: bool = False,
) -> dict[str, object]:
    """Run C120 complete Phase-06 authenticated-report + exact audit + risk-ledger demo."""
    from pathlib import Path
    import tempfile
    from .aegis_audit import evaluate_audit_outcome
    from .aegis_canonical import fraction_pair
    from .aegis_challenge import ChallengeResponse, generate_challenge, verify_challenge_responses
    from .aegis_domains import DomainRegistry, DomainSpec
    from .aegis_paths import EvidencePath
    from .aegis_promotion import (
        AuditReceipt,
        evaluate_joint_risk_scenarios,
        promote_audit_to_path,
        replay_audit_receipt,
        save_audit_receipt,
        sign_audit_receipt,
        verify_audit_receipt,
    )
    from .aegis_report import AuditSpec, build_binary_score_report, sign_report, verify_report_signature
    from .aegis_risk import RiskLedger
    from .aegis_scenarios import ScenarioFamily
    from .signing import Ed25519PrivateKey, KeyRegistry

    doms = DomainRegistry((
        DomainSpec('R', 'runtime', 'gpu-primary', 'org-a'),
        DomainSpec('AUD_A', 'auditor', 'cpu-a', 'org-b'),
        DomainSpec('REF_A', 'reference_evaluator', 'ref-impl-1', 'org-b'),
        DomainSpec('RNG_A', 'rng', 'os-csprng-a', 'org-b'),
        DomainSpec('AUD_B', 'auditor', 'cpu-b', 'org-c'),
        DomainSpec('REF_B', 'reference_evaluator', 'ref-impl-2', 'org-c'),
        DomainSpec('RNG_B', 'rng', 'os-csprng-b', 'org-c'),
        DomainSpec('CMT', 'commitment', 'sha256-vec', 'org-shared', 'global_trust'),
        DomainSpec('MAN', 'manifest', 'registry-v1', 'org-shared', 'global_trust'),
    ))
    cid = digest('aegis-demo-contract', b'phase06-joint-2000')
    md = digest('aegis-demo-model', b'phase06-fixture-model')
    dd_a = digest('aegis-demo-data', b'phase06-shard-A')
    dd_b = digest('aegis-demo-data', b'phase06-shard-B')
    ed = digest('aegis-demo-eval', b'phase06-exact-binary-eval')
    pd = digest('aegis-demo-pre', b'phase06-identity')
    rep_a = build_binary_score_report(
        shard_id='A', members=tuple(f'a-{i:04d}' for i in range(1000)),
        scores=[1] * 920 + [0] * 80, contract_id=cid, model_digest=md,
        dataset_manifest_digest=dd_a, evaluator_digest=ed, preprocessing_digest=pd,
        generation=0, runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
    )
    rep_b = build_binary_score_report(
        shard_id='B', members=tuple(f'b-{i:04d}' for i in range(1000)),
        scores=[1] * 910 + [0] * 90, contract_id=cid, model_digest=md,
        dataset_manifest_digest=dd_b, evaluator_digest=ed, preprocessing_digest=pd,
        generation=0, runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
    )
    spec_a = AuditSpec(
        audit_id='auditA', contract_id=cid, report_root=rep_a.report_root,
        shard_id='A', sample_count=1000, sample_size=100, alpha=Fraction(1, 40),
        risk_horizon='phase06-fixture-horizon', evaluator_id='ref-a', evaluator_digest=ed,
        reference_domain='REF_A', auditor_domain='AUD_A', rng_domain='RNG_A',
        commitment_domain='CMT', manifest_domain='MAN', generation=0, expires_at=1000,
    )
    spec_b = AuditSpec(
        audit_id='auditB', contract_id=cid, report_root=rep_b.report_root,
        shard_id='B', sample_count=1000, sample_size=100, alpha=Fraction(1, 40),
        risk_horizon='phase06-fixture-horizon', evaluator_id='ref-b', evaluator_digest=ed,
        reference_domain='REF_B', auditor_domain='AUD_B', rng_domain='RNG_B',
        commitment_domain='CMT', manifest_domain='MAN', generation=0, expires_at=1000,
    )
    rng_source = 'os_urandom' if use_csprng else 'fixture_deterministic'
    seed_arg = None if use_csprng else (20261219 if fixture_seed is None else fixture_seed)

    temp_ctx = None
    if persist_db is not None:
        db_path = Path(persist_db)
    else:
        temp_ctx = tempfile.TemporaryDirectory()
        db_path = Path(temp_ctx.name) / 'aegis_demo_risk.db'

    try:
        signed_reports = False
        reg = None
        priv = None
        if Ed25519PrivateKey is not None:
            priv = Ed25519PrivateKey.generate()
            reg = KeyRegistry()
            reg.add('demo-k1', priv.public_key(), node='local-auditor', group='fixture-verifiers')
            rep_a = sign_report(rep_a, priv, key_id='demo-k1', node='local-auditor', group='fixture-verifiers')
            rep_b = sign_report(rep_b, priv, key_id='demo-k1', node='local-auditor', group='fixture-verifiers')
            signed_reports = verify_report_signature(rep_a, reg) and verify_report_signature(rep_b, reg)

        with RiskLedger(db_path) as ledger:
            ledger.configure_horizon('phase06-fixture-horizon', 'joint-2000', Fraction(1, 20))
            tx_a = generate_challenge(spec_a, ledger, rng_source=rng_source, fixture_seed=seed_arg, now=10)
            tx_b = generate_challenge(
                spec_b, ledger, rng_source=rng_source,
                fixture_seed=(None if use_csprng else seed_arg + 1), now=10,
            )
            bits_a, bits_b = rep_a.unpacked_bits(), rep_b.unpacked_bits()
            res_a = [ChallengeResponse(tx_a.audit_id, tx_a.transcript_digest, i, bits_a[i], bits_a[i]) for i in tx_a.indices]
            res_b = [ChallengeResponse(tx_b.audit_id, tx_b.transcript_digest, i, bits_b[i], bits_b[i]) for i in tx_b.indices]
            smp_a = verify_challenge_responses(tx_a, rep_a, res_a, now=15)
            smp_b = verify_challenge_responses(tx_b, rep_b, res_b, now=15)
            path_a, _ = promote_audit_to_path(
                spec_a, rep_a, smp_a, doms, ledger, data_lineage=dd_a,
                field_name='correct_count', runtime_failed=True,
            )
            path_b, _ = promote_audit_to_path(
                spec_b, rep_b, smp_b, doms, ledger, data_lineage=dd_b,
                field_name='correct_count', runtime_failed=True,
            )
            out_a = evaluate_audit_outcome(1000, 920, smp_a, Fraction(1, 40))
            out_b = evaluate_audit_outcome(1000, 910, smp_b, Fraction(1, 40))
            hard = {('A', 'correct_count'): Interval(0, 1000), ('B', 'correct_count'): Interval(0, 1000)}
            primary_paths = {
                'A': [EvidencePath('primaryA', 'A', 1, {'correct_count': Interval(920, 920)}, frozenset({'R'}), 'run-r', dd_a)],
                'B': [EvidencePath('primaryB', 'B', 1, {'correct_count': Interval(910, 910)}, frozenset({'R'}), 'run-r', dd_b)],
            }
            enhanced_paths = {
                'A': primary_paths['A'] + [path_a],
                'B': primary_paths['B'] + [path_b],
            }
            sum_c = Constraint('total_correct', (Term('A', 'correct_count', 1), Term('B', 'correct_count', 1)), 0)
            dec_c = Constraint('acc_ge_1600', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1)), 1600)
            fam = ScenarioFamily(frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A', 'AUD_B', 'REF_B', 'RNG_B'}), max_failures=1)
            before_sum = evaluate_joint_risk_scenarios(
                (sum_c,), primary_paths, hard, fam,
                domain_registry=doms, risk_limit=Fraction(1, 20),
                risk_ledger=ledger, risk_horizon='phase06-fixture-horizon',
            )
            after_sum = evaluate_joint_risk_scenarios(
                (sum_c,), enhanced_paths, hard, fam,
                domain_registry=doms, risk_limit=Fraction(1, 20),
                risk_ledger=ledger, risk_horizon='phase06-fixture-horizon',
            )
            after_dec = evaluate_joint_risk_scenarios(
                (dec_c,), enhanced_paths, hard, fam,
                domain_registry=doms, risk_limit=Fraction(1, 20),
                risk_ledger=ledger, risk_horizon='phase06-fixture-horizon',
            )
            by_scen = {
                ('+').join(sorted(sr.failed)) or 'none': sr.bounds_by_constraint['total_correct'].to_list()
                for sr in after_sum.robust.by_scenario
            }
            receipt = AuditReceipt(
                contract_id=cid, generation=0, risk_horizon='phase06-fixture-horizon',
                risk_limit=[1, 20], total_risk_spent=list(fraction_pair(after_sum.risk_spent)),
                unique_risk_events={k: list(fraction_pair(v)) for k, v in sorted(after_sum.unique_risk_events.items())},
                registered_denominator=2000, k_failures=1,
                before_bounds=before_sum.robust.robust['total_correct'].to_list(),
                after_bounds=after_sum.robust.robust['total_correct'].to_list(),
                by_scenario=by_scen, decision=after_dec.robust.status.value,
                evidence_basis=after_sum.evidence_basis,
                audit_refs=(
                    {'audit_id': 'auditA', 'report_root': rep_a.report_root, 'shard_id': 'A',
                     'sample_size': 100, 'observed_disagreements': out_a.observed_disagreements,
                     'upper_disagreements': out_a.upper_disagreements, 'alpha': [1, 40],
                     'interval': out_a.interval.to_list(), 'rng_source': tx_a.rng_source,
                     'is_fixture_rng': tx_a.is_fixture_rng},
                    {'audit_id': 'auditB', 'report_root': rep_b.report_root, 'shard_id': 'B',
                     'sample_size': 100, 'observed_disagreements': out_b.observed_disagreements,
                     'upper_disagreements': out_b.upper_disagreements, 'alpha': [1, 40],
                     'interval': out_b.interval.to_list(), 'rng_source': tx_b.rng_source,
                     'is_fixture_rng': tx_b.is_fixture_rng},
                ),
                trust_mode='research_fixture', deploy_authorized=False,
            )
            receipt_signed_ok = False
            if priv is not None and reg is not None:
                receipt = sign_audit_receipt(receipt, priv, key_id='demo-k1', node='local-auditor', group='fixture-verifiers')
                receipt_signed_ok = verify_audit_receipt(receipt, reg)
            replay_ok = replay_audit_receipt(
                receipt, sum_constraint=sum_c, decision_constraint=dec_c,
                primary_paths=primary_paths, hard_domains=hard, family=fam,
                domain_registry=doms,
                audit_inputs=[(spec_a, rep_a, smp_a, dd_a), (spec_b, rep_b, smp_b, dd_b)],
            )
        persisted_hash = None
        if persist_db is not None:
            persisted_hash = save_audit_receipt(db_path, receipt)
        return {
            'protocol': PROTOCOL_VERSION,
            'checkpoint': 'C120_aegis_demo',
            'contract_id': cid,
            'N': 2000,
            'threshold': 1600,
            'claimed_correct': 1830,
            'sampled_records': 200,
            'observed_disagreements': out_a.observed_disagreements + out_b.observed_disagreements,
            'risk_budget': '1/20',
            'risk_spent': f'{after_sum.risk_spent.numerator}/{after_sum.risk_spent.denominator}',
            'per_cohort_upper_disagreements': out_a.upper_disagreements,
            'audit_intervals': [out_a.interval.to_list(), out_b.interval.to_list()],
            'before_bounds': receipt.before_bounds,
            'after_bounds': receipt.after_bounds,
            'by_scenario': by_scen,
            'decision': receipt.decision,
            'evidence_basis': receipt.evidence_basis,
            'rng_source': rng_source,
            'is_fixture_rng': not use_csprng,
            'reports_signed_verified': signed_reports,
            'receipt_signed_verified': receipt_signed_ok,
            'receipt_replay_verified': replay_ok,
            'receipt_hash': receipt.receipt_hash,
            'persisted_db': str(db_path) if persist_db is not None else None,
            'persisted_hash': persisted_hash,
            'trust_mode': 'research_fixture',
            'deploy_authorized': False,
            'limitations': [
                'Synthetic 2-shard binary fixture with ephemeral local key; not a live federated workload.',
                'Bounds hold conditionally on uniform without-replacement sampling, full-vector commitment integrity, and truthful reference evaluation.',
                'deploy_authorized remains False until Phase 07 deployment enforcement is implemented.',
            ],
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='eqee.aegis_cli', description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    demo = sub.add_parser('demo', help='Run an unsigned Phase-01 mathematical demo fixture')
    demo.add_argument('--scenario', choices=('base', 'missing', 'fail'), default='base')
    sub.add_parser('cert-demo', help='Run the Phase-02 C40 10-client CERT checkpoint fixture')
    sub.add_parser('x-demo', help='Run the Phase-04 C80 EQEE-X multi-path checkpoint fixture')
    aegis = sub.add_parser('aegis-demo', help='Run the Phase-06 C120 authenticated statistical audit fixture')
    aegis.add_argument('--persist-db', default=None, help='Optional local SQLite path to store risk ledger and audit receipt')
    aegis.add_argument('--fixture-seed', type=int, default=20261219)
    aegis.add_argument('--use-csprng', action='store_true', help='Use OS CSPRNG (os_urandom) instead of deterministic fixture seed')
    insp = sub.add_parser('inspect-db', help='Inspect bounded receipt summaries in a local Aegis DB')
    insp.add_argument('--db', required=True)
    insp.add_argument('--contract-id', default=None)
    ver = sub.add_parser('verify-db', help='Verify integrity of a contract inside a local Aegis DB')
    ver.add_argument('--db', required=True)
    ver.add_argument('--contract-id', required=True)
    vrec = sub.add_parser('verify-receipt', help='Independently verify an exported AuditReceipt JSON file')
    vrec.add_argument('--receipt', required=True)
    vrec.add_argument('--keys', default=None)
    vrec.add_argument('--expected-hash', default=None)
    vrec.add_argument('--require-signature', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            output = run_demo(args.scenario)
        elif args.command == 'cert-demo':
            output = run_cert_demo()
        elif args.command == 'x-demo':
            output = run_x_demo()
        elif args.command == 'aegis-demo':
            output = run_aegis_demo(
                persist_db=args.persist_db,
                fixture_seed=args.fixture_seed,
                use_csprng=args.use_csprng,
            )
        elif args.command == 'inspect-db':
            output = _inspect_db(args.db, args.contract_id)
        elif args.command == 'verify-receipt':
            from .aegis_verifier import verify_receipt_file
            output = verify_receipt_file(
                args.receipt,
                expected_receipt_hash=args.expected_hash,
                keys_path=args.keys,
                require_signature=args.require_signature,
            )
            print(json.dumps(output, sort_keys=True, indent=2, allow_nan=False))
            return 0 if output['ok'] else 1
        else:
            output = _verify_db(args.db, args.contract_id)
    except ValueError as exc:
        print(json.dumps({'error': str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(output, sort_keys=True, indent=2, allow_nan=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
