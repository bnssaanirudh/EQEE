"""Reproducible Phase-06 (C101-C120) experimental suite (12 experiments).

Runs actual EQEE-X Aegis modules (no mocked formulas or fabricated metrics),
retains negative findings, and writes raw JSON, environment metadata, and
SHA-256 checksums under runs/aegis-phase06/.
"""
import argparse
from fractions import Fraction
import hashlib
import importlib.metadata as importlib_meta
import json
from math import comb, log, sqrt
from pathlib import Path
import platform
import random
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eqee.aegis_audit import audit_interval, evaluate_audit_outcome, upper_disagreements
from eqee.aegis_canonical import canonical_bytes, digest
from eqee.aegis_challenge import ChallengeResponse, generate_challenge, verify_challenge_responses
from eqee.aegis_cli import run_aegis_demo, run_cert_demo, run_x_demo
from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_domains import DomainRegistry, DomainSpec
from eqee.aegis_frames import FrameHeader, PROTOCOL_VERSION, SignedEnvelope, encode_frame, sign_envelope
from eqee.aegis_paths import EvidencePath
from eqee.aegis_promotion import (
    AuditReceipt,
    PlannerAction,
    evaluate_joint_risk_scenarios,
    unified_plan_action,
)
from eqee.aegis_report import AuditSpec, build_binary_score_report, sign_report
from eqee.aegis_risk import RiskLedger
from eqee.aegis_scenarios import ScenarioFamily
from eqee.aegis_types import DecisionStatus, Interval, Limits
from eqee.signing import Ed25519PrivateKey, KeyRegistry


def _decision_for_interval(iv: Interval, threshold: int) -> str:
    if iv.lo >= threshold:
        return 'PASS'
    if iv.hi < threshold:
        return 'FAIL'
    return 'ABSTAIN'


def exp01_sample_size_sensitivity(cfg: dict) -> dict:
    n = cfg['population_n']
    r = cfg['claimed_correct_a']
    thr = cfg['single_shard_threshold']
    alpha = Fraction(*cfg['default_alpha'])
    rows = []
    for m in cfg['sample_size_sweep']:
        t0 = time.perf_counter()
        sample = [(i, 1 if i < r else 0, 1 if i < r else 0) for i in range(m)]
        out = evaluate_audit_outcome(n, r, sample, alpha)
        ms = (time.perf_counter() - t0) * 1000.0
        rows.append({
            'm': m,
            'sample_fraction': round(m / n, 4),
            'U': out.upper_disagreements,
            'interval': out.interval.to_list(),
            'width': out.interval.hi - out.interval.lo,
            'decision_vs_800': _decision_for_interval(out.interval, thr),
            'elapsed_ms': round(ms, 4),
        })
    return {'N': n, 'R': r, 'x': 0, 'alpha': f'{alpha.numerator}/{alpha.denominator}', 'rows': rows}


def exp02_confidence_tightness(cfg: dict) -> dict:
    n = cfg['population_n']
    m = 100
    rows = []
    for x in (0, 1, 2, 5):
        for a_num, a_den in cfg['alpha_sweep']:
            alpha = Fraction(a_num, a_den)
            u = upper_disagreements(n, m, x, alpha)
            # Analytical Hoeffding comparison for finite-sample proportion (with replacement upper reference).
            hoeff_eps = sqrt(log(float(a_den) / float(a_num)) / (2.0 * m))
            hoeff_d = min(n, round(n * (x / m + hoeff_eps)))
            rows.append({
                'x': x,
                'alpha': f'{a_num}/{a_den}',
                'exact_hypergeom_U': u,
                'hoeffding_approx_D': hoeff_d,
                'exact_tighter_by': hoeff_d - u,
                'exact_fraction_of_N': round(u / n, 4),
            })
    return {
        'N': n, 'm': m, 'rows': rows,
        'note': 'Negative finding: for m=100, N=1000, alpha=1/100 even x=0 yields U=42 (4.2% of N).',
    }


def exp03_discrepancy_rates(cfg: dict) -> dict:
    n = cfg['population_n']
    r = cfg['claimed_correct_a']
    m = 100
    thr = cfg['single_shard_threshold']
    alpha = Fraction(*cfg['default_alpha'])
    adverse_rows = []
    favorable_rows = []
    for x in cfg['discrepancy_sweep']:
        # Adverse: reported 1, reference 0 (overstated score).
        adv = [(i, 1, 0) for i in range(x)] + [(i, 1, 1) for i in range(x, m)]
        out_a = evaluate_audit_outcome(n, r, adv, alpha)
        adverse_rows.append({
            'x': x, 'direction': 'adverse_r1_t0', 'U': out_a.upper_disagreements,
            'corrected_point': out_a.corrected_point,
            'interval': out_a.interval.to_list(),
            'decision_vs_800': _decision_for_interval(out_a.interval, thr),
        })
        # Favorable: reported 0, reference 1 (understated score, up to 80 zeros available).
        fav = [(i, 0, 1) for i in range(x)] + [(i, 1, 1) for i in range(x, m)]
        out_f = evaluate_audit_outcome(n, r, fav, alpha)
        favorable_rows.append({
            'x': x, 'direction': 'favorable_r0_t1', 'U': out_f.upper_disagreements,
            'corrected_point': out_f.corrected_point,
            'interval': out_f.interval.to_list(),
            'decision_vs_800': _decision_for_interval(out_f.interval, thr),
        })
    return {'N': n, 'R': r, 'm': m, 'alpha': f'{alpha.numerator}/{alpha.denominator}',
            'adverse': adverse_rows, 'favorable': favorable_rows}


def exp04_correlated_failures(cfg: dict) -> dict:
    dd_a = digest('exp04', b'A')
    dd_b = digest('exp04', b'B')
    hard = {('A', 'correct_count'): Interval(0, 1000), ('B', 'correct_count'): Interval(0, 1000)}
    sum_c = (Constraint('total', (Term('A', 'correct_count', 1), Term('B', 'correct_count', 1)), 0),)
    dec_c = (Constraint('ge_1600', (Term('A', 'correct_count', -1), Term('B', 'correct_count', -1)), 1600),)
    doms = DomainRegistry((
        DomainSpec('R', 'runtime', 'gpu-main', 'org-a'),
        DomainSpec('AUD_A', 'auditor', 'cpu-a', 'org-b'),
        DomainSpec('REF_A', 'reference_evaluator', 'ref-a', 'org-b'),
        DomainSpec('RNG_A', 'rng', 'csprng-a', 'org-b'),
        DomainSpec('AUD_B', 'auditor', 'cpu-b', 'org-c'),
        DomainSpec('REF_B', 'reference_evaluator', 'ref-b', 'org-c'),
        DomainSpec('RNG_B', 'rng', 'csprng-b', 'org-c'),
        DomainSpec('CMT', 'commitment', 'sha256', 'shared', 'global_trust'),
        DomainSpec('MAN', 'manifest', 'reg', 'shared', 'global_trust'),
    ))
    indep_paths = {
        'A': [
            EvidencePath('pA', 'A', 1, {'correct_count': Interval(920, 920)}, frozenset({'R'}), 'run-r', dd_a),
            EvidencePath('aA', 'A', 1, {'correct_count': Interval(886, 954)}, frozenset({'AUD_A', 'REF_A', 'RNG_A', 'CMT', 'MAN'}), 'aud-a', dd_a,
                         evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='aA'),
        ],
        'B': [
            EvidencePath('pB', 'B', 1, {'correct_count': Interval(910, 910)}, frozenset({'R'}), 'run-r', dd_b),
            EvidencePath('aB', 'B', 1, {'correct_count': Interval(876, 944)}, frozenset({'AUD_B', 'REF_B', 'RNG_B', 'CMT', 'MAN'}), 'aud-b', dd_b,
                         evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='aB'),
        ],
    }
    # Correlated infrastructure: audits share domain 'R' with primary runtime!
    corr_paths = {
        'A': [
            EvidencePath('pA', 'A', 1, {'correct_count': Interval(920, 920)}, frozenset({'R'}), 'run-r', dd_a),
            EvidencePath('aA', 'A', 1, {'correct_count': Interval(886, 954)}, frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A', 'CMT', 'MAN'}), 'aud-a', dd_a,
                         evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='aA'),
        ],
        'B': [
            EvidencePath('pB', 'B', 1, {'correct_count': Interval(910, 910)}, frozenset({'R'}), 'run-r', dd_b),
            EvidencePath('aB', 'B', 1, {'correct_count': Interval(876, 944)}, frozenset({'R', 'AUD_B', 'REF_B', 'RNG_B', 'CMT', 'MAN'}), 'aud-b', dd_b,
                         evidence_kind='statistical', alpha_allocation=Fraction(1, 40), risk_event_id='aB'),
        ],
    }
    revocable = frozenset({'R', 'AUD_A', 'REF_A', 'RNG_A', 'AUD_B', 'REF_B', 'RNG_B'})
    results = {}
    for label, paths, k in (
        ('independent_k1', indep_paths, 1),
        ('shared_runtime_R_k1', corr_paths, 1),
        ('independent_k2', indep_paths, 2),
    ):
        fam = ScenarioFamily(revocable, max_failures=k)
        rs = evaluate_joint_risk_scenarios(sum_c, paths, hard, fam, domain_registry=doms, risk_limit=Fraction(1, 20))
        rd = evaluate_joint_risk_scenarios(dec_c, paths, hard, fam, domain_registry=doms, risk_limit=Fraction(1, 20))
        results[label] = {
            'k': k,
            'scenario_count': fam.cardinality(),
            'robust_bounds': rs.robust.robust['total'].to_list(),
            'decision': rd.robust.status.value,
            'risk_spent': f'{rs.risk_spent.numerator}/{rs.risk_spent.denominator}',
        }
    return results


def exp05_adaptive_selection_bias(cfg: dict, work_dir: Path) -> dict:
    n = cfg['adaptive_n']
    m = cfg['adaptive_m']
    true_d = cfg['adaptive_true_d']
    alpha = Fraction(*cfg['adaptive_alpha'])
    trials = cfg['adaptive_trials']
    rng = random.Random(cfg['seed'])
    # Ground truth: first true_d items disagree.
    r_vec = [1] * n
    t_vec = [0] * true_d + [1] * (n - true_d)
    u_if_zero = upper_disagreements(n, m, 0, alpha)

    # Naive unbudgeted retry shopping (up to 20 retries per episode): stops when U(x) < true_D.
    max_retries = 20
    shop_episodes = 50
    shop_false_accepts = 0
    for _ in range(shop_episodes):
        for _retry in range(max_retries):
            idxs = rng.sample(range(n), m)
            x = sum(r_vec[i] != t_vec[i] for i in idxs)
            if upper_disagreements(n, m, x, alpha) < true_d:
                shop_false_accepts += 1
                break

    # Single-shot empirical rate across `trials` draws.
    single_bad = 0
    for _ in range(trials):
        idxs = rng.sample(range(n), m)
        x = sum(r_vec[i] != t_vec[i] for i in idxs)
        if upper_disagreements(n, m, x, alpha) < true_d:
            single_bad += 1

    # RiskLedger enforcement blocks second attempt after discarding first.
    db = work_dir / f'exp05-{uuid.uuid4().hex}.db'
    cid = digest('exp05', b'contract')
    blocked = 0
    with RiskLedger(db) as ledger:
        ledger.configure_horizon('h-exp05', 'scope-exp05', alpha)
        ledger.reserve('try-1', risk_horizon='h-exp05', contract_id=cid, generation=0,
                       alpha=alpha, sample_size=m, context_digest=digest('e5', b'1'), expires_at=100)
        ledger.mark_discarded('try-1', reason='unfavorable_sample_seen')
        for r_idx in range(2, 2 + max_retries - 1):
            try:
                ledger.reserve(f'try-{r_idx}', risk_horizon='h-exp05', contract_id=cid, generation=r_idx,
                               alpha=alpha, sample_size=m, context_digest=digest('e5', str(r_idx).encode()), expires_at=100)
            except ValueError:
                blocked += 1
    db.unlink(missing_ok=True)
    for suf in ('-wal', '-shm'):
        Path(str(db) + suf).unlink(missing_ok=True)

    exact_single_prob = float(sum(
        Fraction(comb(true_d, x) * comb(n - true_d, m - x), comb(n, m))
        for x in range(max(0, m - (n - true_d)), min(m, true_d) + 1)
        if upper_disagreements(n, m, x, alpha) < true_d
    ))
    return {
        'N': n, 'm': m, 'true_D': true_d, 'alpha': f'{alpha.numerator}/{alpha.denominator}',
        'U_when_x0': u_if_zero,
        'exact_single_shot_miscoverage_prob': round(exact_single_prob, 6),
        'empirical_single_shot_trials': trials,
        'empirical_single_shot_miscoverage_count': single_bad,
        'empirical_single_shot_rate': round(single_bad / trials, 6),
        'unbudgeted_20_retry_episodes': shop_episodes,
        'unbudgeted_20_retry_false_accepts': shop_false_accepts,
        'ledger_blocked_retries_after_discard': blocked,
        'expected_blocked': max_retries - 1,
    }


def exp06_risk_budget_exhaustion(cfg: dict, work_dir: Path) -> dict:
    db = work_dir / f'exp06-{uuid.uuid4().hex}.db'
    lim = Fraction(*cfg['risk_limit'])
    a = Fraction(*cfg['default_alpha'])
    events = []
    with RiskLedger(db) as ledger:
        ledger.configure_horizon('h-exp06', 'scope-exp06', lim)
        for gen in range(4):
            cid = digest('exp06', f'gen-{gen}'.encode())
            try:
                ledger.reserve(f'aud-{gen}', risk_horizon='h-exp06', contract_id=cid, generation=gen,
                               alpha=a, sample_size=100, context_digest=digest('c6', str(gen).encode()), expires_at=1000)
                if gen == 0:
                    ledger.invalidate(f'aud-{gen}', reason='corrupt_sample')
                    events.append({'attempt': gen, 'status': 'RESERVED_THEN_INVALIDATED', 'spent': str(ledger.spent('h-exp06'))})
                else:
                    events.append({'attempt': gen, 'status': 'RESERVED', 'spent': str(ledger.spent('h-exp06'))})
            except ValueError as exc:
                events.append({'attempt': gen, 'status': 'REJECTED', 'error': str(exc), 'spent': str(ledger.spent('h-exp06'))})
        rem = ledger.remaining('h-exp06')
    plan = unified_plan_action(
        DecisionStatus.ABSTAIN,
        critical_scenarios=(('R',),),
        candidates=(PlannerAction('aud-next', 'AUDIT_SAMPLE', 200, a, frozenset({('R',)}), frozenset({'AUD_A'})),),
        remaining_alpha=rem, remaining_bytes=10_000,
    )
    db.unlink(missing_ok=True)
    for suf in ('-wal', '-shm'):
        Path(str(db) + suf).unlink(missing_ok=True)
    return {'risk_limit': str(lim), 'per_audit_alpha': str(a), 'events': events,
            'remaining_alpha': str(rem), 'planner_fallback': plan.action_kind, 'planner_reason': plan.reason}


def exp07_crash_recovery(work_dir: Path) -> dict:
    cid = digest('exp07', b'crash')
    rows = []
    for stage in ('risk_reserved', 'risk_status_updated'):
        db = work_dir / f'exp07-{stage}-{uuid.uuid4().hex}.db'
        with RiskLedger(db) as rl:
            rl.configure_horizon('h-crash', 'scope-crash', Fraction(1, 20))
            if stage == 'risk_status_updated':
                rl.reserve('aud-0', risk_horizon='h-crash', contract_id=cid, generation=0,
                           alpha=Fraction(1, 40), sample_size=100, context_digest=digest('e7', b'0'), expires_at=1000)
        script = """import os, sys
from fractions import Fraction
from eqee.aegis_canonical import digest
from eqee.aegis_risk import RiskLedger
db, stage, cid = sys.argv[1], sys.argv[2], sys.argv[3]
class CrashLedger(RiskLedger):
    def checkpoint(self, cur):
        if cur == stage: os._exit(23)
with CrashLedger(db) as rl:
    if stage == 'risk_reserved':
        rl.reserve('aud-1', risk_horizon='h-crash', contract_id=cid, generation=0,
                   alpha=Fraction(1, 40), sample_size=100, context_digest=digest('e7', b'1'), expires_at=1000)
    else:
        rl.invalidate('aud-0', reason='simulated_crash')
"""
        t0 = time.perf_counter()
        proc = subprocess.run([sys.executable, '-c', script, str(db), stage, cid],
                              timeout=20, capture_output=True, text=True)
        ms = (time.perf_counter() - t0) * 1000.0
        with RiskLedger(db) as rl:
            spent_after = str(rl.spent('h-crash'))
            integ = rl.verify_integrity('h-crash')
            status_0 = rl.allocation_status('aud-0') if stage == 'risk_status_updated' else None
        db.unlink(missing_ok=True)
        for suf in ('-wal', '-shm'):
            Path(str(db) + suf).unlink(missing_ok=True)
        rows.append({
            'stage': stage, 'exit_code': proc.returncode,
            'spent_after_recovery': spent_after,
            'aud0_status_after_recovery': status_0,
            'integrity_ok': integ['ok'], 'elapsed_ms': round(ms, 2),
        })
    return {'rows': rows}


def exp08_concurrent_requests(cfg: dict, work_dir: Path) -> dict:
    cid = digest('exp08', b'conc')
    rows = []
    for n_workers in cfg['concurrency_workers']:
        db = work_dir / f'exp08-{n_workers}-{uuid.uuid4().hex}.db'
        with RiskLedger(db) as rl:
            rl.configure_horizon('h-conc', 'scope-conc', Fraction(1, 20))
        code = """import sys
from fractions import Fraction
from eqee.aegis_canonical import digest
from eqee.aegis_risk import RiskLedger
db, cid, idx = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with RiskLedger(db) as rl:
        rl.reserve(f'aud-{idx}', risk_horizon='h-conc', contract_id=cid, generation=int(idx),
                   alpha=Fraction(1, 40), sample_size=100,
                   context_digest=digest('e8', idx.encode()), expires_at=2000)
    print('OK')
except ValueError:
    print('REJECT')
"""
        t0 = time.perf_counter()
        procs = [subprocess.Popen([sys.executable, '-c', code, str(db), cid, str(i)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for i in range(n_workers)]
        outs = [p.communicate(timeout=30)[0].strip() for p in procs]
        ms = (time.perf_counter() - t0) * 1000.0
        with RiskLedger(db) as rl:
            spent_final = str(rl.spent('h-conc'))
            integ = rl.verify_integrity('h-conc')['ok']
        db.unlink(missing_ok=True)
        for suf in ('-wal', '-shm'):
            Path(str(db) + suf).unlink(missing_ok=True)
        rows.append({
            'workers': n_workers,
            'limit': '1/20', 'per_worker_alpha': '1/40',
            'winners': outs.count('OK'), 'rejects': outs.count('REJECT'),
            'spent_final': spent_final, 'integrity_ok': integ,
            'elapsed_ms': round(ms, 2),
        })
    return {'rows': rows}


def exp09_audit_vs_exact_recompute(cfg: dict) -> dict:
    n = cfg['population_n']
    thr = cfg['single_shard_threshold']
    alpha = Fraction(*cfg['default_alpha'])
    rows = []
    for r in (920, 860, 835, 815, 805):
        m = 100
        iv_audit = audit_interval(n, r, [(i, 1 if i < r else 0, 1 if i < r else 0) for i in range(m)], alpha)
        iv_exact = audit_interval(n, r, [(i, 1 if i < r else 0, 1 if i < r else 0) for i in range(n)], alpha)
        rows.append({
            'R': r, 'margin_above_800': r - thr,
            'audit_m100_interval': iv_audit.to_list(),
            'audit_m100_decision': _decision_for_interval(iv_audit, thr),
            'audit_samples_saved_pct': round((1 - m / n) * 100.0, 1),
            'exact_m1000_interval': iv_exact.to_list(),
            'exact_m1000_decision': _decision_for_interval(iv_exact, thr),
        })
    return {
        'N': n, 'threshold': thr, 'alpha': str(alpha), 'rows': rows,
        'note': 'Negative finding: when margin is small (R=805, 815, 835 vs 800), m=100 x=0 yields ABSTAIN because U=34 leaves lower bound <=799 (or 801 for 835).',
    }


def exp10_comm_overhead(work_dir: Path) -> dict:
    n = 1000
    m = 100
    cid = digest('exp10', b'comm')
    md = digest('exp10-m', b'm')
    dd = digest('exp10-d', b'd')
    ed = digest('exp10-e', b'e')
    pd = digest('exp10-p', b'p')
    rep = build_binary_score_report(
        shard_id='A', members=tuple(f'a-{i:04d}' for i in range(n)),
        scores=[1] * 920 + [0] * 80, contract_id=cid, model_digest=md,
        dataset_manifest_digest=dd, evaluator_digest=ed, preprocessing_digest=pd,
        generation=0, runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
    )
    if Ed25519PrivateKey is not None:
        priv = Ed25519PrivateKey.generate()
        rep = sign_report(rep, priv, key_id='k1', node='n1', group='g1')
    raw_bits_bytes = len(rep.packed_bits)
    report_meta_bytes = len(canonical_bytes({
        'bits_hex': rep.packed_bits.hex(), 'claimed_correct': rep.claimed_correct,
        'commitment_domain': rep.commitment_domain, 'contract_id': rep.contract_id,
        'dataset_manifest_digest': rep.dataset_manifest_digest,
        'evaluator_digest': rep.evaluator_digest, 'generation': rep.generation,
        'manifest_domain': rep.manifest_domain, 'members_digest': rep.members_hash,
        'model_digest': rep.model_digest, 'preprocessing_digest': rep.preprocessing_digest,
        'report_root': rep.report_root, 'runtime_domain': rep.runtime_domain,
        'sample_count': rep.sample_count, 'shard_id': rep.shard_id,
        'key_id': rep.key_id, 'node': rep.node, 'group': rep.group, 'signature': rep.signature,
    }))
    hdr = FrameHeader(
        protocol=PROTOCOL_VERSION, kind='ROOT', contract_id=cid,
        source_id='A', source_version=1, challenge='ch10', request_id='req10',
        sequence=1, generation=0,
    )
    framed_report_bytes = len(encode_frame(hdr, canonical_bytes({'report_root': rep.report_root, 'bits_hex': rep.packed_bits.hex()}), Limits()))
    signed_env_bytes = 0
    if Ed25519PrivateKey is not None:
        env = sign_envelope(hdr, canonical_bytes({'report_root': rep.report_root, 'bits_hex': rep.packed_bits.hex()}),
                            priv, key_id='k1', node='n1', group='g1')
        signed_env_bytes = len(canonical_bytes({
            'frame_hex': encode_frame(env.header, env.payload, Limits()).hex(),
            'key_id': env.key_id, 'node': env.node, 'group': env.group,
            'payload_digest': env.payload_digest, 'signature': env.signature,
        }))
    db = work_dir / f'exp10-{uuid.uuid4().hex}.db'
    spec = AuditSpec(
        audit_id='aud-10', contract_id=cid, report_root=rep.report_root,
        shard_id='A', sample_count=n, sample_size=m, alpha=Fraction(1, 40),
        risk_horizon='h10', evaluator_id='ref', evaluator_digest=ed,
        reference_domain='REF', auditor_domain='AUD', rng_domain='RNG',
        commitment_domain='CMT', manifest_domain='MAN', generation=0, expires_at=1000,
    )
    with RiskLedger(db) as rl:
        rl.configure_horizon('h10', 's10', Fraction(1, 20))
        tx = generate_challenge(spec, rl, rng_source='fixture_deterministic', fixture_seed=1, now=1)
    db.unlink(missing_ok=True)
    for suf in ('-wal', '-shm'):
        Path(str(db) + suf).unlink(missing_ok=True)
    challenge_bytes = len(canonical_bytes({'audit_id': tx.audit_id, 'indices': list(tx.indices),
                                           'nonce_hex': tx.nonce_hex, 'transcript_digest': tx.transcript_digest}))
    response_bytes = len(canonical_bytes([
        {'i': i, 'r': 1, 't': 1} for i in tx.indices
    ]))
    demo = run_aegis_demo()
    receipt_json_bytes = len(canonical_bytes(demo))
    return {
        'N': n, 'm': m,
        'raw_packed_bits_bytes': raw_bits_bytes,
        'signed_binary_report_canonical_bytes': report_meta_bytes,
        'framed_report_bytes': framed_report_bytes,
        'signed_envelope_canonical_bytes': signed_env_bytes,
        'challenge_transcript_bytes': challenge_bytes,
        'response_100_records_bytes': response_bytes,
        'demo_receipt_json_bytes': receipt_json_bytes,
        'ratio_signed_report_to_raw_bits': round(report_meta_bytes / raw_bits_bytes, 2),
        'note': 'Negative finding: fixed cryptographic metadata, hex encoding, and signatures inflate small-N report size substantially over raw packed bits (125 B).',
    }


def exp11_exact_rates(cfg: dict) -> dict:
    n = cfg['rates_n']
    thr = cfg['rates_threshold']
    alpha = Fraction(*cfg['rates_alpha'])
    regimes = [
        ('good_honest_R190_T190', 190, 190, 0),
        ('near_thr_honest_R165_T165', 165, 165, 0),
        ('bad_disguised_R190_T150', 190, 150, 40),
        ('bad_honest_R150_T150', 150, 150, 0),
    ]
    rows = []
    for name, r_cnt, t_cnt, d_cnt in regimes:
        # Exact PMF over x = number of disagreements drawn (when all D disagreements are adverse r=1,t=0).
        for m in cfg['rates_m_sweep']:
            p_pass = Fraction(0)
            p_fail = Fraction(0)
            p_abstain = Fraction(0)
            for x in range(max(0, m - (n - d_cnt)), min(m, d_cnt) + 1):
                prob = Fraction(comb(d_cnt, x) * comb(n - d_cnt, m - x), comb(n, m))
                sample = [(i, 1, 0) for i in range(x)] + [(i, 1, 1) for i in range(x, min(m, r_cnt))] + [(i, 0, 0) for i in range(min(m, r_cnt), m)]
                # If m > r_cnt, note above ensures a <= r_cnt and R-a <= N-m safely for these regimes (r_cnt>=150, m<=120).
                iv = audit_interval(n, r_cnt, sample, alpha)
                dec = _decision_for_interval(iv, thr)
                if dec == 'PASS':
                    p_pass += prob
                elif dec == 'FAIL':
                    p_fail += prob
                else:
                    p_abstain += prob
            rows.append({
                'regime': name, 'R': r_cnt, 'T': t_cnt, 'D': d_cnt, 'm': m,
                'p_pass': round(float(p_pass), 6),
                'p_fail': round(float(p_fail), 6),
                'p_abstain': round(float(p_abstain), 6),
                'is_false_accept_regime': t_cnt < thr,
                'is_false_reject_regime': t_cnt >= thr,
            })
    return {'N': n, 'threshold': thr, 'alpha': str(alpha), 'exact_pmf': True, 'rows': rows}


def exp12_comparison() -> dict:
    cert = run_cert_demo()
    x_demo = run_x_demo()
    aegis = run_aegis_demo()
    return {
        'EQEE_CERT': {
            'checkpoint': cert['checkpoint'],
            'registered_N': cert['registered_denominator'],
            'evidence_kind': 'deterministic_bitplane',
            'failure_model': f"single_unit k={cert['k']}",
            'robust_bounds': cert['robust_bounds'],
            'status': cert['robust_status'],
            'statistical_risk_alpha': '0',
            'deploy_authorized': cert['deploy_authorized'],
        },
        'EQEE_X': {
            'checkpoint': x_demo['checkpoint'],
            'registered_N': x_demo['registered_unique_N'],
            'evidence_kind': 'deterministic_multipath',
            'failure_model': x_demo['failure_policy'],
            'before_bounds': x_demo['before_robust_counts'],
            'after_bounds': x_demo['after_robust_counts'],
            'status': x_demo['after_status'],
            'statistical_risk_alpha': '0',
            'deploy_authorized': x_demo['deploy_authorized'],
        },
        'EQEE_AEGIS': {
            'checkpoint': aegis['checkpoint'],
            'registered_N': aegis['N'],
            'evidence_kind': aegis['evidence_basis'],
            'failure_model': 'k=1 among {R,AUD_A,REF_A,RNG_A,AUD_B,REF_B,RNG_B}',
            'before_bounds': aegis['before_bounds'],
            'after_bounds': aegis['after_bounds'],
            'status': aegis['decision'],
            'statistical_risk_alpha': aegis['risk_spent'],
            'risk_budget': aegis['risk_budget'],
            'sampled_records': aegis['sampled_records'],
            'deploy_authorized': aegis['deploy_authorized'],
        },
    }


def _env_manifest() -> dict:
    pkgs = {}
    for p in ('flwr', 'torch', 'torchvision', 'numpy', 'scikit-learn', 'cryptography', 'build', 'setuptools'):
        try:
            pkgs[p] = importlib_meta.version(p)
        except importlib_meta.PackageNotFoundError:
            pkgs[p] = None
    return {'python': sys.version, 'platform': platform.platform(), 'packages': pkgs}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=ROOT / 'configs' / 'aegis_phase06.json')
    parser.add_argument('--out', type=Path, default=ROOT / 'runs' / 'aegis-phase06')
    args = parser.parse_args(argv)
    cfg = json.loads(args.config.read_text(encoding='utf-8'))
    out_dir = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = out_dir / '_scratch'
    tmp_dir.mkdir(exist_ok=True)

    t_start = time.perf_counter()
    results = {
        'schema': 'eqee-aegis-phase06-study/1',
        'config': cfg,
        'exp01_sample_size_sensitivity': exp01_sample_size_sensitivity(cfg),
        'exp02_confidence_tightness': exp02_confidence_tightness(cfg),
        'exp03_discrepancy_rates': exp03_discrepancy_rates(cfg),
        'exp04_correlated_failures': exp04_correlated_failures(cfg),
        'exp05_adaptive_selection_bias': exp05_adaptive_selection_bias(cfg, tmp_dir),
        'exp06_risk_budget_exhaustion': exp06_risk_budget_exhaustion(cfg, tmp_dir),
        'exp07_crash_recovery': exp07_crash_recovery(tmp_dir),
        'exp08_concurrent_requests': exp08_concurrent_requests(cfg, tmp_dir),
        'exp09_audit_vs_exact_recompute': exp09_audit_vs_exact_recompute(cfg),
        'exp10_comm_overhead': exp10_comm_overhead(tmp_dir),
        'exp11_exact_rates': exp11_exact_rates(cfg),
        'exp12_comparison': exp12_comparison(),
    }
    results['total_elapsed_s'] = round(time.perf_counter() - t_start, 3)

    # Remove empty scratch directory cleanly.
    try:
        tmp_dir.rmdir()
    except OSError:
        pass

    results_path = out_dir / 'study_results.json'
    env_path = out_dir / 'environment.json'
    results_path.write_text(json.dumps(results, indent=2, sort_keys=True), encoding='utf-8')
    env_path.write_text(json.dumps(_env_manifest(), indent=2, sort_keys=True), encoding='utf-8')

    # Write SHA-256 checksums for all produced experiment artifacts.
    checksum_lines = []
    for p in sorted((results_path, env_path, args.config)):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        checksum_lines.append(f'{h}  {p.name}')
    (out_dir / 'SHA256SUMS').write_text('\n'.join(checksum_lines) + '\n', encoding='utf-8')

    print(json.dumps({
        'status': 'ok',
        'out': str(out_dir),
        'total_elapsed_s': results['total_elapsed_s'],
        'exp05_unbudgeted_false_accepts': results['exp05_adaptive_selection_bias']['unbudgeted_20_retry_false_accepts'],
        'exp05_ledger_blocked': results['exp05_adaptive_selection_bias']['ledger_blocked_retries_after_discard'],
        'exp08_concurrency': results['exp08_concurrent_requests']['rows'],
        'exp10_ratio': results['exp10_comm_overhead']['ratio_signed_report_to_raw_bits'],
    }, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
