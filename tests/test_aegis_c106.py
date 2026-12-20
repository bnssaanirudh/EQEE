"""C106-C109: Challenge reserve-before-draw, CSPRNG separation, and response checks."""
from fractions import Fraction
from pathlib import Path
import secrets
import unittest
from unittest.mock import patch
import uuid

from eqee.aegis_audit import audit_interval, evaluate_audit_outcome, upper_disagreements
from eqee.aegis_canonical import digest
from eqee.aegis_challenge import (
    ChallengeResponse,
    generate_challenge,
    verify_challenge_responses,
)
from eqee.aegis_report import AuditSpec, build_binary_score_report
from eqee.aegis_risk import RiskLedger


def _fixture_report_and_spec(
    *, n: int = 1000, r_count: int = 920, m: int = 100, alpha: Fraction = Fraction(1, 40),
    audit_id: str = 'aud-01', trust_mode: str = 'research_fixture',
):
    members = tuple(f'm-{i:04d}' for i in range(n))
    scores = [1] * r_count + [0] * (n - r_count)
    cid = digest('c106-contract', b'c1')
    md = digest('c106-model', b'm1')
    dd = digest('c106-data', b'd1')
    ed = digest('c106-eval', b'e1')
    pd = digest('c106-pre', b'p1')
    report = build_binary_score_report(
        shard_id='A', members=members, scores=scores,
        contract_id=cid, model_digest=md, dataset_manifest_digest=dd,
        evaluator_digest=ed, preprocessing_digest=pd, generation=0,
        runtime_domain='R', commitment_domain='CMT', manifest_domain='MAN',
    )
    spec = AuditSpec(
        audit_id=audit_id, contract_id=cid, report_root=report.report_root,
        shard_id='A', sample_count=n, sample_size=m, alpha=alpha,
        risk_horizon='h-c106', evaluator_id='ref-eval-1', evaluator_digest=ed,
        reference_domain='REF', auditor_domain='AUD', rng_domain='RNG',
        commitment_domain='CMT', manifest_domain='MAN',
        generation=0, expires_at=1000, trust_mode=trust_mode,
    )
    return report, spec


class AegisAuditAndChallengeTests(unittest.TestCase):
    def _tmp_db(self) -> Path:
        root = Path('tests/runtime')
        root.mkdir(exist_ok=True)
        return root / f'chal-{uuid.uuid4().hex}.db'

    def test_c106_reference_fixtures_edge_cases_and_work_cap(self):
        self.assertEqual(upper_disagreements(1000, 100, 0, Fraction(1, 40)), 34)
        sample_1 = [(i, 1, 1) for i in range(100)]
        self.assertEqual(audit_interval(1000, 920, sample_1, Fraction(1, 40)).to_list(), [886, 954])
        self.assertEqual(audit_interval(1000, 910, sample_1, Fraction(1, 40)).to_list(), [876, 944])
        self.assertEqual(upper_disagreements(10, 10, 3, Fraction(1, 20)), 3)
        self.assertEqual(upper_disagreements(10, 0, 0, Fraction(1, 20)), 10)
        # Conservative abstention when compute cap exceeded.
        self.assertIsNone(upper_disagreements(1000, 100, 0, Fraction(1, 40), max_work=5))
        outcome = evaluate_audit_outcome(1000, 920, sample_1, Fraction(1, 40), max_work=5)
        self.assertEqual(outcome.status, 'COMPUTE_LIMIT_ABSTAIN')
        self.assertIsNone(outcome.interval)
        # Reject bools and invalid samples.
        with self.assertRaises(ValueError):
            audit_interval(10, 5, [(0, True, 1)], Fraction(1, 20))
        with self.assertRaises(ValueError):
            audit_interval(10, 5, [(0, 1, 1), (0, 1, 1)], Fraction(1, 20))
        with self.assertRaises(ValueError):
            audit_interval(10, 9, [(0, 0, 0), (1, 0, 0)], Fraction(1, 20))

    def test_c107_reserve_happens_before_rng_and_csprng_separated(self):
        report, spec = _fixture_report_and_spec(audit_id='aud-order')
        db = self._tmp_db()
        events = []

        class SpyLedger(RiskLedger):
            def reserve(self, *args, **kwargs):
                events.append('reserve')
                return super().reserve(*args, **kwargs)

        orig_sample = secrets.SystemRandom.sample

        def spy_sample(self_rng, pop, k):
            events.append('rng_sample')
            return orig_sample(self_rng, pop, k)

        with SpyLedger(db) as ledger:
            ledger.configure_horizon('h-c106', 'scope-c106', Fraction(1, 20))
            with patch.object(secrets.SystemRandom, 'sample', spy_sample):
                tx = generate_challenge(spec, ledger, rng_source='os_urandom', now=10)
            self.assertEqual(events, ['reserve', 'rng_sample'])
            self.assertFalse(tx.is_fixture_rng)
            self.assertEqual(tx.rng_source, 'os_urandom')
            self.assertEqual(len(set(tx.indices)), 100)
            self.assertEqual(ledger.spent('h-c106'), Fraction(1, 40))

            # Re-drawing under the same audit_id is rejected (prevents favorable-sample shopping).
            with self.assertRaises(ValueError):
                generate_challenge(spec, ledger, rng_source='os_urandom', now=10)

            # Exhausted budget blocks challenge BEFORE any RNG call.
            _, spec2 = _fixture_report_and_spec(audit_id='aud-2', alpha=Fraction(1, 20))
            events.clear()
            with patch.object(secrets.SystemRandom, 'sample', spy_sample):
                with self.assertRaises(ValueError):
                    generate_challenge(spec2, ledger, rng_source='os_urandom', now=10)
            self.assertEqual(events, ['reserve'])

        # Fixture RNG requires explicit seed, marks is_fixture_rng=True, and rejects authenticated mode.
        db2 = self._tmp_db()
        _, auth_spec = _fixture_report_and_spec(audit_id='aud-auth', trust_mode='authenticated')
        _, fix_spec = _fixture_report_and_spec(audit_id='aud-fix', trust_mode='research_fixture')
        with RiskLedger(db2) as ledger:
            ledger.configure_horizon('h-c106', 'scope-c106', Fraction(1, 10))
            with self.assertRaises(ValueError):
                generate_challenge(auth_spec, ledger, rng_source='fixture_deterministic', fixture_seed=42, now=10)
            with self.assertRaises(ValueError):
                generate_challenge(fix_spec, ledger, rng_source='fixture_deterministic', fixture_seed=None, now=10)
            with self.assertRaises(ValueError):
                generate_challenge(fix_spec, ledger, rng_source='os_urandom', fixture_seed=42, now=10)
            tx_f = generate_challenge(fix_spec, ledger, rng_source='fixture_deterministic', fixture_seed=42, now=10)
            self.assertTrue(tx_f.is_fixture_rng)
            self.assertEqual(tx_f.rng_source, 'fixture_deterministic')

    def test_c108_c109_response_validation_and_replay_rejection(self):
        report, spec = _fixture_report_and_spec(n=50, r_count=40, m=10, audit_id='aud-resp')
        bits = report.unpacked_bits()
        db = self._tmp_db()
        with RiskLedger(db) as ledger:
            ledger.configure_horizon('h-c106', 'scope-c106', Fraction(1, 20))
            tx = generate_challenge(spec, ledger, rng_source='fixture_deterministic', fixture_seed=7, now=10)
        good = [
            ChallengeResponse(tx.audit_id, tx.transcript_digest, idx, bits[idx], bits[idx])
            for idx in tx.indices
        ]
        consumed = set()
        sample = verify_challenge_responses(tx, report, good, consumed_transcripts=consumed, now=20)
        self.assertEqual(len(sample), 10)
        # Replaying already-consumed transcript rejects.
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, good, consumed_transcripts=consumed, now=20)
        # Omitted response rejects.
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, good[:-1], now=20)
        # Duplicate response rejects.
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, good[:-1] + [good[0]], now=20)
        # Extra response rejects.
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, good + [good[0]], now=20)
        # Tampered reported bit contradicting committed report rejects.
        bad_bit = ChallengeResponse(tx.audit_id, tx.transcript_digest, good[0].index, 1 - good[0].reported_bit, good[0].reference_bit)
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, [bad_bit] + good[1:], now=20)
        # Expired transcript rejects.
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, good, now=1000)
        # Wrong index rejects.
        other = next(i for i in range(50) if i not in set(tx.indices))
        bad_idx = ChallengeResponse(tx.audit_id, tx.transcript_digest, other, bits[other], bits[other])
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, [bad_idx] + good[1:], now=20)
        # Tampered transcript digest rejects.
        bad_digest = ChallengeResponse(tx.audit_id, digest('wrong', b'x'), good[0].index, good[0].reported_bit, good[0].reference_bit)
        with self.assertRaises(ValueError):
            verify_challenge_responses(tx, report, [bad_digest] + good[1:], now=20)
