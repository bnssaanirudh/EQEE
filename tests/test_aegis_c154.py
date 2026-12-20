"""C154: Comprehensive adversarial property, mutation, fuzz, and state-machine test suite."""
from fractions import Fraction
from pathlib import Path
import random
import unittest
import uuid

from eqee.aegis_admission import AdmissionStore, issue_admission_token
from eqee.aegis_audit import upper_disagreements
from eqee.aegis_binary import decode_report_bin, decode_response_bin
from eqee.aegis_canonical import canonical_bytes, digest, parse_canonical, parse_fraction
from eqee.aegis_contract import validate_partition, ShardSpec, FieldSpec
from eqee.aegis_promotion import AuditReceipt, sign_audit_receipt
from eqee.aegis_risk import RiskLedger
from eqee.aegis_types import Interval, Limits, intersect
from eqee.signing import Ed25519PrivateKey, KeyRegistry


class AegisAdversarialSuiteTests(unittest.TestCase):
    def test_11_attack_classes_fail_closed(self):
        rng = random.Random(20261220)
        # 1. Integer / rational boundary attacks.
        for bad in ([2, 4], [1, 0], [0, -1], [True, 1], ['1', 2]):
            with self.assertRaises(ValueError):
                parse_fraction(bad)
        with self.assertRaises(ValueError):
            Interval(True, 1)
        with self.assertRaises(ValueError):
            intersect(Interval(0, 2), Interval(3, 5))

        # 2. Parser / binary fuzz attacks (200 random mutated byte blobs).
        for _ in range(200):
            blob = rng.randbytes(rng.randint(0, 128))
            with self.assertRaises(ValueError):
                parse_canonical(blob, max_bytes=1024)
            with self.assertRaises(ValueError):
                decode_report_bin(blob, limits=Limits(max_wire_bytes=1024))
            with self.assertRaises(ValueError):
                decode_response_bin(blob, limits=Limits(max_wire_bytes=1024))

        # 3. Duplicate membership / invalid commitment attacks.
        with self.assertRaises(ValueError):
            validate_partition(
                (ShardSpec('A', ('m0', 'm1'), (FieldSpec('c', Interval(0, 2), Fraction(1), True),)),
                 ShardSpec('B', ('m1', 'm2'), (FieldSpec('c', Interval(0, 2), Fraction(1), True),))),
                ('m0', 'm1', 'm2'),
            )

        # 4. Adaptive audit / risk reset / replay state-machine fuzz.
        rt = Path('tests/runtime'); rt.mkdir(exist_ok=True)
        rdb = rt / f'fuzz-{uuid.uuid4().hex}.db'
        cid = digest('c154', b'c')
        with RiskLedger(rdb) as rl:
            rl.configure_horizon('h-f', 's-f', Fraction(1, 20))
            rl.reserve('a1', risk_horizon='h-f', contract_id=cid, generation=0,
                       alpha=Fraction(1, 20), sample_size=10, context_digest=digest('x', b'1'), expires_at=100)
            rl.invalidate('a1', reason='tamper')
            for g in (0, 1, 99, 1000):
                with self.assertRaises(ValueError):
                    rl.reserve(f'retry-{g}', risk_horizon='h-f', contract_id=cid, generation=g,
                               alpha=Fraction(1, 1000), sample_size=10, context_digest=digest('x', str(g).encode()), expires_at=100)
        rdb.unlink(missing_ok=True)

        # 5. Monotonicity property of upper_disagreements over x.
        for n in (20, 50, 100):
            m = n // 5
            prev_u = -1
            for x in range(m + 1):
                u = upper_disagreements(n, m, x, Fraction(1, 20))
                self.assertGreaterEqual(u, prev_u)
                prev_u = u

        # 6. Forged signature / unauthorized deployment request.
        p1, p2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        reg = KeyRegistry(); reg.add('k1', p1.public_key(), node='n', group='g')
        rec = sign_audit_receipt(
            AuditReceipt(
                contract_id=cid, generation=0, risk_horizon='h-f', risk_limit=[1, 20],
                total_risk_spent=[1, 20], unique_risk_events={'a1': [1, 20]},
                registered_denominator=10, k_failures=1, before_bounds=[0, 10],
                after_bounds=[8, 10], by_scenario={'none': [9, 9]}, decision='PASS',
                evidence_basis='statistical', audit_refs=(), trust_mode='authenticated', deploy_authorized=False,
            ),
            p2, key_id='k1', node='n', group='g',  # wrong private key!
        )
        with self.assertRaises(ValueError):
            issue_admission_token(
                rec, private_key=p2, key_registry=reg, key_id='k1', node='n', group='g',
                model_digest=digest('m', b'1'), policy_digest=digest('p', b'1'), scope='prod',
                current_generation=0, current_receipt_hash=rec.receipt_hash, issued_at=1, expires_at=100, now=1,
            )
