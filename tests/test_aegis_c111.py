"""C111-C114: Durable exact rational statistical risk ledger unit tests."""
from fractions import Fraction
from pathlib import Path
import unittest
import uuid

from eqee.aegis_canonical import digest
from eqee.aegis_risk import RiskLedger


class AegisRiskLedgerTests(unittest.TestCase):
    def _tmp_db(self) -> Path:
        root = Path('tests/runtime')
        root.mkdir(exist_ok=True)
        return root / f'risk-{uuid.uuid4().hex}.db'

    def test_c111_c112_exact_rational_budget_and_generation_continuity(self):
        db = self._tmp_db()
        cid = digest('c111', b'contract-1')
        ctx1 = digest('ctx', b'audit-1')
        ctx2 = digest('ctx', b'audit-2')
        ctx3 = digest('ctx', b'audit-3')
        with RiskLedger(db) as ledger:
            self.assertEqual(ledger.schema_version(), 1)
            ledger.configure_horizon('h-2026', 'scope-model-a', Fraction(1, 20))
            # Idempotent reconfigure with identical inputs succeeds; conflict rejects.
            ledger.configure_horizon('h-2026', 'scope-model-a', Fraction(1, 20))
            with self.assertRaises(ValueError):
                ledger.configure_horizon('h-2026', 'scope-model-a', Fraction(1, 10))
            with self.assertRaises(ValueError):
                ledger.configure_horizon('h-2026', 'scope-other', Fraction(1, 20))

            # First 1/40 succeeds.
            self.assertTrue(ledger.reserve(
                'aud-1', risk_horizon='h-2026', contract_id=cid, generation=0,
                alpha=Fraction(1, 40), sample_size=100, context_digest=ctx1, expires_at=1000,
            ))
            self.assertEqual(ledger.spent('h-2026'), Fraction(1, 40))
            self.assertEqual(ledger.remaining('h-2026'), Fraction(1, 40))

            # Exact idempotent retry returns False and does not double-charge.
            self.assertFalse(ledger.reserve(
                'aud-1', risk_horizon='h-2026', contract_id=cid, generation=0,
                alpha=Fraction(1, 40), sample_size=100, context_digest=ctx1, expires_at=1000,
            ))
            self.assertEqual(ledger.spent('h-2026'), Fraction(1, 40))

            # Second 1/40 on a newer generation succeeds; generation bump does not reset budget.
            self.assertTrue(ledger.reserve(
                'aud-2', risk_horizon='h-2026', contract_id=cid, generation=5,
                alpha=Fraction(1, 40), sample_size=100, context_digest=ctx2, expires_at=2000,
            ))
            self.assertEqual(ledger.spent('h-2026'), Fraction(1, 20))
            self.assertEqual(ledger.remaining('h-2026'), Fraction(0))

            # Third 1/40 on yet another generation and contract_id MUST be rejected.
            cid2 = digest('c111', b'contract-2-reissued')
            with self.assertRaises(ValueError):
                ledger.reserve(
                    'aud-3', risk_horizon='h-2026', contract_id=cid2, generation=99,
                    alpha=Fraction(1, 40), sample_size=100, context_digest=ctx3, expires_at=3000,
                )
            self.assertEqual(ledger.spent('h-2026'), Fraction(1, 20))
            self.assertEqual(len(ledger.history('h-2026')), 2)

        # Persists identically across close/reopen.
        with RiskLedger(db) as ledger:
            self.assertEqual(ledger.spent('h-2026'), Fraction(1, 20))
            self.assertEqual(ledger.remaining('h-2026'), Fraction(0))

    def test_c113_c114_irrevocable_statuses_and_adaptive_abuse_rejection(self):
        db = self._tmp_db()
        cid = digest('c113', b'contract')
        with RiskLedger(db) as ledger:
            ledger.configure_horizon('h-irrev', 'scope-b', Fraction(1, 10))
            ctxs = [digest('ctx', f'a-{i}'.encode()) for i in range(5)]
            for i in range(4):
                ledger.reserve(
                    f'a-{i}', risk_horizon='h-irrev', contract_id=cid, generation=i,
                    alpha=Fraction(1, 40), sample_size=50, context_digest=ctxs[i], expires_at=500,
                )
            # Four distinct irrevocable failure/discard states: none refund alpha.
            ledger.invalidate('a-0', reason='corrupt_sample')
            ledger.mark_expired('a-1', reason='ttl_elapsed')
            ledger.mark_failed('a-2', reason='worker_timeout')
            ledger.mark_discarded('a-3', reason='abandoned_by_operator')
            self.assertEqual(ledger.spent('h-irrev'), Fraction(1, 10))
            self.assertEqual(ledger.remaining('h-irrev'), Fraction(0))

            self.assertEqual(ledger.allocation_status('a-0'), 'INVALIDATED')
            self.assertEqual(ledger.allocation_status('a-1'), 'EXPIRED')
            self.assertEqual(ledger.allocation_status('a-2'), 'FAILED')
            self.assertEqual(ledger.allocation_status('a-3'), 'DISCARDED')

            # Retrying any invalidated/expired/failed/discarded ID must reject.
            for i in range(4):
                with self.assertRaises(ValueError):
                    ledger.reserve(
                        f'a-{i}', risk_horizon='h-irrev', contract_id=cid, generation=i,
                        alpha=Fraction(1, 40), sample_size=50, context_digest=ctxs[i], expires_at=500,
                    )
            # Cannot transition a discarded/invalidated audit back to COMPLETED.
            with self.assertRaises(ValueError):
                ledger.mark_completed('a-0')

            # Adaptive parameter modification on an active audit_id must reject.
            ledger.configure_horizon('h-adapt', 'scope-c', Fraction(1, 10))
            c0 = digest('ctx', b'base')
            ledger.reserve(
                'adapt-1', risk_horizon='h-adapt', contract_id=cid, generation=0,
                alpha=Fraction(1, 40), sample_size=100, context_digest=c0, expires_at=500,
            )
            with self.assertRaises(ValueError):
                ledger.reserve(
                    'adapt-1', risk_horizon='h-adapt', contract_id=cid, generation=0,
                    alpha=Fraction(1, 40), sample_size=150, context_digest=c0, expires_at=500,
                )
            with self.assertRaises(ValueError):
                ledger.reserve(
                    'adapt-1', risk_horizon='h-adapt', contract_id=cid, generation=0,
                    alpha=Fraction(1, 20), sample_size=100, context_digest=c0, expires_at=500,
                )
            with self.assertRaises(ValueError):
                ledger.reserve(
                    'adapt-1', risk_horizon='h-adapt', contract_id=cid, generation=0,
                    alpha=Fraction(1, 40), sample_size=100, context_digest=digest('ctx', b'other'), expires_at=500,
                )
            # Completed audit remains charged and cannot be un-charged; post-hoc invalidation allowed.
            ledger.mark_completed('adapt-1')
            self.assertEqual(ledger.allocation_status('adapt-1'), 'COMPLETED')
            ledger.invalidate('adapt-1', reason='post_hoc_reference_bug')
            self.assertEqual(ledger.allocation_status('adapt-1'), 'INVALIDATED')
            self.assertEqual(ledger.spent('h-adapt'), Fraction(1, 40))

    def test_exact_large_rational_arithmetic_and_validation(self):
        db = self._tmp_db()
        cid = digest('c111', b'big-rat')
        with RiskLedger(db) as ledger:
            # Prime denominators beyond float precision and 64-bit integer overflow on LCM.
            ledger.configure_horizon('h-exact', 'scope-exact', Fraction(1, 3))
            ledger.reserve(
                'r1', risk_horizon='h-exact', contract_id=cid, generation=0,
                alpha=Fraction(1, 6), sample_size=10, context_digest=digest('x', b'1'), expires_at=100,
            )
            ledger.reserve(
                'r2', risk_horizon='h-exact', contract_id=cid, generation=0,
                alpha=Fraction(1, 6), sample_size=10, context_digest=digest('x', b'2'), expires_at=100,
            )
            self.assertEqual(ledger.remaining('h-exact'), Fraction(0))
            with self.assertRaises(ValueError):
                ledger.reserve(
                    'r3', risk_horizon='h-exact', contract_id=cid, generation=0,
                    alpha=Fraction(1, 10**30), sample_size=10, context_digest=digest('x', b'3'), expires_at=100,
                )
            # Reject invalid inputs.
            with self.assertRaises(ValueError):
                ledger.configure_horizon('bad-lim', 'scope', Fraction(1, 1))
            with self.assertRaises(ValueError):
                ledger.configure_horizon('bad-neg', 'scope', Fraction(-1, 10))
            with self.assertRaises(ValueError):
                ledger.reserve(
                    'bad-alpha', risk_horizon='h-exact', contract_id=cid, generation=0,
                    alpha=0.01, sample_size=10, context_digest=digest('x', b'4'), expires_at=100,
                )
