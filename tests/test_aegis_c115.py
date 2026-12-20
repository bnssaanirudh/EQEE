"""C115: Real subprocess crash-exit and concurrent allocation tests for RiskLedger."""
from fractions import Fraction
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_canonical import digest
from eqee.aegis_risk import RiskLedger


class AegisRiskCrashAndConcurrencyTests(unittest.TestCase):
    def _tmp_db(self) -> Path:
        root = Path('tests/runtime')
        root.mkdir(exist_ok=True)
        return root / f'risk-sub-{uuid.uuid4().hex}.db'

    def test_subprocess_crash_boundaries_roll_back_cleanly(self):
        cid = digest('c115', b'crash-contract')
        ctx1 = digest('c115-ctx', b'1')
        ctx2 = digest('c115-ctx', b'2')
        for stage in ('risk_reserved', 'risk_status_updated'):
            db = self._tmp_db()
            with RiskLedger(db) as ledger:
                ledger.configure_horizon('h-crash', 'scope-crash', Fraction(1, 20))
                if stage == 'risk_status_updated':
                    ledger.reserve(
                        'aud-base', risk_horizon='h-crash', contract_id=cid, generation=0,
                        alpha=Fraction(1, 40), sample_size=100, context_digest=ctx1, expires_at=1000,
                    )
            script = """import os, sys
from fractions import Fraction
from eqee.aegis_risk import RiskLedger
db, stage, cid, ctx = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
class CrashLedger(RiskLedger):
    def checkpoint(self, cur):
        if cur == stage:
            os._exit(23)
with CrashLedger(db) as rl:
    if stage == 'risk_reserved':
        rl.reserve('aud-new', risk_horizon='h-crash', contract_id=cid, generation=0,
                   alpha=Fraction(1, 40), sample_size=100, context_digest=ctx, expires_at=1000)
    else:
        rl.invalidate('aud-base', reason='simulated_crash')
"""
            res = subprocess.run(
                [sys.executable, '-c', script, str(db), stage, cid, ctx2],
                timeout=20, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 23, f'{stage} stderr: {res.stderr}')
            with RiskLedger(db) as ledger:
                if stage == 'risk_reserved':
                    self.assertEqual(ledger.spent('h-crash'), Fraction(0))
                    self.assertEqual(ledger.history('h-crash'), [])
                else:
                    self.assertEqual(ledger.spent('h-crash'), Fraction(1, 40))
                    self.assertEqual(ledger.allocation_status('aud-base'), 'RESERVED')
                # Ledger remains usable and enforces exact remaining budget after crash.
                self.assertTrue(ledger.verify_integrity('h-crash')['ok'])

    def test_four_process_concurrent_reservation_allows_exactly_two_of_four(self):
        db = self._tmp_db()
        cid = digest('c115', b'conc-contract')
        with RiskLedger(db) as ledger:
            ledger.configure_horizon('h-conc', 'scope-conc', Fraction(1, 20))
        code = """import sys
from fractions import Fraction
from eqee.aegis_canonical import digest
from eqee.aegis_risk import RiskLedger
db, cid, idx = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with RiskLedger(db) as rl:
        rl.reserve(f'aud-{idx}', risk_horizon='h-conc', contract_id=cid, generation=int(idx),
                   alpha=Fraction(1, 40), sample_size=100,
                   context_digest=digest('conc', idx.encode()), expires_at=2000)
    print('OK')
except ValueError as e:
    print('REJECT:', e)
"""
        procs = [
            subprocess.Popen(
                [sys.executable, '-c', code, str(db), cid, str(i)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for i in range(4)
        ]
        outs = []
        for p in procs:
            out, err = p.communicate(timeout=30)
            self.assertEqual(p.returncode, 0, f'worker error: {err}')
            outs.append(out.strip())
        winners = [o for o in outs if o == 'OK']
        rejects = [o for o in outs if o.startswith('REJECT:')]
        self.assertEqual(len(winners), 2, f'expected exactly 2 winners under 1/20, got {outs}')
        self.assertEqual(len(rejects), 2, f'expected exactly 2 rejections under 1/20, got {outs}')
        with RiskLedger(db) as ledger:
            self.assertEqual(ledger.spent('h-conc'), Fraction(1, 20))
            self.assertEqual(ledger.remaining('h-conc'), Fraction(0))
            self.assertEqual(len(ledger.history('h-conc')), 2)
            self.assertTrue(ledger.verify_integrity('h-conc')['ok'])
