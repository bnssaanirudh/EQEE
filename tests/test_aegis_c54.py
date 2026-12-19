"""C54: Cross-process concurrent budget reservation and duplicate/reorder tests."""
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_store import AegisStore
from test_aegis_c41 import make_phase03_contract


class AegisConcurrencyTests(unittest.TestCase):
    def test_concurrent_overbooking_allows_exactly_one_winner(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        db = root / f'conc-{uuid.uuid4().hex}.db'
        contract = make_phase03_contract(shard_count=2, support_each=32)
        cid = contract.contract_id
        with AegisStore(db) as store:
            store.open_round(contract, budget_bytes=100, k_reserve=0)

        code = """import sys
from eqee.aegis_store import AegisStore
db, cid, aid = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with AegisStore(db) as s:
        s.reserve_budget(cid, aid, 80)
    print('OK')
except ValueError as e:
    print('REJECT:', e)
"""
        procs = [
            subprocess.Popen([sys.executable, '-c', code, str(db), cid, f'act-{i}'],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for i in range(4)
        ]
        outs = [p.communicate(timeout=20)[0].strip() for p in procs]
        winners = [o for o in outs if o == 'OK']
        rejects = [o for o in outs if o.startswith('REJECT:')]
        self.assertEqual(len(winners), 1, f'expected exactly 1 winner, got {outs}')
        self.assertEqual(len(rejects), 3, f'expected 3 rejections, got {outs}')
        with AegisStore(db) as store:
            self.assertEqual(store.round_summary(cid)['reserved_bytes'], 80)
            self.assertTrue(store.verify_integrity(cid)['ok'])
