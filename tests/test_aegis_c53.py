"""C53: Real subprocess crash-exit tests at reserve, root, outbox, opening_commit, receipt."""
from fractions import Fraction
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frontier import Frontier, verify_opening
from eqee.aegis_receipts import build_receipt_from_frontiers
from eqee.aegis_reserve import FailureUnit
from eqee.aegis_store import AegisStore
from eqee.aegis_types import Interval
from test_aegis_c41 import make_phase03_contract


class AegisCrashBoundaryTests(unittest.TestCase):
    def test_five_real_process_exit_boundaries_roll_back_atomically(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        contract = make_phase03_contract(shard_count=2, support_each=32)
        cid = contract.contract_id
        desc = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context='crash:S0')
        comm = commit_block(desc, (24,), lambda p: bytes([p + 1]) * 16)
        fr0 = verify_opening(Frontier.initial(desc, comm.root), comm.chunks)
        units = (FailureUnit('u0', ('S0',)), FailureUnit('u1', ('S1',)))
        receipt = build_receipt_from_frontiers(
            contract, {'S0': fr0}, units, ('correct_count',),
            generation=0, parent_hash=None, k_reserve=0, issued_at=10, expires_at=100,
        )
        raw_receipt = receipt.canonical_payload()

        for stage in ('reserve', 'root', 'outbox', 'opening_commit', 'receipt'):
            db = root / f'crash-{stage}-{uuid.uuid4().hex}.db'
            with AegisStore(db) as store:
                store.open_round(contract, budget_bytes=10_000, k_reserve=0)
                if stage == 'opening_commit':
                    store.register_root(cid, 'S0', 1, desc, comm.root, challenge_id='ch0', sequence=1, hard_domains=(Interval(0, 32),))
                    store.reserve_budget(cid, 'act-open', 500)
            script = f"""import os, sys
from fractions import Fraction
from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_store import AegisStore
from eqee.aegis_types import Interval
db, cid, stage, rhash = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
payload = bytes.fromhex(sys.argv[5])
desc = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context='crash:S0')
comm = commit_block(desc, (24,), lambda p: bytes([p + 1]) * 16)
class CrashStore(AegisStore):
    def checkpoint(self, cur):
        if cur == stage:
            os._exit(23)
with CrashStore(db) as s:
    if stage == 'reserve':
        s.reserve_budget(cid, 'act1', 500)
    elif stage == 'root':
        s.register_root(cid, 'S0', 1, desc, comm.root, challenge_id='ch0', sequence=1, hard_domains=(Interval(0, 32),))
    elif stage == 'outbox':
        s.enqueue_outbox(cid, 'msg1', b'hello')
    elif stage == 'opening_commit':
        s.apply_opening_tx(cid, 'S0', expected_version=1, chunks=comm.chunks, action_id='act-open', spent_bytes=200, event_id='ev-open')
    elif stage == 'receipt':
        s.save_receipt(cid, generation=0, receipt_hash=rhash, parent_hash=None, payload=payload, issued_at=10, expires_at=100)
"""
            res = subprocess.run(
                [sys.executable, '-c', script, str(db), cid, stage, receipt.receipt_hash, raw_receipt.hex()],
                timeout=20, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 23, f'{stage} failed: {res.stderr}')
            with AegisStore(db) as store:
                summary = store.round_summary(cid)
                if stage == 'reserve':
                    self.assertEqual(summary['reserved_bytes'], 0)
                elif stage == 'root':
                    with self.assertRaises(ValueError):
                        store.load_frontier(cid, 'S0')
                elif stage == 'outbox':
                    self.assertEqual(store.db.execute('SELECT COUNT(*) FROM aegis_outbox').fetchone()[0], 0)
                elif stage == 'opening_commit':
                    self.assertEqual(store.load_frontier(cid, 'S0').opened_planes, 0)
                    self.assertEqual(summary['spent_bytes'], 0)
                    self.assertEqual(summary['reserved_bytes'], 500)
                elif stage == 'receipt':
                    self.assertIsNone(summary['current_receipt_hash'])
                    self.assertEqual(store.list_receipts(cid), [])
                self.assertTrue(store.verify_integrity(cid)['ok'])
