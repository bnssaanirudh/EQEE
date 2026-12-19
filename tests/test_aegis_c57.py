"""C57: Opt-in read-only /api/aegis/receipts HTTP endpoint and current vs historical view."""
from fractions import Fraction
import json
from pathlib import Path
import threading
import unittest
from urllib.request import Request, urlopen
import uuid

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frontier import Frontier, verify_opening
from eqee.aegis_receipts import build_receipt_from_frontiers
from eqee.aegis_reserve import FailureUnit
from eqee.aegis_store import AegisStore
from eqee.web import make_server
from test_aegis_c41 import make_phase03_contract


class AegisWebReceiptTests(unittest.TestCase):
    def test_unconfigured_and_configured_aegis_endpoint(self):
        # Unconfigured returns configured=False
        with make_server(0) as srv:
            port = srv.server_port
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f'http://127.0.0.1:{port}/api/aegis/receipts') as resp:
                    data = json.loads(resp.read().decode())
                    self.assertEqual(data, {'configured': False, 'receipts': []})
                with urlopen(f'http://127.0.0.1:{port}/api/health') as resp:
                    self.assertEqual(resp.status, 200)
            finally:
                srv.shutdown()

        # Configured DB distinguishes current head from historical record
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        db = root / f'web-{uuid.uuid4().hex}.db'
        contract = make_phase03_contract(shard_count=2, support_each=32)
        units = (FailureUnit('u0', ('S0',)), FailureUnit('u1', ('S1',)))
        frontiers = {}
        for i in range(2):
            d = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context=f'w:{i}')
            c = commit_block(d, (24,), lambda p, idx=i: bytes([idx + 1, p + 1]) + b'\x44' * 14)
            frontiers[f'S{i}'] = verify_opening(Frontier.initial(d, c.root), c.chunks)
        r0 = build_receipt_from_frontiers(contract, frontiers, units, ('correct_count',),
                                          generation=0, parent_hash=None, k_reserve=1, issued_at=1, expires_at=100)
        r1 = build_receipt_from_frontiers(contract, frontiers, units, ('correct_count',),
                                          generation=1, parent_hash=r0.receipt_hash, k_reserve=1, issued_at=2, expires_at=200)
        with AegisStore(db) as store:
            store.open_round(contract, budget_bytes=10_000, k_reserve=1)
            store.save_receipt(contract.contract_id, generation=0, receipt_hash=r0.receipt_hash,
                               parent_hash=None, payload=r0.canonical_payload(), issued_at=1, expires_at=100)
            store.save_receipt(contract.contract_id, generation=1, receipt_hash=r1.receipt_hash,
                               parent_hash=r0.receipt_hash, payload=r1.canonical_payload(), issued_at=2, expires_at=200)

        with make_server(0, aegis_db=db) as srv:
            port = srv.server_port
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f'http://127.0.0.1:{port}/api/aegis/receipts') as resp:
                    data = json.loads(resp.read().decode())
                    self.assertTrue(data['configured'])
                    self.assertEqual(len(data['receipts']), 2)
                    self.assertTrue(data['receipts'][0]['is_current_head'])
                    self.assertFalse(data['receipts'][1]['is_current_head'])
                    self.assertEqual(data['receipts'][0]['k_reserve'], 1)
                    self.assertFalse(data['receipts'][0]['deploy_authorized'])
                with urlopen(f'http://127.0.0.1:{port}/') as resp:
                    html = resp.read().decode()
                    self.assertIn('Aegis CERT receipts', html)
            finally:
                srv.shutdown()
