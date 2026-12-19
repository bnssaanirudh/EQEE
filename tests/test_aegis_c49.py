"""C49-C52: Signed receipts, independent replay, current vs historical, DurableRound bridge."""
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
import unittest
import uuid

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_frontier import Frontier, verify_opening
from eqee.aegis_receipts import (
    adapt_from_durable_round,
    build_receipt_from_frontiers,
    receipt_validity,
    replay_receipt_arithmetic,
    sign_receipt,
    verify_receipt,
)
from eqee.aegis_reserve import FailureUnit
from eqee.aegis_store import AegisStore
from eqee.contracts import ClientSupport
from eqee.evidence import witness
from eqee.orchestrator import DurableRound
from eqee.round_store import RoundStore
from eqee.signing import KeyRegistry, generate_private_key
from test_aegis_c41 import make_phase03_contract
from test_contracts import contract as legacy_contract


class AegisReceiptsTests(unittest.TestCase):
    def setUp(self):
        self.contract = make_phase03_contract(shard_count=2, support_each=32)
        self.units = (FailureUnit('u0', ('S0',)), FailureUnit('u1', ('S1',)))
        self.frontiers = {}
        for i in range(2):
            desc = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context=f'rc:{i}')
            comm = commit_block(desc, (24,), lambda p, idx=i: bytes([idx + 1, p + 1]) + b'\xaa' * 14)
            self.frontiers[f'S{i}'] = verify_opening(Frontier.initial(desc, comm.root), comm.chunks)
        self.key = generate_private_key()
        self.reg = KeyRegistry()
        self.reg.add('k1', self.key.public_key(), node='coord', group='g0')

    def test_sign_verify_replay_and_validity_lifecycle(self):
        r0 = build_receipt_from_frontiers(
            self.contract, self.frontiers, self.units, ('correct_count',),
            generation=0, parent_hash=None, k_reserve=0, issued_at=10, expires_at=100,
            trust_mode='authenticated',
        )
        signed0 = sign_receipt(r0, self.key, key_id='k1', node='coord', group='g0')
        self.assertTrue(verify_receipt(signed0, self.reg, expected_contract_id=self.contract.contract_id, expected_generation=0))
        self.assertTrue(replay_receipt_arithmetic(signed0, self.contract, self.frontiers, self.units, ('correct_count',)))
        # Tampered bound fails both signature AND independent arithmetic replay
        forged = replace(signed0, robust_bounds={'acc': [-99, -99]})
        self.assertFalse(verify_receipt(forged, self.reg))
        self.assertFalse(replay_receipt_arithmetic(forged, self.contract, self.frontiers, self.units, ('correct_count',)))
        # Wrong parent_hash fails verify
        self.assertFalse(verify_receipt(signed0, self.reg, expected_parent_hash='f' * 64))
        # Current head vs historical vs expired
        self.assertEqual(receipt_validity(signed0, current_head_hash=signed0.receipt_hash, current_generation=0, now=50), 'CURRENT_VALID')
        self.assertEqual(receipt_validity(signed0, current_head_hash='a' * 64, current_generation=1, now=50), 'HISTORICAL_SUPERSEDED')
        self.assertEqual(receipt_validity(signed0, current_head_hash=signed0.receipt_hash, current_generation=0, now=100), 'EXPIRED')

        # Persist chain of two receipts in AegisStore
        db_path = Path('tests/runtime') / f'rc-{uuid.uuid4().hex}.db'
        db_path.parent.mkdir(exist_ok=True)
        with AegisStore(db_path) as store:
            store.open_round(self.contract, budget_bytes=10_000, k_reserve=0)
            store.save_receipt(self.contract.contract_id, generation=0, receipt_hash=signed0.receipt_hash, parent_hash=None, payload=signed0.canonical_payload(), issued_at=10, expires_at=100)
            r1 = build_receipt_from_frontiers(
                self.contract, self.frontiers, self.units, ('correct_count',),
                generation=1, parent_hash=signed0.receipt_hash, k_reserve=0, issued_at=20, expires_at=120,
                trust_mode='authenticated',
            )
            signed1 = sign_receipt(r1, self.key, key_id='k1', node='coord', group='g0')
            store.save_receipt(self.contract.contract_id, generation=1, receipt_hash=signed1.receipt_hash, parent_hash=signed0.receipt_hash, payload=signed1.canonical_payload(), issued_at=20, expires_at=120)
            self.assertTrue(store.verify_integrity(self.contract.contract_id)['ok'])

    def test_durable_round_bridge_no_double_spend(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        legacy_db = root / f'leg-{uuid.uuid4().hex}.db'
        lc = legacy_contract(expected_support=(ClientSupport('a', 'g', 32), ClientSupport('b', 'g', 32)), byte_limit=10_000)
        lreg = KeyRegistry()
        k = generate_private_key()
        lreg.add('a', k.public_key(), node='a', group='g')
        with RoundStore(legacy_db) as rstore:
            dr = DurableRound(rstore, lc, key_registry=lreg, round_number=1, challenge='ch', reference_witness=witness(1))
            spent_before = rstore.snapshot(lc.contract_hash)['spent']
            bridge = adapt_from_durable_round(dr, contract=self.contract, now=10)
            self.assertEqual(rstore.snapshot(lc.contract_hash)['spent'], spent_before)
            self.assertFalse(bridge['deploy_authorized'])
            self.assertEqual(bridge['trust_mode'], 'research_fixture')
            self.assertEqual(bridge['registered_denominator'], 64)
