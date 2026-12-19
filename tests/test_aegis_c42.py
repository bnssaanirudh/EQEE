"""C42-C48: Durable roots, reservations, outbox, CAS opening, events, and repair."""
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
import unittest
import uuid

from eqee.aegis_commitment import BlockDescriptor, commit_block
from eqee.aegis_constraints import Constraint, Term, constraint_bounds
from eqee.aegis_reserve import FailureUnit, robust_evaluate
from eqee.aegis_store import AegisStore
from eqee.aegis_types import Interval
from test_aegis_c41 import make_phase03_contract


class AegisStoreOperationsTests(unittest.TestCase):
    def setUp(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        self.db_path = root / f'aegis-{uuid.uuid4().hex}.db'
        self.contract = make_phase03_contract(shard_count=3, support_each=32)
        self.cid = self.contract.contract_id
        self.comms = {}
        for i in range(3):
            desc = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context=f'ctx:S{i}:v1')
            self.comms[f'S{i}'] = commit_block(desc, (24,), lambda p, idx=i: bytes([idx + 1, p + 1]) + b'\x77' * 14)

    def test_roots_idempotency_and_stale_conflict(self):
        with AegisStore(self.db_path) as store:
            store.open_round(self.contract, budget_bytes=10_000, k_reserve=1)
            c0 = self.comms['S0']
            self.assertTrue(store.register_root(self.cid, 'S0', 1, c0.descriptor, c0.root, challenge_id='ch1', sequence=1, hard_domains=(Interval(0, 32),)))
            # Exact retry -> False (no mutation)
            self.assertFalse(store.register_root(self.cid, 'S0', 1, c0.descriptor, c0.root, challenge_id='ch1', sequence=1, hard_domains=(Interval(0, 32),)))
            # Same challenge_id with conflicting root -> reject
            with self.assertRaises(ValueError):
                store.register_root(self.cid, 'S0', 1, c0.descriptor, 'f' * 64, challenge_id='ch1', sequence=1, hard_domains=(Interval(0, 32),))
            # Stale sequence/version rejected
            with self.assertRaises(ValueError):
                store.register_root(self.cid, 'S0', 1, c0.descriptor, c0.root, challenge_id='ch2', sequence=1, hard_domains=(Interval(0, 32),))

    def test_reservations_no_spent_refund_and_outbox(self):
        with AegisStore(self.db_path) as store:
            store.open_round(self.contract, budget_bytes=100, k_reserve=0)
            self.assertTrue(store.reserve_budget(self.cid, 'act1', 60))
            self.assertFalse(store.reserve_budget(self.cid, 'act1', 60))
            # Overbooking rejected
            with self.assertRaises(ValueError):
                store.reserve_budget(self.cid, 'act2', 50)
            # Settling spent=40 keeps 40 permanently spent and releases 20 unspent reservation headroom
            store.settle_reservation(self.cid, 'act1', spent_bytes=40)
            summary = store.round_summary(self.cid)
            self.assertEqual(summary['spent_bytes'], 40)
            self.assertEqual(summary['reserved_bytes'], 40)
            # Cannot refund already spent bytes
            with self.assertRaises(ValueError):
                store.settle_reservation(self.cid, 'act1', spent_bytes=10)
            # Outbox transitions & closed round fencing
            self.assertTrue(store.enqueue_outbox(self.cid, 'msg1', b'payload1'))
            self.assertFalse(store.enqueue_outbox(self.cid, 'msg1', b'payload1'))
            with self.assertRaises(ValueError):
                store.enqueue_outbox(self.cid, 'msg1', b'different')
            store.mark_outbox(self.cid, 'msg1', 'SENT')
            store.mark_outbox(self.cid, 'msg1', 'ACK')
            store.close_round(self.cid)
            with self.assertRaises(ValueError):
                store.enqueue_outbox(self.cid, 'msg2', b'late')

    def test_cas_opening_events_quarantine_replacement_and_incremental_repair(self):
        units = tuple(FailureUnit(f'u{i}', (f'S{i}',)) for i in range(3))
        hard = {(f'S{i}', 'correct_count'): Interval(0, 32) for i in range(3)}
        with AegisStore(self.db_path) as store:
            store.open_round(self.contract, budget_bytes=20_000, k_reserve=1)
            for sid, comm in self.comms.items():
                store.register_root(self.cid, sid, 1, comm.descriptor, comm.root, challenge_id=f'ch-{sid}', sequence=1, hard_domains=(Interval(0, 32),))
            # Open S0 completely under CAS + reservation
            store.reserve_budget(self.cid, 'open-s0', 1000)
            store.apply_opening_tx(
                self.cid, 'S0', expected_version=1, chunks=self.comms['S0'].chunks,
                action_id='open-s0', spent_bytes=300, event_id='ev-open-s0',
            )
            self.assertEqual(store.effective_intervals(self.cid, 'S0'), (Interval(24, 24),))
            # Duplicate event cannot mutate again
            with self.assertRaises(ValueError):
                store.record_authorized_event(self.cid, 'ev-open-s0', 'verifier', 'S0', 1, 'OPEN', allowed_roles=('verifier',))
            # Unauthorized role rejected
            with self.assertRaises(ValueError):
                store.record_authorized_event(self.cid, 'ev-unauth', 'guest', 'S0', 2, 'QUARANTINE', allowed_roles=('verifier',))
            # Incremental bound repair equals full batch robust_evaluate
            inc = store.incremental_repair_evaluate(self.cid, self.contract, units, ('correct_count',), k=1)
            batch_cells = {
                (sid, 'correct_count'): store.effective_intervals(self.cid, sid)[0]
                for sid in ('S0', 'S1', 'S2')
            }
            batch = robust_evaluate(self.contract.constraints, batch_cells, hard, units, k=1)
            self.assertEqual(inc.robust_bounds, batch.robust_bounds)
            self.assertEqual(inc.nominal_bounds, batch.nominal_bounds)
            # Quarantine widens back to hard domain
            store.quarantine_shard(self.cid, 'S0', event_id='ev-q1', role='verifier', sequence=2, reason='witness_fault', allowed_roles=('verifier',))
            self.assertEqual(store.effective_intervals(self.cid, 'S0'), (Interval(0, 32),))
            # Replacement root version 2 rejects old version 1 proof
            d2 = BlockDescriptor(width=6, offset=0, scale=Fraction(1), count=1, context='ctx:S0:v2')
            c2 = commit_block(d2, (20,), lambda p: bytes([9, p + 1]) + b'\x88' * 14)
            store.register_root(self.cid, 'S0', 2, d2, c2.root, challenge_id='ch-S0-v2', sequence=3, hard_domains=(Interval(0, 32),))
            with self.assertRaises(ValueError):
                store.apply_opening_tx(self.cid, 'S0', expected_version=1, chunks=self.comms['S0'].chunks)
            store.apply_opening_tx(self.cid, 'S0', expected_version=2, chunks=c2.chunks)
            self.assertEqual(store.effective_intervals(self.cid, 'S0'), (Interval(20, 20),))
