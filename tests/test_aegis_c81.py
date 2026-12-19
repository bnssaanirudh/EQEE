"""C81-C84: Durable dependency index, cumulative policy, authenticated events, topology."""
from pathlib import Path
import unittest
import uuid

from eqee.aegis_canonical import canonical_bytes, digest
from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_dep_index import DependencyIndexStore
from eqee.aegis_paths import EvidencePath
from eqee.aegis_types import Interval
from eqee.signing import KeyRegistry, generate_private_key


class AegisDepIndexTests(unittest.TestCase):
    def setUp(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        self.db = root / f'dep-{uuid.uuid4().hex}.db'
        self.cid = 'a' * 64
        lin = '1' * 64
        self.paths = (
            EvidencePath('pA', 'A', 1, {'f': Interval(92, 94)}, frozenset({'R'}), 'run-r', lin),
            EvidencePath('pB', 'B', 1, {'f': Interval(92, 94)}, frozenset({'R'}), 'run-r', lin),
            EvidencePath('pC', 'C', 1, {'f': Interval(94, 96)}, frozenset({'Q'}), 'run-q', lin),
        )
        self.constraints = (Constraint('acc', (Term('A', 'f', -1), Term('B', 'f', -1), Term('C', 'f', -1)), 180),)

    def test_invalidation_scope_duplicates_auth_and_over_policy(self):
        key = generate_private_key()
        reg = KeyRegistry(); reg.add('ops', key.public_key(), node='ops', group='g0')
        with DependencyIndexStore(self.db) as store:
            store.register_topology(self.cid, ('R', 'Q'), self.paths, self.constraints, field_name='f', max_failures=1)
            # Unknown dependency fails closed
            with self.assertRaises(ValueError):
                store.register_topology(self.cid, ('R',), self.paths, self.constraints, field_name='f')
            # Unauthorized event rejected
            with self.assertRaises(ValueError):
                store.invalidate_domain(self.cid, event_id='evR', domain_id='R', key_registry=reg, key_id='ops', node='ops', group='g0', signature='00' * 64)
            fp_r = digest('dep-invalidate', canonical_bytes([self.cid, 'evR', 'R'])).encode('ascii')
            sig_r = key.sign(fp_r).hex()
            res = store.invalidate_domain(self.cid, event_id='evR', domain_id='R', key_registry=reg, key_id='ops', node='ops', group='g0', signature=sig_r)
            self.assertEqual(res['affected']['shards'], ['A', 'B'])
            self.assertEqual(res['affected']['paths'], ['pA', 'pB'])
            self.assertFalse(res['revalidation_required'])
            self.assertEqual(store.active_paths(self.cid), ['pC'])
            # Duplicate event does NOT double-decrement or bump generation
            dup = store.invalidate_domain(self.cid, event_id='evR', domain_id='R', key_registry=reg, key_id='ops', node='ops', group='g0', signature=sig_r)
            self.assertTrue(dup['duplicate'])
            self.assertEqual(dup['generation'], 1)
            # Second domain failure exceeds max_failures=1 -> revalidation_required=True
            res_q = store.invalidate_domain(self.cid, event_id='evQ', domain_id='Q')
            self.assertTrue(res_q['revalidation_required'])
            self.assertEqual(store.active_paths(self.cid), [])
