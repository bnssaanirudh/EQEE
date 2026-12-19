"""C85: Real subprocess crash test for DependencyIndexStore invalidation."""
from pathlib import Path
import subprocess
import sys
import unittest
import uuid

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_dep_index import DependencyIndexStore
from eqee.aegis_paths import EvidencePath
from eqee.aegis_types import Interval


class AegisDepCrashTests(unittest.TestCase):
    def test_crash_during_invalidation_rolls_back_cleanly(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        db = root / f'dep-crash-{uuid.uuid4().hex}.db'
        cid = 'b' * 64
        paths = (EvidencePath('pA', 'A', 1, {'f': Interval(90, 95)}, frozenset({'R'}), 'r', '1' * 64),)
        cs = (Constraint('acc', (Term('A', 'f', -1),), 80),)
        with DependencyIndexStore(db) as store:
            store.register_topology(cid, ('R',), paths, cs, field_name='f', max_failures=1)
        code = """import os, sys
from eqee.aegis_dep_index import DependencyIndexStore
class Crash(DependencyIndexStore):
    def checkpoint(self, stage):
        if stage == 'invalidated': os._exit(23)
with Crash(sys.argv[1]) as s:
    s.invalidate_domain(sys.argv[2], event_id='ev1', domain_id='R')
"""
        res = subprocess.run([sys.executable, '-c', code, str(db), cid], timeout=20, capture_output=True, text=True)
        self.assertEqual(res.returncode, 23, res.stderr)
        with DependencyIndexStore(db) as store:
            st = store.status(cid)
            self.assertEqual(st['generation'], 0)
            self.assertEqual(st['failed_domains'], [])
            self.assertEqual(st['active_paths'], ['pA'])
