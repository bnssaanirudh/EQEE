"""C41: Isolated SQLite AegisStore schema version, WAL, and immutable context."""
from fractions import Fraction
from pathlib import Path
import sqlite3
import unittest
import uuid

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_contract import EvaluationContractV1, FieldSpec, ShardSpec
from eqee.aegis_store import SCHEMA_VERSION, AegisStore
from eqee.aegis_types import Interval


def make_phase03_contract(model_hex='1' * 64, shard_count=2, support_each=32):
    shards = tuple(
        ShardSpec(
            f'S{i}',
            tuple(f'm{i}_{j:02d}' for j in range(support_each)),
            (FieldSpec('correct_count', Interval(0, support_each), Fraction(1), True),),
        )
        for i in range(shard_count)
    )
    c = Constraint('acc', tuple(Term(f'S{i}', 'correct_count', -1) for i in range(shard_count)), support_each)
    return EvaluationContractV1(
        tenant_id='t1', round_id='r1', generation=0,
        baseline_digest='0' * 64, model_digest=model_hex,
        dataset_manifest_digest='2' * 64, evaluator_digest='3' * 64,
        preprocessing_digest='4' * 64, shards=shards,
        expected_members=tuple(m for s in shards for m in s.members),
        constraints=(c,), failure_policy='single_unit', risk_horizon='h1',
        risk_budget=Fraction(0), issued_at=1, expires_at=1000,
    )


class AegisStoreInitTests(unittest.TestCase):
    def setUp(self):
        root = Path('tests/runtime'); root.mkdir(exist_ok=True)
        self.db_path = root / f'aegis-{uuid.uuid4().hex}.db'

    def test_wal_schema_version_and_context_persistence(self):
        contract = make_phase03_contract()
        with AegisStore(self.db_path) as store:
            mode = store.db.execute('PRAGMA journal_mode').fetchone()[0]
            self.assertEqual(mode.lower(), 'wal')
            self.assertEqual(store.schema_version(), SCHEMA_VERSION)
            store.open_round(contract, budget_bytes=50_000, k_reserve=1)
            # Re-open same contract identically -> OK
            store.open_round(contract, budget_bytes=50_000, k_reserve=1)
        # Restart retains context and rejects mismatch
        with AegisStore(self.db_path) as store:
            self.assertEqual(store.round_summary(contract.contract_id)['budget_bytes'], 50_000)
            with self.assertRaises(ValueError):
                store.open_round(contract, budget_bytes=99_999, k_reserve=1)
            # Legacy table absent / untouched
            tables = {r[0] for r in store.db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            self.assertNotIn('rounds', tables)
            self.assertIn('aegis_rounds', tables)
        # Incompatible schema version fails closed
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE aegis_meta SET value='999' WHERE key='schema_version'")
        conn.commit(); conn.close()
        with self.assertRaises(ValueError):
            AegisStore(self.db_path)
