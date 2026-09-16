import sqlite3
import unittest
from pathlib import Path

from eqee.persistence import SQLiteLedger


class AdvancedPersistenceTests(unittest.TestCase):
    def path(self, name):
        path = Path(__file__).parent / "runtime" / name
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(path) + suffix)
            candidate.unlink(missing_ok=True)
            self.addCleanup(candidate.unlink, missing_ok=True)
        return path

    def test_temporary_action_expires_and_compensates(self):
        ledger = SQLiteLedger(self.path("ttl.sqlite3"), {"weight": 1.0})
        ledger.apply(
            "weight", 0.25, "downweight-1", expected_version=0,
            action_kind="A3", expires_at=20,
        )
        self.assertEqual(ledger.expire(19), {"undone": (), "conflicts": ()})
        self.assertEqual(ledger.snapshot()["weight"], 0.25)
        self.assertEqual(
            ledger.expire(20),
            {"undone": ("downweight-1",), "conflicts": ()},
        )
        self.assertEqual(ledger.snapshot()["weight"], 1.0)
        ledger.close()

    def test_checkpoint_restore_and_inverse_are_atomic_and_reversible(self):
        ledger = SQLiteLedger(
            self.path("checkpoint.sqlite3"),
            {"model": "good", "bits": 32},
        )
        ledger.create_checkpoint("known-good", now=1)
        ledger.apply("model", "bad", "update-model", action_kind="A2")
        ledger.apply("bits", 16, "update-bits", action_kind="A1")
        children = ledger.restore_checkpoint("known-good", "restore-1")
        self.assertEqual(ledger.snapshot(), {"bits": 32, "model": "good"})
        self.assertEqual(len(children), 2)
        ledger.undo_checkpoint_restore("restore-1")
        self.assertEqual(ledger.snapshot(), {"bits": 16, "model": "bad"})
        self.assertTrue(ledger.verify())
        ledger.close()

    def test_invalid_mutating_action_kind_is_rejected(self):
        ledger = SQLiteLedger(self.path("kind.sqlite3"), {"value": 1})
        for kind in ("A0", "A6", "unknown"):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                ledger.apply("value", 2, kind, action_kind=kind)
        ledger.close()

    def test_opening_old_schema_performs_forward_migration(self):
        path = self.path("migration.sqlite3")
        connection = sqlite3.connect(path)
        connection.executescript(
            """
            CREATE TABLE state (
                key TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL
            );
            INSERT INTO state VALUES('value', '1', 0);
            CREATE TABLE actions (
                action_id TEXT PRIMARY KEY, key TEXT NOT NULL,
                before_value TEXT NOT NULL, after_value TEXT NOT NULL,
                applied_version INTEGER NOT NULL, undone INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                action_id TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
                before_value TEXT NOT NULL, after_value TEXT NOT NULL,
                version INTEGER NOT NULL, prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            """
        )
        connection.commit()
        connection.close()

        ledger = SQLiteLedger(path)
        ledger.apply("value", 2, "migrated", action_kind="A1")
        columns = {
            row[1] for row in ledger.connection.execute("PRAGMA table_info(actions)")
        }
        version = ledger.connection.execute("PRAGMA user_version").fetchone()[0]
        self.assertIn("action_kind", columns)
        self.assertIn("expires_at", columns)
        self.assertEqual(version, 2)
        ledger.close()

    def test_transaction_rolls_back_at_action_write_boundary(self):
        ledger = SQLiteLedger(self.path("write-boundary.sqlite3"), {"value": 1})
        ledger.connection.execute(
            """CREATE TRIGGER fail_action_write BEFORE INSERT ON actions
               BEGIN SELECT RAISE(ABORT, 'injected write failure'); END"""
        )
        with self.assertRaises(sqlite3.DatabaseError):
            ledger.apply("value", 2, "crash", action_kind="A2")
        self.assertEqual(ledger.snapshot(), {"value": 1})
        self.assertTrue(ledger.verify())
        ledger.close()

    def test_checkpoint_version_metadata_is_validated(self):
        ledger = SQLiteLedger(self.path("checkpoint-metadata.sqlite3"), {"value": 1})
        ledger.create_checkpoint("known-good", now=1)
        ledger.connection.execute(
            "UPDATE checkpoints SET versions_json=? WHERE name=?",
            ('{"value":-1}', "known-good"),
        )
        ledger.connection.commit()
        with self.assertRaises(ValueError):
            ledger.restore_checkpoint("known-good", "restore-bad-metadata")
        ledger.close()


if __name__ == "__main__":
    unittest.main()
