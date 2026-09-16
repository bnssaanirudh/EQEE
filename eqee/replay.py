"""Durable monotonic replay window for admitted node sequences."""

from pathlib import Path
import math
import sqlite3


class SQLiteReplayWindow:
    def __init__(self, path: str | Path, *, ttl_seconds: float = 3600.0):
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise ValueError("ttl_seconds must be numeric")
        try:
            self.ttl_seconds = float(ttl_seconds)
        except (OverflowError, ValueError) as exc:
            raise ValueError("ttl_seconds must be finite and positive") from exc
        if not math.isfinite(self.ttl_seconds) or self.ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be finite and positive")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.execute("PRAGMA journal_mode = WAL")
        self.connection.execute(
            """CREATE TABLE IF NOT EXISTS replay_window (
                   node TEXT NOT NULL,
                   round_id INTEGER NOT NULL,
                   max_sequence INTEGER NOT NULL,
                   expires_at REAL NOT NULL,
                   PRIMARY KEY(node, round_id)
               )"""
        )
        self.connection.commit()

    def close(self) -> None:
        self.connection.close()

    def admit(
        self, node: str, *, round_id: int, sequence: int, now: float
    ) -> bool:
        if type(node) is not str or not node or type(round_id) is not int or not 1 <= round_id < 2**63:
            raise ValueError("invalid replay identity or round")
        if type(sequence) is not int or not 1 <= sequence < 2**63:
            raise ValueError("sequence must be a positive integer")
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise ValueError("now must be finite")
        try:
            now = float(now)
        except (OverflowError, ValueError) as exc:
            raise ValueError("now must be finite") from exc
        if not math.isfinite(now):
            raise ValueError("now must be finite")
        if not math.isfinite(now + self.ttl_seconds):
            raise ValueError("replay expiry must be finite")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute(
                """SELECT max_sequence,expires_at FROM replay_window
                   WHERE node=? AND round_id=?""",
                (node, round_id),
            ).fetchone()
            if row and row[1] > now and sequence <= row[0]:
                self.connection.rollback()
                return False
            self.connection.execute(
                """INSERT INTO replay_window(node,round_id,max_sequence,expires_at)
                   VALUES(?,?,?,?)
                   ON CONFLICT(node,round_id) DO UPDATE SET
                     max_sequence=excluded.max_sequence,
                     expires_at=excluded.expires_at""",
                (node, round_id, sequence, now + self.ttl_seconds),
            )
            self.connection.commit()
            return True
        except Exception:
            self.connection.rollback()
            raise
