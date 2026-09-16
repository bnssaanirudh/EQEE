"""SQLite-backed versioned state and reversible action ledger."""

import json
import math
from pathlib import Path
import sqlite3
from typing import Mapping

from .recovery import digest


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


class SQLiteLedger:
    def __init__(self, path: str | Path, initial_state: Mapping[str, object] | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path)
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA journal_mode = WAL")
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                version INTEGER NOT NULL CHECK(version >= 0)
            );
            CREATE TABLE IF NOT EXISTS actions (
                action_id TEXT PRIMARY KEY,
                action_kind TEXT NOT NULL DEFAULT 'A1',
                key TEXT NOT NULL,
                before_value TEXT NOT NULL,
                after_value TEXT NOT NULL,
                applied_version INTEGER NOT NULL,
                undone INTEGER NOT NULL DEFAULT 0 CHECK(undone IN (0,1)),
                expires_at REAL
            );
            CREATE TABLE IF NOT EXISTS events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                action_id TEXT NOT NULL,
                kind TEXT NOT NULL CHECK(kind IN ('apply','undo')),
                key TEXT NOT NULL,
                before_value TEXT NOT NULL,
                after_value TEXT NOT NULL,
                version INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checkpoints (
                name TEXT PRIMARY KEY,
                state_json TEXT NOT NULL,
                versions_json TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checkpoint_restores (
                parent_action_id TEXT PRIMARY KEY,
                checkpoint_name TEXT NOT NULL,
                child_ids_json TEXT NOT NULL,
                undone INTEGER NOT NULL DEFAULT 0 CHECK(undone IN (0,1))
            );
            """
        )
        self._migrate()
        count = self.connection.execute("SELECT COUNT(*) FROM state").fetchone()[0]
        if count == 0:
            if not initial_state:
                raise ValueError("initial_state is required for a new ledger")
            try:
                with self.connection:
                    self.connection.executemany(
                        "INSERT INTO state(key,value,version) VALUES(?,?,0)",
                        [(key, _json(value)) for key, value in initial_state.items()],
                    )
            except (sqlite3.Error, TypeError, ValueError) as exc:
                raise ValueError("invalid initial state") from exc
        elif initial_state is not None and dict(initial_state) != self.snapshot():
            raise ValueError("initial_state conflicts with the persisted ledger")

    def _migrate(self) -> None:
        """Forward-migrate the original ledger schema to version 2."""
        columns = {
            row[1] for row in self.connection.execute("PRAGMA table_info(actions)")
        }
        with self.connection:
            if "action_kind" not in columns:
                self.connection.execute(
                    "ALTER TABLE actions ADD COLUMN action_kind TEXT NOT NULL DEFAULT 'A1'"
                )
            if "expires_at" not in columns:
                self.connection.execute(
                    "ALTER TABLE actions ADD COLUMN expires_at REAL"
                )
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS checkpoints (
                    name TEXT PRIMARY KEY,
                    state_json TEXT NOT NULL,
                    versions_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS checkpoint_restores (
                    parent_action_id TEXT PRIMARY KEY,
                    checkpoint_name TEXT NOT NULL,
                    child_ids_json TEXT NOT NULL,
                    undone INTEGER NOT NULL DEFAULT 0 CHECK(undone IN (0,1))
                );
                PRAGMA user_version = 2;
                """
            )

    def close(self) -> None:
        self.connection.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()

    def snapshot(self) -> dict[str, object]:
        rows = self.connection.execute("SELECT key,value FROM state ORDER BY key").fetchall()
        return {key: json.loads(value) for key, value in rows}

    def _head(self) -> str:
        row = self.connection.execute(
            "SELECT event_hash FROM events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else "0" * 64

    def _append_event(
        self,
        action_id: str,
        kind: str,
        key: str,
        before_value: str,
        after_value: str,
        version: int,
    ) -> None:
        event = {
            "action_id": action_id,
            "kind": kind,
            "key": key,
            "before": json.loads(before_value),
            "after": json.loads(after_value),
            "version": version,
            "prev_hash": self._head(),
        }
        event_hash = digest(event)
        self.connection.execute(
            """INSERT INTO events(action_id,kind,key,before_value,after_value,version,prev_hash,event_hash)
               VALUES(?,?,?,?,?,?,?,?)""",
            (action_id, kind, key, before_value, after_value, version,
             event["prev_hash"], event_hash),
        )

    def apply(
        self,
        key: str,
        replacement: object,
        action_id: str,
        *,
        expected_version: int | None = None,
        action_kind: str = "A1",
        expires_at: float | None = None,
    ) -> None:
        if not key or not action_id:
            raise ValueError("key and action_id must be nonempty")
        if action_kind not in {"A1", "A2", "A3", "A4", "A5"}:
            raise ValueError("mutating action_kind must be A1 through A5")
        if expires_at is not None:
            try:
                normalized_expiry = float(expires_at)
            except (OverflowError, ValueError, TypeError) as exc:
                raise ValueError("expires_at must be finite") from exc
            if (isinstance(expires_at, bool)
                    or not isinstance(expires_at, (int, float))
                    or not math.isfinite(normalized_expiry)):
                raise ValueError("expires_at must be finite")
            expires_at = normalized_expiry
        after_value = _json(replacement)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            prior_action = self.connection.execute(
                """SELECT key,after_value,undone,action_kind,expires_at
                   FROM actions WHERE action_id=?""",
                (action_id,),
            ).fetchone()
            if prior_action:
                if prior_action != (key, after_value, 0, action_kind, expires_at):
                    raise ValueError("conflicting idempotency key")
                self.connection.commit()
                return
            row = self.connection.execute(
                "SELECT value,version FROM state WHERE key=?", (key,)
            ).fetchone()
            if row is None:
                raise ValueError("unknown state key")
            before_value, version = row
            if expected_version is not None and version != expected_version:
                raise ValueError("state version conflict")
            next_version = version + 1
            self.connection.execute(
                "UPDATE state SET value=?,version=? WHERE key=?",
                (after_value, next_version, key),
            )
            self.connection.execute(
                """INSERT INTO actions(
                       action_id,action_kind,key,before_value,after_value,
                       applied_version,expires_at
                   ) VALUES(?,?,?,?,?,?,?)""",
                (action_id, action_kind, key, before_value, after_value,
                 next_version, expires_at),
            )
            self._append_event(
                action_id, "apply", key, before_value, after_value, next_version
            )
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def undo(self, action_id: str) -> None:
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            action = self.connection.execute(
                """SELECT key,before_value,after_value,applied_version,undone
                   FROM actions WHERE action_id=?""",
                (action_id,),
            ).fetchone()
            if action is None or action[4]:
                raise ValueError("unknown or already inverted action")
            key, before_value, after_value, applied_version, _ = action
            current = self.connection.execute(
                "SELECT value,version FROM state WHERE key=?", (key,)
            ).fetchone()
            if current != (after_value, applied_version):
                raise ValueError("inverse conflicts with intervening state")
            next_version = applied_version + 1
            self.connection.execute(
                "UPDATE state SET value=?,version=? WHERE key=?",
                (before_value, next_version, key),
            )
            self.connection.execute(
                "UPDATE actions SET undone=1 WHERE action_id=?", (action_id,)
            )
            self._append_event(
                action_id, "undo", key, after_value, before_value, next_version
            )
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def expire(self, now: float) -> dict[str, tuple[str, ...]]:
        """Compensate due actions without overwriting intervening updates."""
        try:
            normalized_now = float(now)
        except (OverflowError, ValueError, TypeError) as exc:
            raise ValueError("now must be finite") from exc
        if (isinstance(now, bool) or not isinstance(now, (int, float))
                or not math.isfinite(normalized_now)):
            raise ValueError("now must be finite")
        rows = self.connection.execute(
            """SELECT action_id FROM actions
               WHERE undone=0 AND expires_at IS NOT NULL AND expires_at<=?
               ORDER BY expires_at,action_id""",
            (normalized_now,),
        ).fetchall()
        undone, conflicts = [], []
        for (action_id,) in rows:
            try:
                self.undo(action_id)
                undone.append(action_id)
            except ValueError:
                conflicts.append(action_id)
        return {"undone": tuple(undone), "conflicts": tuple(conflicts)}

    def create_checkpoint(self, name: str, *, now: float) -> None:
        if not name:
            raise ValueError("checkpoint name is required")
        try:
            normalized_now = float(now)
        except (OverflowError, ValueError, TypeError) as exc:
            raise ValueError("checkpoint time must be finite") from exc
        if (isinstance(now, bool) or not isinstance(now, (int, float))
                or not math.isfinite(normalized_now)):
            raise ValueError("checkpoint time must be finite")
        rows = self.connection.execute(
            "SELECT key,value,version FROM state ORDER BY key"
        ).fetchall()
        state = {key: json.loads(value) for key, value, _ in rows}
        versions = {key: version for key, _, version in rows}
        try:
            with self.connection:
                self.connection.execute(
                    """INSERT INTO checkpoints(name,state_json,versions_json,created_at)
                       VALUES(?,?,?,?)""",
                    (name, _json(state), _json(versions), normalized_now),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("checkpoint already exists") from exc

    def restore_checkpoint(self, name: str, action_id: str) -> tuple[str, ...]:
        """Restore all checkpoint keys in one transaction and record A4 children."""
        if not name or not action_id:
            raise ValueError("checkpoint name and action_id are required")
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            prior = self.connection.execute(
                """SELECT checkpoint_name,child_ids_json,undone
                   FROM checkpoint_restores WHERE parent_action_id=?""",
                (action_id,),
            ).fetchone()
            if prior:
                if prior[0] != name or prior[2]:
                    raise ValueError("conflicting checkpoint restore id")
                self.connection.commit()
                return tuple(json.loads(prior[1]))
            checkpoint = self.connection.execute(
                "SELECT state_json,versions_json FROM checkpoints WHERE name=?", (name,)
            ).fetchone()
            if checkpoint is None:
                raise ValueError("unknown checkpoint")
            target = json.loads(checkpoint[0])
            checkpoint_versions = json.loads(checkpoint[1])
            if (type(target) is not dict or type(checkpoint_versions) is not dict
                    or set(target) != set(checkpoint_versions)
                    or any(type(version) is not int or version < 0
                           for version in checkpoint_versions.values())):
                raise ValueError("checkpoint metadata is malformed")
            current_rows = self.connection.execute(
                "SELECT key,value,version FROM state ORDER BY key"
            ).fetchall()
            if set(target) != {row[0] for row in current_rows}:
                raise ValueError("checkpoint is incompatible with current state")

            children = []
            for key, before_value, version in current_rows:
                after_value = _json(target[key])
                if before_value == after_value:
                    continue
                child_id = f"{action_id}:{key}"
                next_version = version + 1
                self.connection.execute(
                    "UPDATE state SET value=?,version=? WHERE key=?",
                    (after_value, next_version, key),
                )
                self.connection.execute(
                    """INSERT INTO actions(
                           action_id,action_kind,key,before_value,after_value,
                           applied_version,expires_at
                       ) VALUES(?,?,?,?,?,?,NULL)""",
                    (child_id, "A4", key, before_value, after_value, next_version),
                )
                self._append_event(
                    child_id, "apply", key, before_value, after_value, next_version
                )
                children.append(child_id)
            self.connection.execute(
                """INSERT INTO checkpoint_restores(
                       parent_action_id,checkpoint_name,child_ids_json
                   ) VALUES(?,?,?)""",
                (action_id, name, _json(children)),
            )
            self.connection.commit()
            return tuple(children)
        except Exception:
            self.connection.rollback()
            raise

    def undo_checkpoint_restore(self, action_id: str) -> None:
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            parent = self.connection.execute(
                """SELECT child_ids_json,undone FROM checkpoint_restores
                   WHERE parent_action_id=?""",
                (action_id,),
            ).fetchone()
            if parent is None or parent[1]:
                raise ValueError("unknown or already inverted checkpoint restore")
            children = tuple(json.loads(parent[0]))
            actions = []
            for child_id in reversed(children):
                action = self.connection.execute(
                    """SELECT key,before_value,after_value,applied_version,undone
                       FROM actions WHERE action_id=?""",
                    (child_id,),
                ).fetchone()
                if action is None or action[4]:
                    raise ValueError("checkpoint child is missing or already inverted")
                key, before, after, version, _ = action
                current = self.connection.execute(
                    "SELECT value,version FROM state WHERE key=?", (key,)
                ).fetchone()
                if current != (after, version):
                    raise ValueError("checkpoint inverse conflicts with intervening state")
                actions.append((child_id, key, before, after, version))
            for child_id, key, before, after, version in actions:
                next_version = version + 1
                self.connection.execute(
                    "UPDATE state SET value=?,version=? WHERE key=?",
                    (before, next_version, key),
                )
                self.connection.execute(
                    "UPDATE actions SET undone=1 WHERE action_id=?", (child_id,)
                )
                self._append_event(
                    child_id, "undo", key, after, before, next_version
                )
            self.connection.execute(
                "UPDATE checkpoint_restores SET undone=1 WHERE parent_action_id=?",
                (action_id,),
            )
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def verify(self) -> bool:
        previous = "0" * 64
        rows = self.connection.execute(
            """SELECT action_id,kind,key,before_value,after_value,version,prev_hash,event_hash
               FROM events ORDER BY sequence"""
        ).fetchall()
        for action_id, kind, key, before_value, after_value, version, prev_hash, event_hash in rows:
            event = {
                "action_id": action_id,
                "kind": kind,
                "key": key,
                "before": json.loads(before_value),
                "after": json.loads(after_value),
                "version": version,
                "prev_hash": prev_hash,
            }
            if prev_hash != previous or digest(event) != event_hash:
                return False
            previous = event_hash
        return True
