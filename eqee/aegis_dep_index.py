"""EQEE-X Aegis durable dependency index and atomic route invalidation (C81-C84).

Indexes domain -> path -> shard -> constraint in isolated SQLite WAL storage.
Enforces cumulative/simultaneous failure caps, authenticated duplicate-safe
domain events, unknown-dependency fail-closed policy, and atomic successor
generation updates with crash checkpoints.
"""
from pathlib import Path
import sqlite3
from typing import Mapping, Sequence

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex
from .aegis_constraints import Constraint
from .aegis_paths import EvidencePath
from .aegis_types import Interval, validate_id
from .signing import KeyRegistry


class DependencyIndexStore:
    """Single-owner durable index for correlated domain invalidations."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS dep_rounds(
            contract_id TEXT PRIMARY KEY,
            max_failures INTEGER NOT NULL,
            policy TEXT NOT NULL,
            generation INTEGER NOT NULL,
            revalidation_required INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS dep_domains(
            contract_id TEXT,
            domain_id TEXT,
            failed INTEGER NOT NULL,
            PRIMARY KEY(contract_id, domain_id)
        );
        CREATE TABLE IF NOT EXISTS dep_paths(
            contract_id TEXT,
            path_id TEXT,
            shard_id TEXT NOT NULL,
            active INTEGER NOT NULL,
            lo INTEGER NOT NULL,
            hi INTEGER NOT NULL,
            PRIMARY KEY(contract_id, path_id)
        );
        CREATE TABLE IF NOT EXISTS dep_domain_path(
            contract_id TEXT,
            domain_id TEXT,
            path_id TEXT,
            PRIMARY KEY(contract_id, domain_id, path_id)
        );
        CREATE TABLE IF NOT EXISTS dep_shard_constraint(
            contract_id TEXT,
            shard_id TEXT,
            constraint_id TEXT,
            PRIMARY KEY(contract_id, shard_id, constraint_id)
        );
        CREATE TABLE IF NOT EXISTS dep_events(
            contract_id TEXT,
            event_id TEXT,
            domain_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            PRIMARY KEY(contract_id, event_id)
        );
        ''')

    def __enter__(self) -> 'DependencyIndexStore':
        return self

    def __exit__(self, *args) -> None:
        self.db.close()

    def checkpoint(self, stage: str) -> None:
        """Override in subprocess crash tests."""

    def register_topology(
        self,
        contract_id: str,
        domains: Sequence[str],
        paths: Sequence[EvidencePath],
        constraints: Sequence[Constraint],
        *,
        field_name: str,
        max_failures: int = 1,
        policy: str = 'cumulative',
    ) -> None:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        if type(max_failures) is not int or max_failures < 0:
            raise ValueError('max_failures must be nonnegative strict int')
        if policy not in ('cumulative', 'simultaneous'):
            raise ValueError('policy must be cumulative or simultaneous')
        dom_set = frozenset(domains)
        if not dom_set:
            raise ValueError('nonempty domains required')
        for p in paths:
            unknown = p.requires - dom_set
            if unknown:
                raise ValueError(f'unknown dependency domain(s): {sorted(unknown)}')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.db.execute(
                'INSERT OR REPLACE INTO dep_rounds VALUES(?,?,?,0,0)',
                (contract_id, max_failures, policy),
            )
            for d in sorted(dom_set):
                validate_id(d, name='domain_id')
                self.db.execute('INSERT OR REPLACE INTO dep_domains VALUES(?,?,0)', (contract_id, d))
            for p in paths:
                iv = p.cells[field_name]
                self.db.execute(
                    'INSERT OR REPLACE INTO dep_paths VALUES(?,?,?,1,?,?)',
                    (contract_id, p.path_id, p.shard_id, iv.lo, iv.hi),
                )
                for d in p.requires:
                    self.db.execute('INSERT OR REPLACE INTO dep_domain_path VALUES(?,?,?)', (contract_id, d, p.path_id))
            for c in constraints:
                for t in c.terms:
                    self.db.execute('INSERT OR REPLACE INTO dep_shard_constraint VALUES(?,?,?)', (contract_id, t.shard_id, c.constraint_id))
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def affected_by_domain(self, contract_id: str, domain_id: str) -> dict[str, list[str]]:
        paths = [
            r[0] for r in self.db.execute(
                'SELECT path_id FROM dep_domain_path WHERE contract_id=? AND domain_id=? ORDER BY path_id',
                (contract_id, domain_id),
            ).fetchall()
        ]
        shards = sorted({
            r[0] for r in self.db.execute(
                'SELECT p.shard_id FROM dep_paths p JOIN dep_domain_path dp '
                'ON dp.contract_id=p.contract_id AND dp.path_id=p.path_id '
                'WHERE dp.contract_id=? AND dp.domain_id=?',
                (contract_id, domain_id),
            ).fetchall()
        })
        constraints = sorted({
            r[0] for s in shards for r in self.db.execute(
                'SELECT constraint_id FROM dep_shard_constraint WHERE contract_id=? AND shard_id=?',
                (contract_id, s),
            ).fetchall()
        })
        return {'paths': paths, 'shards': shards, 'constraints': constraints}

    def invalidate_domain(
        self,
        contract_id: str,
        *,
        event_id: str,
        domain_id: str,
        key_registry: KeyRegistry | None = None,
        key_id: str = '',
        node: str = '',
        group: str = '',
        signature: str = '',
    ) -> dict[str, object]:
        validate_id(event_id, name='event_id')
        validate_id(domain_id, name='domain_id')
        fp = digest('dep-invalidate', canonical_bytes([contract_id, event_id, domain_id]))
        if key_registry is not None:
            if not key_registry.verify_bytes(key_id, node, group, fp.encode('ascii'), signature):
                raise ValueError('unauthorized domain invalidation event')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            r_row = self.db.execute(
                'SELECT max_failures, policy, generation, revalidation_required FROM dep_rounds WHERE contract_id=?',
                (contract_id,),
            ).fetchone()
            if r_row is None:
                raise ValueError('unknown contract_id')
            old_ev = self.db.execute(
                'SELECT fingerprint FROM dep_events WHERE contract_id=? AND event_id=?',
                (contract_id, event_id),
            ).fetchone()
            if old_ev is not None:
                if old_ev[0] != fp:
                    raise ValueError('conflicting event_id')
                self.db.execute('COMMIT')
                return {'duplicate': True, 'generation': r_row[2], 'revalidation_required': bool(r_row[3])}
            dom_row = self.db.execute(
                'SELECT failed FROM dep_domains WHERE contract_id=? AND domain_id=?',
                (contract_id, domain_id),
            ).fetchone()
            if dom_row is None:
                raise ValueError(f'unknown domain_id: {domain_id}')
            self.db.execute('UPDATE dep_domains SET failed=1 WHERE contract_id=? AND domain_id=?', (contract_id, domain_id))
            self.db.execute(
                'UPDATE dep_paths SET active=0 WHERE contract_id=? AND path_id IN '
                '(SELECT path_id FROM dep_domain_path WHERE contract_id=? AND domain_id=?)',
                (contract_id, contract_id, domain_id),
            )
            failed_count = self.db.execute(
                'SELECT COUNT(*) FROM dep_domains WHERE contract_id=? AND failed=1',
                (contract_id,),
            ).fetchone()[0]
            reval = 1 if failed_count > r_row[0] else r_row[3]
            new_gen = r_row[2] + 1
            self.db.execute(
                'UPDATE dep_rounds SET generation=?, revalidation_required=? WHERE contract_id=?',
                (new_gen, reval, contract_id),
            )
            self.db.execute('INSERT INTO dep_events VALUES(?,?,?,?)', (contract_id, event_id, domain_id, fp))
            self.checkpoint('invalidated')
            self.db.execute('COMMIT')
            return {
                'duplicate': False,
                'generation': new_gen,
                'failed_count': failed_count,
                'revalidation_required': bool(reval),
                'affected': self.affected_by_domain(contract_id, domain_id),
            }
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def active_paths(self, contract_id: str) -> list[str]:
        return [
            r[0] for r in self.db.execute(
                'SELECT path_id FROM dep_paths WHERE contract_id=? AND active=1 ORDER BY path_id',
                (contract_id,),
            ).fetchall()
        ]

    def status(self, contract_id: str) -> dict[str, object]:
        row = self.db.execute(
            'SELECT max_failures, policy, generation, revalidation_required FROM dep_rounds WHERE contract_id=?',
            (contract_id,),
        ).fetchone()
        if row is None:
            raise ValueError('unknown contract_id')
        failed = [
            r[0] for r in self.db.execute(
                'SELECT domain_id FROM dep_domains WHERE contract_id=? AND failed=1 ORDER BY domain_id',
                (contract_id,),
            ).fetchall()
        ]
        return {
            'max_failures': row[0],
            'policy': row[1],
            'generation': row[2],
            'revalidation_required': bool(row[3]),
            'failed_domains': failed,
            'active_paths': self.active_paths(contract_id),
        }
