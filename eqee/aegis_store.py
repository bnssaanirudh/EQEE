"""EQEE-X Aegis isolated durable SQLite store (Phase 03: C41-C48, C55-C56).

Uses schema_version=1 in WAL + synchronous=FULL mode with dedicated aegis_*
tables so legacy RoundStore databases remain untouched. Single-owner semantics
are required; crash checkpoints support deterministic subprocess exit testing.
"""
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Sequence

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex, parse_canonical
from .aegis_commitment import BlockDescriptor, PlaneChunk
from .aegis_contract import EvaluationContractV1
from .aegis_frontier import Frontier, verify_opening
from .aegis_reserve import FailureUnit, MultiConstraintReserveResult, robust_evaluate
from .aegis_types import Interval, intersect, validate_id

SCHEMA_VERSION = 1
_OUTBOX_TRANSITIONS = {
    'PENDING': frozenset({'SENT', 'ERROR'}),
    'SENT': frozenset({'ACK', 'ERROR'}),
    'ERROR': frozenset({'PENDING', 'SENT'}),
    'ACK': frozenset(),
}


def _nonneg_int(value: object, name: str) -> int:
    if type(value) is not int or not (0 <= value < 2**63):
        raise ValueError(f'{name} must be a nonnegative signed64 strict int')
    return value


def _pos_int(value: object, name: str) -> int:
    if type(value) is not int or not (1 <= value < 2**63):
        raise ValueError(f'{name} must be a positive signed64 strict int')
    return value


class AegisStore:
    """Single-owner durable CERT state store with transactional CAS and outbox."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS aegis_meta(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS aegis_rounds(
            contract_id TEXT PRIMARY KEY,
            context BLOB NOT NULL,
            budget_bytes INTEGER NOT NULL,
            reserved_bytes INTEGER NOT NULL,
            spent_bytes INTEGER NOT NULL,
            closed INTEGER NOT NULL,
            generation INTEGER NOT NULL,
            k_reserve INTEGER NOT NULL,
            current_receipt_hash TEXT
        );
        CREATE TABLE IF NOT EXISTS aegis_roots(
            contract_id TEXT,
            shard_id TEXT,
            version INTEGER NOT NULL,
            descriptor_json BLOB NOT NULL,
            root TEXT NOT NULL,
            opened_planes INTEGER NOT NULL,
            next_digest BLOB NOT NULL,
            prefixes_json TEXT NOT NULL,
            hard_domains_json TEXT NOT NULL,
            quarantined INTEGER NOT NULL,
            reason TEXT NOT NULL,
            PRIMARY KEY(contract_id, shard_id)
        );
        CREATE TABLE IF NOT EXISTS aegis_challenges(
            contract_id TEXT,
            challenge_id TEXT,
            shard_id TEXT NOT NULL,
            sequence INTEGER NOT NULL,
            fingerprint TEXT NOT NULL,
            PRIMARY KEY(contract_id, challenge_id),
            UNIQUE(contract_id, shard_id, sequence)
        );
        CREATE TABLE IF NOT EXISTS aegis_reservations(
            contract_id TEXT,
            action_id TEXT,
            reserved_bytes INTEGER NOT NULL,
            spent_bytes INTEGER NOT NULL,
            status TEXT NOT NULL,
            PRIMARY KEY(contract_id, action_id)
        );
        CREATE TABLE IF NOT EXISTS aegis_outbox(
            contract_id TEXT,
            action_id TEXT,
            payload BLOB NOT NULL,
            fingerprint TEXT NOT NULL,
            status TEXT NOT NULL,
            attempts INTEGER NOT NULL,
            PRIMARY KEY(contract_id, action_id)
        );
        CREATE TABLE IF NOT EXISTS aegis_events(
            contract_id TEXT,
            event_id TEXT,
            role TEXT NOT NULL,
            shard_id TEXT NOT NULL,
            sequence INTEGER NOT NULL,
            kind TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            PRIMARY KEY(contract_id, event_id)
        );
        CREATE TABLE IF NOT EXISTS aegis_receipts(
            contract_id TEXT,
            generation INTEGER NOT NULL,
            receipt_hash TEXT NOT NULL UNIQUE,
            parent_hash TEXT,
            payload BLOB NOT NULL,
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            PRIMARY KEY(contract_id, generation)
        );
        ''')
        row = self.db.execute("SELECT value FROM aegis_meta WHERE key='schema_version'").fetchone()
        if row is None:
            self.db.execute("INSERT INTO aegis_meta VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
        elif row[0] != str(SCHEMA_VERSION):
            self.db.close()
            raise ValueError(f'incompatible aegis schema_version: {row[0]}')

    def __enter__(self) -> 'AegisStore':
        return self

    def __exit__(self, *args) -> None:
        self.db.close()

    def checkpoint(self, stage: str) -> None:
        """Override in subprocess crash tests to force os._exit at stage boundary."""

    def schema_version(self) -> int:
        row = self.db.execute("SELECT value FROM aegis_meta WHERE key='schema_version'").fetchone()
        return int(row[0])

    def open_round(self, contract: EvaluationContractV1, *, budget_bytes: int, k_reserve: int = 0) -> None:
        if type(contract) is not EvaluationContractV1:
            raise ValueError('EvaluationContractV1 required')
        _nonneg_int(budget_bytes, 'budget_bytes')
        _nonneg_int(k_reserve, 'k_reserve')
        ctx = canonical_bytes(contract.to_dict())
        cid = contract.contract_id
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT context, budget_bytes, k_reserve FROM aegis_rounds WHERE contract_id=?',
                (cid,),
            ).fetchone()
            if row is not None:
                if row[0] != ctx or row[1] != budget_bytes or row[2] != k_reserve:
                    raise ValueError('round context, budget, or reserve conflict')
                self.db.execute('COMMIT')
                return
            self.db.execute(
                'INSERT INTO aegis_rounds VALUES(?,?,?,?,?,0,-1,?,NULL)',
                (cid, ctx, budget_bytes, 0, 0, k_reserve),
            )
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def round_summary(self, contract_id: str) -> dict[str, object]:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        row = self.db.execute(
            'SELECT budget_bytes, reserved_bytes, spent_bytes, closed, generation, k_reserve, current_receipt_hash '
            'FROM aegis_rounds WHERE contract_id=?',
            (contract_id,),
        ).fetchone()
        if row is None:
            raise ValueError('unknown contract_id')
        return dict(zip(
            ('budget_bytes', 'reserved_bytes', 'spent_bytes', 'closed', 'generation', 'k_reserve', 'current_receipt_hash'),
            row,
        ))

    def load_contract(self, contract_id: str) -> EvaluationContractV1:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        row = self.db.execute('SELECT context FROM aegis_rounds WHERE contract_id=?', (contract_id,)).fetchone()
        if row is None:
            raise ValueError('unknown contract_id')
        return EvaluationContractV1.from_dict(parse_canonical(row[0]))

    def close_round(self, contract_id: str) -> None:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        cur = self.db.execute('UPDATE aegis_rounds SET closed=1 WHERE contract_id=?', (contract_id,))
        if cur.rowcount != 1:
            raise ValueError('unknown contract_id')

    def register_root(
        self,
        contract_id: str,
        shard_id: str,
        version: int,
        descriptor: BlockDescriptor,
        root: str,
        *,
        challenge_id: str,
        sequence: int,
        hard_domains: Sequence[Interval],
    ) -> bool:
        if not is_sha256_hex(contract_id) or not is_sha256_hex(root):
            raise ValueError('invalid digest')
        validate_id(shard_id, name='shard_id')
        validate_id(challenge_id, name='challenge_id')
        _pos_int(version, 'version')
        _pos_int(sequence, 'sequence')
        if type(descriptor) is not BlockDescriptor:
            raise ValueError('BlockDescriptor required')
        domains = tuple(hard_domains)
        if len(domains) != descriptor.count or any(type(d) is not Interval for d in domains):
            raise ValueError('hard_domains must match descriptor.count')
        desc_bytes = canonical_bytes(descriptor.to_dict())
        dom_json = canonical_bytes([d.to_list() for d in domains]).decode('utf-8')
        fp = digest('aegis-root', canonical_bytes([shard_id, version, root, sequence, descriptor.to_dict(), [d.to_list() for d in domains]]))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            r_row = self.db.execute('SELECT closed FROM aegis_rounds WHERE contract_id=?', (contract_id,)).fetchone()
            if r_row is None:
                raise ValueError('unknown contract_id')
            old_ch = self.db.execute(
                'SELECT fingerprint FROM aegis_challenges WHERE contract_id=? AND challenge_id=?',
                (contract_id, challenge_id),
            ).fetchone()
            if old_ch is not None:
                if old_ch[0] != fp:
                    raise ValueError('conflicting challenge_id reuse')
                self.db.execute('COMMIT')
                return False
            if r_row[0]:
                raise ValueError('closed round')
            old_root = self.db.execute(
                'SELECT version FROM aegis_roots WHERE contract_id=? AND shard_id=?',
                (contract_id, shard_id),
            ).fetchone()
            if old_root is not None and version <= old_root[0]:
                raise ValueError('stale or duplicate root version')
            seq_row = self.db.execute(
                'SELECT MAX(sequence) FROM aegis_challenges WHERE contract_id=? AND shard_id=?',
                (contract_id, shard_id),
            ).fetchone()
            if seq_row[0] is not None and sequence <= seq_row[0]:
                raise ValueError('stale or duplicate sequence')
            prefixes_json = canonical_bytes([0] * descriptor.count).decode('utf-8')
            self.db.execute(
                'INSERT INTO aegis_challenges VALUES(?,?,?,?,?)',
                (contract_id, challenge_id, shard_id, sequence, fp),
            )
            self.db.execute(
                'INSERT OR REPLACE INTO aegis_roots VALUES(?,?,?,?,?,0,?,?,?,0,\'\')',
                (contract_id, shard_id, version, desc_bytes, root, bytes.fromhex(root), prefixes_json, dom_json),
            )
            self.checkpoint('root')
            self.db.execute('COMMIT')
            return True
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def reserve_budget(self, contract_id: str, action_id: str, amount: int) -> bool:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        validate_id(action_id, name='action_id')
        _nonneg_int(amount, 'amount')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT budget_bytes, reserved_bytes, closed FROM aegis_rounds WHERE contract_id=?',
                (contract_id,),
            ).fetchone()
            if row is None:
                raise ValueError('unknown contract_id')
            old = self.db.execute(
                'SELECT reserved_bytes, status FROM aegis_reservations WHERE contract_id=? AND action_id=?',
                (contract_id, action_id),
            ).fetchone()
            if old is not None:
                if old[0] != amount:
                    raise ValueError('conflicting reservation amount')
                self.db.execute('COMMIT')
                return False
            if row[2]:
                raise ValueError('closed round')
            if row[1] + amount > row[0]:
                raise ValueError('budget reservation exceeded')
            self.db.execute(
                'UPDATE aegis_rounds SET reserved_bytes=reserved_bytes+? WHERE contract_id=?',
                (amount, contract_id),
            )
            self.db.execute(
                "INSERT INTO aegis_reservations VALUES(?,?,?,0,'RESERVED')",
                (contract_id, action_id, amount),
            )
            self.checkpoint('reserve')
            self.db.execute('COMMIT')
            return True
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def settle_reservation(self, contract_id: str, action_id: str, *, spent_bytes: int) -> None:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        validate_id(action_id, name='action_id')
        _nonneg_int(spent_bytes, 'spent_bytes')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            res = self.db.execute(
                'SELECT reserved_bytes, spent_bytes, status FROM aegis_reservations WHERE contract_id=? AND action_id=?',
                (contract_id, action_id),
            ).fetchone()
            if res is None:
                raise ValueError('unknown reservation')
            reserved, old_spent, status = res
            if spent_bytes > reserved:
                raise ValueError('spent_bytes exceeds reserved_bytes')
            if status == 'SETTLED':
                if spent_bytes != old_spent:
                    raise ValueError('cannot refund or alter already settled spent_bytes')
                self.db.execute('COMMIT')
                return
            if spent_bytes < old_spent:
                raise ValueError('cannot refund already spent bytes')
            release = reserved - spent_bytes
            self.db.execute(
                'UPDATE aegis_rounds SET reserved_bytes=reserved_bytes-?, spent_bytes=spent_bytes+? WHERE contract_id=?',
                (release, spent_bytes - old_spent, contract_id),
            )
            self.db.execute(
                "UPDATE aegis_reservations SET spent_bytes=?, status='SETTLED' WHERE contract_id=? AND action_id=?",
                (spent_bytes, contract_id, action_id),
            )
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def enqueue_outbox(self, contract_id: str, action_id: str, payload: bytes) -> bool:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        validate_id(action_id, name='action_id')
        if type(payload) is not bytes or len(payload) > 1_048_576:
            raise ValueError('outbox payload must be bounded bytes')
        fp = digest('aegis-outbox', payload)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT closed FROM aegis_rounds WHERE contract_id=?', (contract_id,)).fetchone()
            if row is None:
                raise ValueError('unknown contract_id')
            old = self.db.execute(
                'SELECT fingerprint FROM aegis_outbox WHERE contract_id=? AND action_id=?',
                (contract_id, action_id),
            ).fetchone()
            if old is not None:
                if old[0] != fp:
                    raise ValueError('conflicting outbox action_id')
                self.db.execute('COMMIT')
                return False
            if row[0]:
                raise ValueError('closed round cannot enqueue new outbox work')
            self.db.execute(
                "INSERT INTO aegis_outbox VALUES(?,?,?,?,'PENDING',0)",
                (contract_id, action_id, payload, fp),
            )
            self.checkpoint('outbox')
            self.db.execute('COMMIT')
            return True
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def mark_outbox(self, contract_id: str, action_id: str, status: str) -> None:
        if status not in _OUTBOX_TRANSITIONS:
            raise ValueError(f'invalid outbox status: {status}')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT status, attempts FROM aegis_outbox WHERE contract_id=? AND action_id=?',
                (contract_id, action_id),
            ).fetchone()
            if row is None:
                raise ValueError('unknown outbox action')
            cur_status, attempts = row
            if cur_status == status:
                self.db.execute('COMMIT')
                return
            if status not in _OUTBOX_TRANSITIONS[cur_status]:
                raise ValueError(f'illegal outbox transition {cur_status} -> {status}')
            inc = 1 if status == 'SENT' else 0
            self.db.execute(
                'UPDATE aegis_outbox SET status=?, attempts=? WHERE contract_id=? AND action_id=?',
                (status, attempts + inc, contract_id, action_id),
            )
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def _row_to_frontier(self, row) -> tuple[int, Frontier, tuple[Interval, ...], bool]:
        version, desc_json, root, opened, next_dig, pref_json, dom_json, quarantined, _ = row
        desc = BlockDescriptor.from_dict(parse_canonical(desc_json))
        prefixes = tuple(parse_canonical(pref_json.encode('utf-8')))
        hard = tuple(Interval(d[0], d[1]) for d in parse_canonical(dom_json.encode('utf-8')))
        frontier = Frontier(desc, root, opened, next_dig, prefixes, trust_eligible=True)
        return version, frontier, hard, bool(quarantined)

    def load_frontier(self, contract_id: str, shard_id: str) -> Frontier:
        row = self.db.execute(
            'SELECT version, descriptor_json, root, opened_planes, next_digest, prefixes_json, hard_domains_json, quarantined, reason '
            'FROM aegis_roots WHERE contract_id=? AND shard_id=?',
            (contract_id, shard_id),
        ).fetchone()
        if row is None:
            raise ValueError('unknown shard root')
        return self._row_to_frontier(row)[1]

    def effective_intervals(self, contract_id: str, shard_id: str) -> tuple[Interval, ...]:
        row = self.db.execute(
            'SELECT version, descriptor_json, root, opened_planes, next_digest, prefixes_json, hard_domains_json, quarantined, reason '
            'FROM aegis_roots WHERE contract_id=? AND shard_id=?',
            (contract_id, shard_id),
        ).fetchone()
        if row is None:
            raise ValueError('unknown shard root')
        _, frontier, hard, quarantined = self._row_to_frontier(row)
        if quarantined:
            return hard
        return tuple(intersect(iv, dom) for iv, dom in zip(frontier.intervals, hard))

    def apply_opening_tx(
        self,
        contract_id: str,
        shard_id: str,
        *,
        expected_version: int,
        chunks: Sequence[PlaneChunk],
        action_id: str | None = None,
        spent_bytes: int = 0,
        event_id: str | None = None,
    ) -> Frontier:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        validate_id(shard_id, name='shard_id')
        _pos_int(expected_version, 'expected_version')
        _nonneg_int(spent_bytes, 'spent_bytes')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            r_row = self.db.execute('SELECT closed FROM aegis_rounds WHERE contract_id=?', (contract_id,)).fetchone()
            if r_row is None or r_row[0]:
                raise ValueError('unknown or closed round')
            if event_id is not None:
                validate_id(event_id, name='event_id')
                ev = self.db.execute(
                    'SELECT 1 FROM aegis_events WHERE contract_id=? AND event_id=?',
                    (contract_id, event_id),
                ).fetchone()
                if ev is not None:
                    raise ValueError('duplicate event_id')
            row = self.db.execute(
                'SELECT version, descriptor_json, root, opened_planes, next_digest, prefixes_json, hard_domains_json, quarantined, reason '
                'FROM aegis_roots WHERE contract_id=? AND shard_id=?',
                (contract_id, shard_id),
            ).fetchone()
            if row is None:
                raise ValueError('unknown shard root')
            version, frontier, hard, quarantined = self._row_to_frontier(row)
            if version != expected_version:
                raise ValueError('stale opening version rejected by CAS')
            if quarantined:
                raise ValueError('shard is quarantined')
            updated = verify_opening(frontier, chunks)
            for iv, dom in zip(updated.intervals, hard):
                intersect(iv, dom)
            if action_id is not None:
                res = self.db.execute(
                    'SELECT reserved_bytes, spent_bytes, status FROM aegis_reservations WHERE contract_id=? AND action_id=?',
                    (contract_id, action_id),
                ).fetchone()
                if res is None or res[2] == 'SETTLED':
                    raise ValueError('missing or already settled reservation')
                if spent_bytes > res[0]:
                    raise ValueError('spent_bytes exceeds reserved_bytes')
                release = res[0] - spent_bytes
                self.db.execute(
                    'UPDATE aegis_rounds SET reserved_bytes=reserved_bytes-?, spent_bytes=spent_bytes+? WHERE contract_id=?',
                    (release, spent_bytes - res[1], contract_id),
                )
                self.db.execute(
                    "UPDATE aegis_reservations SET spent_bytes=?, status='SETTLED' WHERE contract_id=? AND action_id=?",
                    (spent_bytes, contract_id, action_id),
                )
            self.db.execute(
                'UPDATE aegis_roots SET opened_planes=?, next_digest=?, prefixes_json=? WHERE contract_id=? AND shard_id=?',
                (updated.opened_planes, updated.next_digest, canonical_bytes(list(updated.prefixes)).decode('utf-8'), contract_id, shard_id),
            )
            if event_id is not None:
                fp = digest('aegis-event', canonical_bytes([shard_id, expected_version, updated.opened_planes]))
                self.db.execute(
                    "INSERT INTO aegis_events VALUES(?,?,'verifier',?,?, 'OPEN', ?)",
                    (contract_id, event_id, shard_id, expected_version, fp),
                )
            self.checkpoint('opening_commit')
            self.db.execute('COMMIT')
            return updated
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def record_authorized_event(
        self,
        contract_id: str,
        event_id: str,
        role: str,
        shard_id: str,
        sequence: int,
        kind: str,
        *,
        allowed_roles: Sequence[str],
    ) -> None:
        if not is_sha256_hex(contract_id):
            raise ValueError('invalid contract_id')
        for nm, val in (('event_id', event_id), ('role', role), ('shard_id', shard_id), ('kind', kind)):
            validate_id(val, name=nm)
        _pos_int(sequence, 'sequence')
        if role not in allowed_roles:
            raise ValueError(f'unauthorized role: {role}')
        fp = digest('aegis-event', canonical_bytes([role, shard_id, sequence, kind]))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT 1 FROM aegis_rounds WHERE contract_id=?', (contract_id,)).fetchone()
            if row is None:
                raise ValueError('unknown contract_id')
            old = self.db.execute(
                'SELECT 1 FROM aegis_events WHERE contract_id=? AND event_id=?',
                (contract_id, event_id),
            ).fetchone()
            if old is not None:
                raise ValueError('duplicate or replayed event_id')
            self.db.execute(
                'INSERT INTO aegis_events VALUES(?,?,?,?,?,?,?)',
                (contract_id, event_id, role, shard_id, sequence, kind, fp),
            )
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def quarantine_shard(
        self,
        contract_id: str,
        shard_id: str,
        *,
        event_id: str,
        role: str,
        sequence: int,
        reason: str,
        allowed_roles: Sequence[str],
    ) -> None:
        validate_id(reason, name='reason')
        if role not in allowed_roles:
            raise ValueError(f'unauthorized role: {role}')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old_ev = self.db.execute(
                'SELECT 1 FROM aegis_events WHERE contract_id=? AND event_id=?',
                (contract_id, event_id),
            ).fetchone()
            if old_ev is not None:
                raise ValueError('duplicate or replayed event_id')
            cur = self.db.execute(
                'UPDATE aegis_roots SET quarantined=1, reason=? WHERE contract_id=? AND shard_id=?',
                (reason, contract_id, shard_id),
            )
            if cur.rowcount != 1:
                raise ValueError('unknown shard root')
            fp = digest('aegis-quarantine', canonical_bytes([role, shard_id, sequence, reason]))
            self.db.execute(
                "INSERT INTO aegis_events VALUES(?,?,?,?,?,'QUARANTINE',?)",
                (contract_id, event_id, role, shard_id, sequence, fp),
            )
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def incremental_repair_evaluate(
        self,
        contract_id: str,
        contract: EvaluationContractV1,
        units: Sequence[FailureUnit],
        field_names: Sequence[str],
        *,
        k: int,
    ) -> MultiConstraintReserveResult:
        """Rebuild effective cells strictly from persisted roots and evaluate reserve."""
        if contract.contract_id != contract_id:
            raise ValueError('contract_id mismatch')
        hard_domains = {
            (s.shard_id, f.name): f.domain for s in contract.shards for f in s.fields
        }
        cells = dict(hard_domains)
        rows = self.db.execute('SELECT shard_id FROM aegis_roots WHERE contract_id=?', (contract_id,)).fetchall()
        for (sid,) in rows:
            ivs = self.effective_intervals(contract_id, sid)
            for name, iv in zip(field_names, ivs):
                cells[(sid, name)] = iv
        return robust_evaluate(contract.constraints, cells, hard_domains, units, k=k, limits=contract.limits)

    def save_receipt(
        self,
        contract_id: str,
        *,
        generation: int,
        receipt_hash: str,
        parent_hash: str | None,
        payload: bytes,
        issued_at: int,
        expires_at: int,
    ) -> None:
        if not is_sha256_hex(contract_id) or not is_sha256_hex(receipt_hash):
            raise ValueError('invalid hash')
        if parent_hash is not None and not is_sha256_hex(parent_hash):
            raise ValueError('invalid parent_hash')
        _nonneg_int(generation, 'generation')
        _nonneg_int(issued_at, 'issued_at')
        _nonneg_int(expires_at, 'expires_at')
        if type(payload) is not bytes or len(payload) > 1_048_576:
            raise ValueError('receipt payload must be bounded bytes')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT generation, current_receipt_hash FROM aegis_rounds WHERE contract_id=?',
                (contract_id,),
            ).fetchone()
            if row is None:
                raise ValueError('unknown contract_id')
            cur_gen, cur_head = row
            existing = self.db.execute(
                'SELECT receipt_hash, payload FROM aegis_receipts WHERE contract_id=? AND generation=?',
                (contract_id, generation),
            ).fetchone()
            if existing is not None:
                if existing[0] == receipt_hash and existing[1] == payload:
                    self.db.execute('COMMIT')
                    return
                raise ValueError('conflicting receipt generation')
            if generation != cur_gen + 1 or parent_hash != cur_head:
                raise ValueError('receipt generation or parent_hash chain mismatch')
            self.db.execute(
                'INSERT INTO aegis_receipts VALUES(?,?,?,?,?,?,?)',
                (contract_id, generation, receipt_hash, parent_hash, payload, issued_at, expires_at),
            )
            self.db.execute(
                'UPDATE aegis_rounds SET generation=?, current_receipt_hash=? WHERE contract_id=?',
                (generation, receipt_hash, contract_id),
            )
            self.checkpoint('receipt')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def list_receipts(self, contract_id: str | None = None, *, limit: int = 20) -> list[dict[str, object]]:
        if type(limit) is not int or not (1 <= limit <= 100):
            raise ValueError('limit must be in [1, 100]')
        if contract_id is not None:
            if not is_sha256_hex(contract_id):
                raise ValueError('invalid contract_id')
            rows = self.db.execute(
                'SELECT r.contract_id, r.generation, r.receipt_hash, r.parent_hash, r.payload, r.issued_at, r.expires_at, '
                'rnd.current_receipt_hash, rnd.k_reserve '
                'FROM aegis_receipts r JOIN aegis_rounds rnd ON rnd.contract_id=r.contract_id '
                'WHERE r.contract_id=? AND length(r.payload)<=262144 ORDER BY r.generation DESC LIMIT ?',
                (contract_id, limit),
            ).fetchall()
        else:
            rows = self.db.execute(
                'SELECT r.contract_id, r.generation, r.receipt_hash, r.parent_hash, r.payload, r.issued_at, r.expires_at, '
                'rnd.current_receipt_hash, rnd.k_reserve '
                'FROM aegis_receipts r JOIN aegis_rounds rnd ON rnd.contract_id=r.contract_id '
                'WHERE length(r.payload)<=262144 ORDER BY r.rowid DESC LIMIT ?',
                (limit,),
            ).fetchall()
        out = []
        for cid, gen, rhash, phash, payload, issued, expires, head, k_res in rows:
            parsed = parse_canonical(payload, max_bytes=262144)
            out.append({
                'contract_id': cid,
                'generation': gen,
                'receipt_hash': rhash,
                'parent_hash': phash,
                'is_current_head': (rhash == head),
                'issued_at': issued,
                'expires_at': expires,
                'k_reserve': k_res,
                'nominal_status': parsed.get('nominal_status'),
                'robust_status': parsed.get('robust_status'),
                'robust_bounds': parsed.get('robust_bounds'),
                'trust_mode': parsed.get('trust_mode'),
                'deploy_authorized': bool(parsed.get('deploy_authorized', False)),
            })
        return out

    def verify_integrity(self, contract_id: str) -> dict[str, object]:
        summary = self.round_summary(contract_id)
        errors: list[str] = []
        if summary['spent_bytes'] > summary['reserved_bytes']:
            errors.append('spent_bytes exceeds reserved_bytes')
        if summary['reserved_bytes'] > summary['budget_bytes']:
            errors.append('reserved_bytes exceeds budget_bytes')
        receipts = self.db.execute(
            'SELECT generation, receipt_hash, parent_hash FROM aegis_receipts WHERE contract_id=? ORDER BY generation',
            (contract_id,),
        ).fetchall()
        prev_hash = None
        for idx, (gen, rhash, phash) in enumerate(receipts):
            if gen != idx or phash != prev_hash:
                errors.append(f'receipt chain break at generation {gen}')
                break
            prev_hash = rhash
        if prev_hash != summary['current_receipt_hash']:
            errors.append('current_receipt_hash does not match latest receipt')
        root_count = self.db.execute(
            'SELECT COUNT(*) FROM aegis_roots WHERE contract_id=?', (contract_id,)
        ).fetchone()[0]
        return {
            'contract_id': contract_id,
            'ok': not errors,
            'errors': errors,
            'schema_version': self.schema_version(),
            'root_count': root_count,
            'receipt_count': len(receipts),
            'budget_bytes': summary['budget_bytes'],
            'reserved_bytes': summary['reserved_bytes'],
            'spent_bytes': summary['spent_bytes'],
            'k_reserve': summary['k_reserve'],
            'closed': bool(summary['closed']),
        }


def read_receipts_ro(path: str | Path, *, contract_id: str | None = None, limit: int = 20) -> list[dict[str, object]]:
    """Bounded read-only receipt query (never writes or creates database files)."""
    if type(limit) is not int or not (1 <= limit <= 100):
        raise ValueError('limit must be in [1, 100]')
    target = Path(path).resolve()
    if not target.is_file():
        raise ValueError('aegis database does not exist')
    db = sqlite3.connect(target.as_uri() + '?mode=ro', uri=True, timeout=1)
    try:
        if contract_id is not None:
            if not is_sha256_hex(contract_id):
                raise ValueError('invalid contract_id')
            rows = db.execute(
                'SELECT r.contract_id, r.generation, r.receipt_hash, r.parent_hash, r.payload, r.issued_at, r.expires_at, '
                'rnd.current_receipt_hash, rnd.k_reserve '
                'FROM aegis_receipts r JOIN aegis_rounds rnd ON rnd.contract_id=r.contract_id '
                'WHERE r.contract_id=? AND length(r.payload)<=262144 ORDER BY r.generation DESC LIMIT ?',
                (contract_id, limit),
            ).fetchall()
        else:
            rows = db.execute(
                'SELECT r.contract_id, r.generation, r.receipt_hash, r.parent_hash, r.payload, r.issued_at, r.expires_at, '
                'rnd.current_receipt_hash, rnd.k_reserve '
                'FROM aegis_receipts r JOIN aegis_rounds rnd ON rnd.contract_id=r.contract_id '
                'WHERE length(r.payload)<=262144 ORDER BY r.rowid DESC LIMIT ?',
                (limit,),
            ).fetchall()
        out = []
        for cid, gen, rhash, phash, payload, issued, expires, head, k_res in rows:
            parsed = parse_canonical(payload, max_bytes=262144)
            out.append({
                'contract_id': cid,
                'generation': gen,
                'receipt_hash': rhash,
                'parent_hash': phash,
                'is_current_head': (rhash == head),
                'issued_at': issued,
                'expires_at': expires,
                'k_reserve': k_res,
                'nominal_status': parsed.get('nominal_status'),
                'robust_status': parsed.get('robust_status'),
                'robust_bounds': parsed.get('robust_bounds'),
                'trust_mode': parsed.get('trust_mode'),
                'deploy_authorized': bool(parsed.get('deploy_authorized', False)),
            })
        return out
    finally:
        db.close()
