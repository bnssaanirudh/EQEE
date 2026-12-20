"""EQEE-X Aegis generation-bound incremental evidence delta protocol (C144).

Avoids retransmitting unchanged shard reports during certificate repair by
encoding only replaced/added/removed shard entries against an authenticated
base_state_hash and generation. Falls back explicitly to exact full snapshot
reconstruction when the base is missing/invalid or delta offers no savings.
"""
from dataclasses import dataclass
import hmac
from pathlib import Path
import sqlite3
from typing import Mapping

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex, parse_canonical
from .aegis_types import validate_id
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

SNAPSHOT_HASH_DOMAIN = 'eqee-aegis/2:evidence-snapshot'
DELTA_SIGN_DOMAIN = 'eqee-aegis/2:evidence-delta-sign'


@dataclass(frozen=True)
class ShardEntry:
    shard_id: str
    report_root: str
    sample_count: int
    claimed_correct: int

    def __post_init__(self) -> None:
        validate_id(self.shard_id, name='shard_id')
        if not is_sha256_hex(self.report_root):
            raise ValueError('invalid report_root')
        if type(self.sample_count) is not int or type(self.claimed_correct) is not int:
            raise ValueError('counts must be strict ints')
        if not (0 <= self.claimed_correct <= self.sample_count) or self.sample_count <= 0:
            raise ValueError('invalid ShardEntry count bounds')

    def to_dict(self) -> dict[str, object]:
        return {
            'claimed_correct': self.claimed_correct,
            'report_root': self.report_root,
            'sample_count': self.sample_count,
            'shard_id': self.shard_id,
        }


@dataclass(frozen=True)
class EvidenceSnapshot:
    contract_id: str
    generation: int
    entries: Mapping[str, ShardEntry]

    def __post_init__(self) -> None:
        if not is_sha256_hex(self.contract_id):
            raise ValueError('invalid contract_id')
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('invalid generation')
        norm = {k: v for k, v in sorted(self.entries.items())}
        for k, v in norm.items():
            if type(v) is not ShardEntry or v.shard_id != k:
                raise ValueError('invalid ShardEntry mapping')
        object.__setattr__(self, 'entries', norm)

    @property
    def state_hash(self) -> str:
        return digest(SNAPSHOT_HASH_DOMAIN, canonical_bytes({
            'contract_id': self.contract_id,
            'entries': {k: v.to_dict() for k, v in self.entries.items()},
            'generation': self.generation,
        }))

    @property
    def total_n(self) -> int:
        return sum(e.sample_count for e in self.entries.values())

    @property
    def total_r(self) -> int:
        return sum(e.claimed_correct for e in self.entries.values())

    def full_wire_bytes(self) -> int:
        return len(canonical_bytes({
            'contract_id': self.contract_id,
            'entries': {k: v.to_dict() for k, v in self.entries.items()},
            'generation': self.generation,
        }))


@dataclass(frozen=True)
class EvidenceDelta:
    contract_id: str
    base_generation: int
    new_generation: int
    base_state_hash: str
    new_state_hash: str
    updated: dict[str, dict[str, object]]
    removed: tuple[str, ...]
    key_id: str = ''
    node: str = ''
    group: str = ''
    signature: str = ''

    def body_dict(self) -> dict[str, object]:
        return {
            'base_generation': self.base_generation,
            'base_state_hash': self.base_state_hash,
            'contract_id': self.contract_id,
            'new_generation': self.new_generation,
            'new_state_hash': self.new_state_hash,
            'removed': list(self.removed),
            'updated': {k: dict(v) for k, v in sorted(self.updated.items())},
        }

    def wire_bytes(self) -> int:
        return len(canonical_bytes(self.body_dict()))


def compute_delta(
    base: EvidenceSnapshot,
    target: EvidenceSnapshot,
    *,
    private_key=None,
    key_id: str = '',
    node: str = '',
    group: str = '',
) -> EvidenceDelta:
    if base.contract_id != target.contract_id:
        raise ValueError('contract_id mismatch between base and target')
    if target.generation <= base.generation:
        raise ValueError('target generation must strictly advance base generation')
    updated = {
        sid: entry.to_dict()
        for sid, entry in target.entries.items()
        if base.entries.get(sid) != entry
    }
    removed = tuple(sorted(set(base.entries) - set(target.entries)))
    delta = EvidenceDelta(
        contract_id=base.contract_id,
        base_generation=base.generation,
        new_generation=target.generation,
        base_state_hash=base.state_hash,
        new_state_hash=target.state_hash,
        updated=updated,
        removed=removed,
    )
    if private_key is not None:
        _require_backend()
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError('Ed25519PrivateKey required')
        msg = digest(DELTA_SIGN_DOMAIN, canonical_bytes(delta.body_dict())).encode('ascii')
        sig = private_key.sign(msg).hex()
        return EvidenceDelta(**{**delta.body_dict(), 'key_id': key_id, 'node': node, 'group': group, 'signature': sig})
    return delta


def apply_delta(
    base: EvidenceSnapshot | None,
    delta: EvidenceDelta,
    *,
    key_registry: KeyRegistry | None = None,
    require_signature: bool = False,
) -> tuple[EvidenceSnapshot | None, str]:
    """Reconstruct target snapshot from base + delta; signal exact_fallback on invalid base."""
    if base is None:
        return None, 'fallback_missing_base'
    if base.contract_id != delta.contract_id:
        return None, 'fallback_contract_mismatch'
    if base.generation != delta.base_generation:
        return None, 'fallback_base_generation_mismatch'
    if not hmac.compare_digest(base.state_hash, delta.base_state_hash):
        return None, 'fallback_invalid_base_hash'
    if require_signature or key_registry is not None:
        if key_registry is None or not (delta.key_id and delta.node and delta.group and delta.signature):
            return None, 'rejected_missing_delta_signature'
        msg = digest(DELTA_SIGN_DOMAIN, canonical_bytes(delta.body_dict())).encode('ascii')
        if not key_registry.verify_bytes(delta.key_id, delta.node, delta.group, msg, delta.signature):
            return None, 'rejected_invalid_delta_signature'
    entries = dict(base.entries)
    for rem in delta.removed:
        entries.pop(rem, None)
    for sid, raw in delta.updated.items():
        entries[sid] = ShardEntry(**raw)
    rebuilt = EvidenceSnapshot(delta.contract_id, delta.new_generation, entries)
    if not hmac.compare_digest(rebuilt.state_hash, delta.new_state_hash):
        return None, 'fallback_reconstructed_hash_mismatch'
    return rebuilt, 'delta_applied'


class DeltaStore:
    """Crash-safe SQLite WAL snapshot store for incremental delta repair."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        self.db.execute('PRAGMA busy_timeout=30000')
        mode = self.db.execute('PRAGMA journal_mode').fetchone()[0]
        if str(mode).lower() != 'wal':
            self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('''
            CREATE TABLE IF NOT EXISTS delta_snapshots(
                contract_id TEXT PRIMARY KEY,
                generation INTEGER NOT NULL,
                state_hash TEXT NOT NULL,
                payload BLOB NOT NULL
            )
        ''')

    def __enter__(self) -> 'DeltaStore':
        return self

    def __exit__(self, *args) -> None:
        self.db.close()

    def checkpoint(self, stage: str) -> None:
        """Override in subprocess crash tests to force os._exit."""

    def save(self, snapshot: EvidenceSnapshot) -> None:
        payload = canonical_bytes({
            'contract_id': snapshot.contract_id,
            'entries': {k: v.to_dict() for k, v in snapshot.entries.items()},
            'generation': snapshot.generation,
        })
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.db.execute(
                'INSERT OR REPLACE INTO delta_snapshots VALUES(?,?,?,?)',
                (snapshot.contract_id, snapshot.generation, snapshot.state_hash, payload),
            )
            self.checkpoint('delta_saved')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def load(self, contract_id: str) -> EvidenceSnapshot | None:
        row = self.db.execute(
            'SELECT payload FROM delta_snapshots WHERE contract_id=?', (contract_id,)
        ).fetchone()
        if row is None:
            return None
        obj = parse_canonical(row[0])
        return EvidenceSnapshot(
            obj['contract_id'], obj['generation'],
            {k: ShardEntry(**v) for k, v in obj['entries'].items()},
        )
