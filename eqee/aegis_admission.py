"""EQEE-X Aegis scoped admission tokens, dry-run registry controller, and CAS store (C126-C130).

Enforces strict separation between research fixtures (never authorized) and
verified authenticated PASS receipts bound to current head, generation,
model digest, policy digest, scope, expiry, and live RiskLedger status.

Note: logical SQLite CAS idempotency is NOT distributed network exactly-once
delivery. Already-committed local releases are explicitly flagged as requiring
operator rollback after post-hoc invalidation.
"""
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
import sqlite3
from typing import Sequence

from .aegis_canonical import canonical_bytes, digest, is_sha256_hex
from .aegis_promotion import AuditReceipt, verify_audit_receipt
from .aegis_risk import RiskLedger, TERMINAL_NO_RETRY_STATES
from .aegis_types import validate_id
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

SCHEMA_VERSION = 1
ADMISSION_HASH_DOMAIN = 'eqee-aegis/1:admission-token-hash'
ADMISSION_SIGN_DOMAIN = 'eqee-aegis/1:admission-token-sign'


@dataclass(frozen=True)
class AdmissionToken:
    contract_id: str
    model_digest: str
    policy_digest: str
    receipt_hash: str
    risk_horizon: str
    generation: int
    scope: str
    issued_at: int
    expires_at: int
    deploy_authorized: bool
    key_id: str = ''
    node: str = ''
    group: str = ''
    signature: str = ''

    def __post_init__(self) -> None:
        for nm in ('contract_id', 'model_digest', 'policy_digest', 'receipt_hash'):
            if not is_sha256_hex(getattr(self, nm)):
                raise ValueError(f'invalid {nm}')
        validate_id(self.risk_horizon, name='risk_horizon')
        validate_id(self.scope, name='scope')
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('invalid generation')
        if type(self.issued_at) is not int or type(self.expires_at) is not int or self.issued_at >= self.expires_at:
            raise ValueError('invalid token validity window')
        if self.deploy_authorized is not True:
            raise ValueError('AdmissionToken represents authorized scope only; deploy_authorized must be True')

    def body_dict(self) -> dict[str, object]:
        return {
            'contract_id': self.contract_id,
            'deploy_authorized': self.deploy_authorized,
            'expires_at': self.expires_at,
            'generation': self.generation,
            'issued_at': self.issued_at,
            'model_digest': self.model_digest,
            'policy_digest': self.policy_digest,
            'receipt_hash': self.receipt_hash,
            'risk_horizon': self.risk_horizon,
            'scope': self.scope,
        }

    @property
    def token_hash(self) -> str:
        return digest(ADMISSION_HASH_DOMAIN, canonical_bytes(self.body_dict()))


def _check_risk_ledger_for_receipt(receipt: AuditReceipt, risk_ledger: RiskLedger) -> tuple[bool, str]:
    limit = Fraction(receipt.risk_limit[0], receipt.risk_limit[1])
    spent = risk_ledger.spent(receipt.risk_horizon)
    if spent > limit:
        return False, 'risk_budget_exceeded'
    for eid in receipt.unique_risk_events:
        st = risk_ledger.allocation_status(eid)
        if st in TERMINAL_NO_RETRY_STATES:
            return False, f'risk_event_{st.lower()}:{eid}'
    return True, 'risk_ok'


def issue_admission_token(
    receipt: AuditReceipt,
    *,
    private_key,
    key_registry: KeyRegistry,
    key_id: str,
    node: str,
    group: str,
    model_digest: str,
    policy_digest: str,
    scope: str,
    current_generation: int,
    current_receipt_hash: str,
    issued_at: int,
    expires_at: int,
    now: int,
    risk_ledger: RiskLedger | None = None,
) -> AdmissionToken:
    """Mint a signed scoped AdmissionToken strictly from an authenticated live PASS receipt."""
    _require_backend()
    if type(receipt) is not AuditReceipt:
        raise ValueError('AuditReceipt required')
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError('Ed25519PrivateKey required')
    if receipt.trust_mode != 'authenticated':
        raise ValueError('research_fixture receipt cannot mint deployment AdmissionToken')
    if receipt.decision != 'PASS':
        raise ValueError(f'only PASS receipt may mint AdmissionToken (got {receipt.decision})')
    if not verify_audit_receipt(receipt, key_registry):
        raise ValueError('receipt signature invalid or signer untrusted/retired')
    if receipt.generation != current_generation or receipt.receipt_hash != current_receipt_hash:
        raise ValueError('receipt is not the current head generation')
    if now < issued_at or now >= expires_at:
        raise ValueError('token issuance time outside validity window')
    if risk_ledger is not None:
        ok, rsn = _check_risk_ledger_for_receipt(receipt, risk_ledger)
        if not ok:
            raise ValueError(rsn)

    unsigned = AdmissionToken(
        contract_id=receipt.contract_id,
        model_digest=model_digest,
        policy_digest=policy_digest,
        receipt_hash=receipt.receipt_hash,
        risk_horizon=receipt.risk_horizon,
        generation=receipt.generation,
        scope=scope,
        issued_at=issued_at,
        expires_at=expires_at,
        deploy_authorized=True,
    )
    msg = digest(ADMISSION_SIGN_DOMAIN, canonical_bytes(unsigned.body_dict())).encode('ascii')
    sig_hex = private_key.sign(msg).hex()
    return AdmissionToken(
        **{**unsigned.body_dict(), 'key_id': key_id, 'node': node, 'group': group, 'signature': sig_hex}
    )


def verify_admission_token(
    token: AdmissionToken,
    key_registry: KeyRegistry,
    *,
    expected_model_digest: str,
    expected_policy_digest: str,
    expected_scope: str,
    expected_contract_id: str,
    current_generation: int,
    current_receipt_hash: str,
    now: int,
) -> tuple[bool, str]:
    if type(token) is not AdmissionToken or not isinstance(key_registry, KeyRegistry):
        return False, 'invalid_token_or_registry'
    if type(now) is not int:
        raise ValueError('now must be strict int')
    if now < token.issued_at or now >= token.expires_at:
        return False, 'token_expired_or_not_yet_valid'
    if token.contract_id != expected_contract_id:
        return False, 'contract_id_mismatch'
    if token.model_digest != expected_model_digest:
        return False, 'model_digest_mismatch'
    if token.policy_digest != expected_policy_digest:
        return False, 'policy_digest_mismatch'
    if token.scope != expected_scope:
        return False, 'scope_mismatch'
    if token.generation != current_generation or token.receipt_hash != current_receipt_hash:
        return False, 'stale_generation_or_head'
    if not (token.key_id and token.node and token.group and token.signature):
        return False, 'unsigned_token'
    msg = digest(ADMISSION_SIGN_DOMAIN, canonical_bytes(token.body_dict())).encode('ascii')
    if not key_registry.verify_bytes(token.key_id, token.node, token.group, msg, token.signature):
        return False, 'invalid_signature_or_retired_key'
    return True, 'authorized'


class AdmissionStore:
    """Durable SQLite WAL store for current heads, local releases, and consumed transcripts."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        self.db.execute('PRAGMA busy_timeout=30000')
        mode = self.db.execute('PRAGMA journal_mode').fetchone()[0]
        if str(mode).lower() != 'wal':
            self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS admission_meta(
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            ''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS admission_heads(
                    contract_id TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    invalidated INTEGER NOT NULL,
                    reason TEXT NOT NULL
                )
            ''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS admission_releases(
                    contract_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    published_at INTEGER NOT NULL,
                    PRIMARY KEY(contract_id, scope)
                )
            ''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS consumed_transcripts(
                    transcript_digest TEXT PRIMARY KEY,
                    audit_id TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                )
            ''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS admission_events(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    contract_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    role TEXT NOT NULL,
                    reason TEXT NOT NULL
                )
            ''')
            row = self.db.execute(
                "SELECT value FROM admission_meta WHERE key='schema_version'"
            ).fetchone()
            if row is None:
                self.db.execute(
                    "INSERT INTO admission_meta VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
            elif row[0] != str(SCHEMA_VERSION):
                raise ValueError(f'incompatible admission schema_version: {row[0]}')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            self.db.close()
            raise

    def __enter__(self) -> 'AdmissionStore':
        return self

    def __exit__(self, *args) -> None:
        self.db.close()

    def checkpoint(self, stage: str) -> None:
        """Override in subprocess crash tests to call os._exit at transaction boundary."""

    def schema_version(self) -> int:
        row = self.db.execute(
            "SELECT value FROM admission_meta WHERE key='schema_version'"
        ).fetchone()
        return int(row[0])

    def register_head(
        self, contract_id: str, *, generation: int, receipt_hash: str, scope: str
    ) -> None:
        if not is_sha256_hex(contract_id) or not is_sha256_hex(receipt_hash):
            raise ValueError('invalid SHA-256 digest')
        validate_id(scope, name='scope')
        if type(generation) is not int or generation < 0:
            raise ValueError('invalid generation')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old = self.db.execute(
                'SELECT generation, receipt_hash, scope FROM admission_heads WHERE contract_id=?',
                (contract_id,),
            ).fetchone()
            if old is not None:
                if old != (generation, receipt_hash, scope):
                    raise ValueError('head conflict on existing contract_id')
                self.db.execute('COMMIT')
                return
            self.db.execute(
                'INSERT INTO admission_heads VALUES(?,?,?,?,0,?)',
                (contract_id, generation, receipt_hash, scope, 'registered'),
            )
            self.db.execute(
                'INSERT INTO admission_events(contract_id,kind,generation,role,reason) VALUES(?,?,?,?,?)',
                (contract_id, 'REGISTER_HEAD', generation, 'coordinator', 'registered'),
            )
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def head_state(self, contract_id: str) -> dict[str, object]:
        row = self.db.execute(
            'SELECT generation, receipt_hash, scope, invalidated, reason '
            'FROM admission_heads WHERE contract_id=?',
            (contract_id,),
        ).fetchone()
        if row is None:
            raise ValueError('unknown contract_id')
        return {
            'contract_id': contract_id,
            'generation': row[0],
            'receipt_hash': row[1],
            'scope': row[2],
            'invalidated': bool(row[3]),
            'reason': row[4],
        }

    def current_release(self, contract_id: str, scope: str) -> dict[str, object] | None:
        row = self.db.execute(
            'SELECT generation, receipt_hash, token_hash, published_at '
            'FROM admission_releases WHERE contract_id=? AND scope=?',
            (contract_id, scope),
        ).fetchone()
        if row is None:
            return None
        return {
            'contract_id': contract_id,
            'scope': scope,
            'generation': row[0],
            'receipt_hash': row[1],
            'token_hash': row[2],
            'published_at': row[3],
        }

    def consume_transcript(
        self, transcript_digest: str, *, audit_id: str, contract_id: str, expires_at: int
    ) -> bool:
        """Persistently claim a challenge transcript across restarts and processes."""
        if not is_sha256_hex(transcript_digest) or not is_sha256_hex(contract_id):
            raise ValueError('invalid SHA-256 digest')
        validate_id(audit_id, name='audit_id')
        if type(expires_at) is not int or expires_at <= 0:
            raise ValueError('invalid expires_at')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old = self.db.execute(
                'SELECT 1 FROM consumed_transcripts WHERE transcript_digest=?',
                (transcript_digest,),
            ).fetchone()
            if old is not None:
                raise ValueError('replayed challenge transcript rejected (persistent ledger)')
            self.db.execute(
                'INSERT INTO consumed_transcripts VALUES(?,?,?,?)',
                (transcript_digest, audit_id, contract_id, expires_at),
            )
            self.checkpoint('transcript_consumed')
            self.db.execute('COMMIT')
            return True
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def is_transcript_consumed(self, transcript_digest: str) -> bool:
        row = self.db.execute(
            'SELECT 1 FROM consumed_transcripts WHERE transcript_digest=?',
            (transcript_digest,),
        ).fetchone()
        return row is not None

    def invalidate_head(
        self,
        contract_id: str,
        *,
        expected_generation: int,
        reason: str,
        authorized_role: str,
        allowed_roles: Sequence[str],
    ) -> dict[str, object]:
        validate_id(reason, name='reason')
        validate_id(authorized_role, name='authorized_role')
        if authorized_role not in allowed_roles:
            raise ValueError(f'unauthorized role for invalidation: {authorized_role}')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT generation, scope, invalidated FROM admission_heads WHERE contract_id=?',
                (contract_id,),
            ).fetchone()
            if row is None:
                raise ValueError('unknown contract_id')
            cur_gen, scope, inv = row
            if cur_gen != expected_generation or inv:
                raise ValueError('stale generation or already invalidated')
            new_gen = cur_gen + 1
            self.db.execute(
                'UPDATE admission_heads SET generation=?, invalidated=1, reason=? '
                'WHERE contract_id=? AND generation=? AND invalidated=0',
                (new_gen, reason, contract_id, expected_generation),
            )
            self.db.execute(
                'INSERT INTO admission_events(contract_id,kind,generation,role,reason) VALUES(?,?,?,?,?)',
                (contract_id, 'INVALIDATE', new_gen, authorized_role, reason),
            )
            prior_rel = self.db.execute(
                'SELECT 1 FROM admission_releases WHERE contract_id=? AND scope=?',
                (contract_id, scope),
            ).fetchone()
            self.checkpoint('head_invalidated')
            self.db.execute('COMMIT')
            return {
                'contract_id': contract_id,
                'previous_generation': cur_gen,
                'new_generation': new_gen,
                'prior_release_requires_operator_rollback': prior_rel is not None,
            }
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def commit_successor_head(
        self,
        contract_id: str,
        *,
        expected_generation: int,
        receipt_hash: str,
        scope: str,
        reason: str = 'repair_verified',
    ) -> None:
        if not is_sha256_hex(receipt_hash):
            raise ValueError('invalid receipt_hash')
        validate_id(scope, name='scope')
        validate_id(reason, name='reason')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT generation FROM admission_heads WHERE contract_id=?',
                (contract_id,),
            ).fetchone()
            if row is None or row[0] != expected_generation:
                raise ValueError('successor generation mismatch')
            self.db.execute(
                'UPDATE admission_heads SET receipt_hash=?, scope=?, invalidated=0, reason=? '
                'WHERE contract_id=? AND generation=?',
                (receipt_hash, scope, reason, contract_id, expected_generation),
            )
            self.db.execute(
                'INSERT INTO admission_events(contract_id,kind,generation,role,reason) VALUES(?,?,?,?,?)',
                (contract_id, 'SUCCESSOR_HEAD', expected_generation, 'controller', reason),
            )
            self.checkpoint('successor_committed')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise


@dataclass(frozen=True)
class ControllerResult:
    status: str  # 'DRY_RUN_VALID' | 'PUBLISHED_LOCAL' | 'DENIED'
    published: bool
    reason: str
    token_hash: str | None


class RegistryController:
    """Local canary/registry adapter defaulting to dry_run=True (never publishes by default)."""

    def __init__(
        self,
        store: AdmissionStore,
        key_registry: KeyRegistry,
        *,
        dry_run: bool = True,
    ) -> None:
        if not isinstance(store, AdmissionStore) or not isinstance(key_registry, KeyRegistry):
            raise ValueError('AdmissionStore and KeyRegistry required')
        if type(dry_run) is not bool:
            raise ValueError('dry_run must be strict bool')
        self.store = store
        self.key_registry = key_registry
        self.dry_run = dry_run

    def apply_admission(
        self,
        token: AdmissionToken,
        *,
        expected_model_digest: str,
        expected_policy_digest: str,
        expected_scope: str,
        now: int,
    ) -> ControllerResult:
        try:
            head = self.store.head_state(token.contract_id)
        except ValueError:
            return ControllerResult('DENIED', False, 'unknown_contract_head', None)
        if head['invalidated']:
            return ControllerResult('DENIED', False, 'head_invalidated', None)
        ok, reason = verify_admission_token(
            token,
            self.key_registry,
            expected_model_digest=expected_model_digest,
            expected_policy_digest=expected_policy_digest,
            expected_scope=expected_scope,
            expected_contract_id=token.contract_id,
            current_generation=head['generation'],
            current_receipt_hash=head['receipt_hash'],
            now=now,
        )
        if not ok:
            return ControllerResult('DENIED', False, reason, None)
        if self.dry_run:
            return ControllerResult('DRY_RUN_VALID', False, 'dry_run_no_publish', token.token_hash)

        self.store.db.execute('BEGIN IMMEDIATE')
        try:
            cur = self.store.db.execute(
                'SELECT generation, receipt_hash, invalidated FROM admission_heads WHERE contract_id=?',
                (token.contract_id,),
            ).fetchone()
            if cur is None or cur[2] or cur[0] != token.generation or cur[1] != token.receipt_hash:
                self.store.db.execute('ROLLBACK')
                return ControllerResult('DENIED', False, 'concurrent_head_change', None)
            self.store.db.execute(
                'INSERT OR REPLACE INTO admission_releases VALUES(?,?,?,?,?,?)',
                (token.contract_id, expected_scope, token.generation, token.receipt_hash, token.token_hash, now),
            )
            self.store.db.execute(
                'INSERT INTO admission_events(contract_id,kind,generation,role,reason) VALUES(?,?,?,?,?)',
                (token.contract_id, 'PUBLISH_LOCAL', token.generation, 'controller', expected_scope),
            )
            self.store.checkpoint('release_published')
            self.store.db.execute('COMMIT')
            return ControllerResult('PUBLISHED_LOCAL', True, 'authorized_local_release', token.token_hash)
        except BaseException:
            if self.store.db.in_transaction:
                self.store.db.execute('ROLLBACK')
            raise


@dataclass(frozen=True)
class RepairOutcome:
    status: str  # 'SUCCESSOR_ISSUED' | 'ROLLBACK_REQUIRED'
    token: AdmissionToken | None
    reason: str


def evaluate_repair_and_issue(
    store: AdmissionStore,
    successor_receipt: AuditReceipt,
    *,
    private_key,
    key_registry: KeyRegistry,
    key_id: str,
    node: str,
    group: str,
    model_digest: str,
    policy_digest: str,
    scope: str,
    expected_generation: int,
    issued_at: int,
    expires_at: int,
    now: int,
    risk_ledger: RiskLedger | None = None,
) -> RepairOutcome:
    """Issue a successor token ONLY after constraints, signature, and risk ledger pass."""
    if successor_receipt.trust_mode != 'authenticated':
        return RepairOutcome('ROLLBACK_REQUIRED', None, 'fixture_cannot_repair_release')
    if successor_receipt.decision != 'PASS':
        return RepairOutcome('ROLLBACK_REQUIRED', None, f'constraints_not_passed:{successor_receipt.decision}')
    if not verify_audit_receipt(successor_receipt, key_registry):
        return RepairOutcome('ROLLBACK_REQUIRED', None, 'invalid_successor_signature')
    if successor_receipt.generation != expected_generation:
        return RepairOutcome('ROLLBACK_REQUIRED', None, 'successor_generation_mismatch')
    if risk_ledger is not None:
        ok, rsn = _check_risk_ledger_for_receipt(successor_receipt, risk_ledger)
        if not ok:
            return RepairOutcome('ROLLBACK_REQUIRED', None, rsn)

    try:
        store.commit_successor_head(
            successor_receipt.contract_id,
            expected_generation=expected_generation,
            receipt_hash=successor_receipt.receipt_hash,
            scope=scope,
        )
        token = issue_admission_token(
            successor_receipt,
            private_key=private_key,
            key_registry=key_registry,
            key_id=key_id,
            node=node,
            group=group,
            model_digest=model_digest,
            policy_digest=policy_digest,
            scope=scope,
            current_generation=expected_generation,
            current_receipt_hash=successor_receipt.receipt_hash,
            issued_at=issued_at,
            expires_at=expires_at,
            now=now,
            risk_ledger=risk_ledger,
        )
    except ValueError as exc:
        return RepairOutcome('ROLLBACK_REQUIRED', None, str(exc))
    return RepairOutcome('SUCCESSOR_ISSUED', token, 'successor_verified_and_issued')
