"""EQEE-X Aegis durable SQLite WAL statistical risk ledger (C111-C115).

Stores exact rational alpha allocations as arbitrary-precision reduced integer
numerator/denominator TEXT strings (zero floating-point rounding or 64-bit LCM
overflow). Keyed by risk_horizon so contract re-issuance or generation bumps
never reset consumed statistical risk. Failed, expired, invalidated, and
discarded audits remain irrevocably charged.
"""
from fractions import Fraction
from pathlib import Path
import sqlite3

from .aegis_canonical import fraction_pair, is_sha256_hex
from .aegis_types import validate_id

SCHEMA_VERSION = 1
TERMINAL_NO_RETRY_STATES = frozenset({'INVALIDATED', 'EXPIRED', 'FAILED', 'DISCARDED'})
_STATUS_TRANSITIONS = {
    'RESERVED': frozenset({'COMPLETED', 'INVALIDATED', 'EXPIRED', 'FAILED', 'DISCARDED'}),
    'COMPLETED': frozenset({'INVALIDATED'}),
    'INVALIDATED': frozenset(),
    'EXPIRED': frozenset(),
    'FAILED': frozenset(),
    'DISCARDED': frozenset(),
}


def _check_alpha(value: object, name: str, *, allow_zero: bool = False) -> Fraction:
    if type(value) is not Fraction:
        raise ValueError(f'{name} must be an exact Fraction')
    lo_ok = (Fraction(0) <= value) if allow_zero else (Fraction(0) < value)
    if not (lo_ok and value < Fraction(1)):
        bound = '[0, 1)' if allow_zero else '(0, 1)'
        raise ValueError(f'{name} must lie in {bound}')
    return value


def _frac_to_pair(value: Fraction) -> tuple[str, str]:
    num, den = fraction_pair(value)
    return str(num), str(den)


def _pair_to_frac(num_s: str, den_s: str) -> Fraction:
    num = int(num_s)
    den = int(den_s)
    if den <= 0:
        raise ValueError('corrupted rational denominator in risk ledger')
    return Fraction(num, den)


class RiskLedger:
    """Transactional SQLite WAL-backed irrevocable risk-budget ledger."""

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
                CREATE TABLE IF NOT EXISTS risk_meta(
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            ''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS risk_horizons(
                    risk_horizon TEXT PRIMARY KEY,
                    contract_scope TEXT NOT NULL,
                    limit_num TEXT NOT NULL,
                    limit_den TEXT NOT NULL
                )
            ''')
            self.db.execute('''
                CREATE TABLE IF NOT EXISTS risk_allocations(
                    audit_id TEXT PRIMARY KEY,
                    risk_horizon TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    generation INTEGER NOT NULL,
                    alpha_num TEXT NOT NULL,
                    alpha_den TEXT NOT NULL,
                    sample_size INTEGER NOT NULL,
                    context_digest TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    FOREIGN KEY(risk_horizon) REFERENCES risk_horizons(risk_horizon)
                )
            ''')
            self.db.execute('''
                CREATE INDEX IF NOT EXISTS idx_risk_alloc_horizon
                ON risk_allocations(risk_horizon)
            ''')
            row = self.db.execute(
                "SELECT value FROM risk_meta WHERE key='schema_version'"
            ).fetchone()
            if row is None:
                self.db.execute(
                    "INSERT INTO risk_meta VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
            elif row[0] != str(SCHEMA_VERSION):
                raise ValueError(f'incompatible risk schema_version: {row[0]}')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            self.db.close()
            raise

    def __enter__(self) -> 'RiskLedger':
        return self

    def __exit__(self, *args) -> None:
        self.db.close()

    def checkpoint(self, stage: str) -> None:
        """Override in subprocess crash tests to call os._exit at transaction boundary."""

    def schema_version(self) -> int:
        row = self.db.execute(
            "SELECT value FROM risk_meta WHERE key='schema_version'"
        ).fetchone()
        return int(row[0])

    def _spent_tx(self, risk_horizon: str) -> Fraction:
        rows = self.db.execute(
            'SELECT alpha_num, alpha_den FROM risk_allocations WHERE risk_horizon=?',
            (risk_horizon,),
        ).fetchall()
        total = Fraction(0)
        for num_s, den_s in rows:
            total += _pair_to_frac(num_s, den_s)
        return total

    def _limit_tx(self, risk_horizon: str) -> Fraction:
        row = self.db.execute(
            'SELECT limit_num, limit_den FROM risk_horizons WHERE risk_horizon=?',
            (risk_horizon,),
        ).fetchone()
        if row is None:
            raise ValueError(f'unknown risk_horizon: {risk_horizon}')
        return _pair_to_frac(row[0], row[1])

    def configure_horizon(
        self, risk_horizon: str, contract_scope: str, risk_limit: Fraction
    ) -> None:
        validate_id(risk_horizon, name='risk_horizon')
        validate_id(contract_scope, name='contract_scope')
        limit = _check_alpha(risk_limit, 'risk_limit', allow_zero=True)
        lim_num, lim_den = _frac_to_pair(limit)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT contract_scope, limit_num, limit_den FROM risk_horizons WHERE risk_horizon=?',
                (risk_horizon,),
            ).fetchone()
            if row is not None:
                if row != (contract_scope, lim_num, lim_den):
                    raise ValueError(f'immutable risk_horizon conflict: {risk_horizon}')
                self.db.execute('COMMIT')
                return
            self.db.execute(
                'INSERT INTO risk_horizons VALUES(?,?,?,?)',
                (risk_horizon, contract_scope, lim_num, lim_den),
            )
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def reserve(
        self,
        audit_id: str,
        *,
        risk_horizon: str,
        contract_id: str,
        generation: int,
        alpha: Fraction,
        sample_size: int,
        context_digest: str,
        expires_at: int,
    ) -> bool:
        """Atomically reserve exact alpha BEFORE sampling; returns False on idempotent retry."""
        validate_id(audit_id, name='audit_id')
        validate_id(risk_horizon, name='risk_horizon')
        if not is_sha256_hex(contract_id):
            raise ValueError('contract_id must be lowercase SHA-256 hex')
        if not is_sha256_hex(context_digest):
            raise ValueError('context_digest must be lowercase SHA-256 hex')
        if type(generation) is not int or generation < 0:
            raise ValueError('generation must be nonnegative strict int')
        if type(sample_size) is not int or sample_size < 0:
            raise ValueError('sample_size must be nonnegative strict int')
        if type(expires_at) is not int or expires_at <= 0:
            raise ValueError('expires_at must be positive strict int')
        alpha_f = _check_alpha(alpha, 'alpha', allow_zero=False)
        a_num, a_den = _frac_to_pair(alpha_f)

        self.db.execute('BEGIN IMMEDIATE')
        try:
            limit = self._limit_tx(risk_horizon)
            old = self.db.execute(
                'SELECT risk_horizon, contract_id, generation, alpha_num, alpha_den, '
                'sample_size, context_digest, expires_at, status '
                'FROM risk_allocations WHERE audit_id=?',
                (audit_id,),
            ).fetchone()
            if old is not None:
                expected = (
                    risk_horizon, contract_id, generation, a_num, a_den,
                    sample_size, context_digest, expires_at,
                )
                if old[:8] != expected:
                    raise ValueError(f'adaptive parameter change rejected for audit_id: {audit_id}')
                if old[8] in TERMINAL_NO_RETRY_STATES:
                    raise ValueError(f'irrevocable {old[8]} audit_id cannot be retried: {audit_id}')
                self.db.execute('COMMIT')
                return False
            cur_spent = self._spent_tx(risk_horizon)
            if cur_spent + alpha_f > limit:
                raise ValueError(
                    f'risk budget exhausted for {risk_horizon}: {cur_spent} + {alpha_f} > {limit}'
                )
            self.db.execute(
                'INSERT INTO risk_allocations VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (
                    audit_id, risk_horizon, contract_id, generation,
                    a_num, a_den, sample_size, context_digest, expires_at,
                    'RESERVED', '',
                ),
            )
            self.checkpoint('risk_reserved')
            self.db.execute('COMMIT')
            return True
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def _transition(self, audit_id: str, target_status: str, *, reason: str = '') -> None:
        validate_id(audit_id, name='audit_id')
        if reason:
            validate_id(reason, name='reason')
        if target_status not in _STATUS_TRANSITIONS:
            raise ValueError(f'unknown status: {target_status}')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute(
                'SELECT status FROM risk_allocations WHERE audit_id=?',
                (audit_id,),
            ).fetchone()
            if row is None:
                raise ValueError(f'unknown audit_id: {audit_id}')
            cur = row[0]
            if cur == target_status:
                self.db.execute('COMMIT')
                return
            if target_status not in _STATUS_TRANSITIONS[cur]:
                raise ValueError(f'illegal irrevocable risk transition: {cur} -> {target_status}')
            self.db.execute(
                'UPDATE risk_allocations SET status=?, reason=? WHERE audit_id=?',
                (target_status, reason, audit_id),
            )
            self.checkpoint('risk_status_updated')
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction:
                self.db.execute('ROLLBACK')
            raise

    def mark_completed(self, audit_id: str, *, reason: str = 'completed') -> None:
        self._transition(audit_id, 'COMPLETED', reason=reason)

    def invalidate(self, audit_id: str, *, reason: str = 'invalidated') -> None:
        self._transition(audit_id, 'INVALIDATED', reason=reason)

    def mark_expired(self, audit_id: str, *, reason: str = 'expired') -> None:
        self._transition(audit_id, 'EXPIRED', reason=reason)

    def mark_failed(self, audit_id: str, *, reason: str = 'failed') -> None:
        self._transition(audit_id, 'FAILED', reason=reason)

    def mark_discarded(self, audit_id: str, *, reason: str = 'discarded') -> None:
        self._transition(audit_id, 'DISCARDED', reason=reason)

    def spent(self, risk_horizon: str) -> Fraction:
        validate_id(risk_horizon, name='risk_horizon')
        self._limit_tx(risk_horizon)
        return self._spent_tx(risk_horizon)

    def remaining(self, risk_horizon: str) -> Fraction:
        validate_id(risk_horizon, name='risk_horizon')
        return self._limit_tx(risk_horizon) - self._spent_tx(risk_horizon)

    def allocation_status(self, audit_id: str) -> str:
        validate_id(audit_id, name='audit_id')
        row = self.db.execute(
            'SELECT status FROM risk_allocations WHERE audit_id=?', (audit_id,)
        ).fetchone()
        if row is None:
            raise ValueError(f'unknown audit_id: {audit_id}')
        return row[0]

    def history(self, risk_horizon: str) -> list[dict[str, object]]:
        validate_id(risk_horizon, name='risk_horizon')
        self._limit_tx(risk_horizon)
        rows = self.db.execute(
            'SELECT audit_id, contract_id, generation, alpha_num, alpha_den, '
            'sample_size, context_digest, expires_at, status, reason '
            'FROM risk_allocations WHERE risk_horizon=? ORDER BY rowid',
            (risk_horizon,),
        ).fetchall()
        out = []
        for aid, cid, gen, anum, aden, m, cdig, exp, st, rsn in rows:
            frac = _pair_to_frac(anum, aden)
            out.append({
                'audit_id': aid,
                'contract_id': cid,
                'generation': gen,
                'alpha': [frac.numerator, frac.denominator],
                'sample_size': m,
                'context_digest': cdig,
                'expires_at': exp,
                'status': st,
                'reason': rsn,
            })
        return out

    def verify_integrity(self, risk_horizon: str) -> dict[str, object]:
        validate_id(risk_horizon, name='risk_horizon')
        limit = self._limit_tx(risk_horizon)
        spent = self._spent_tx(risk_horizon)
        errors: list[str] = []
        if spent > limit:
            errors.append(f'spent {spent} exceeds limit {limit}')
        rows = self.db.execute(
            'SELECT audit_id, status FROM risk_allocations WHERE risk_horizon=?',
            (risk_horizon,),
        ).fetchall()
        for aid, st in rows:
            if st not in _STATUS_TRANSITIONS:
                errors.append(f'invalid status {st} for {aid}')
        return {
            'risk_horizon': risk_horizon,
            'ok': not errors,
            'errors': errors,
            'schema_version': self.schema_version(),
            'limit': [limit.numerator, limit.denominator],
            'spent': [spent.numerator, spent.denominator],
            'remaining': [(limit - spent).numerator, (limit - spent).denominator],
            'allocation_count': len(rows),
        }
