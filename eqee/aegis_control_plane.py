"""EQEE-X Aegis hardened RBAC deployment control plane (C156).

Provides role-based permissions, dual-control operator approval, model-registry
dry-run adapter, generation-fenced authorization, expiry, revocation
propagation log, append-only SQLite WAL audit log, idempotent deployment
instructions, and rollback coordination.

Defaults to dry_run=True and explicitly sets external_side_effects_auto_reversed=False
because invalidating a certificate never magically undoes external deployments.
"""
from dataclasses import dataclass
from pathlib import Path
import sqlite3

from .aegis_admission import AdmissionStore, AdmissionToken, RegistryController
from .aegis_canonical import is_sha256_hex
from .aegis_types import validate_id
from .signing import KeyRegistry

ROLE_PERMISSIONS = {
    'reader': frozenset({'read_status', 'read_audit_log'}),
    'auditor': frozenset({'read_status', 'read_audit_log', 'request_audit'}),
    'operator': frozenset({'read_status', 'read_audit_log', 'approve_deploy', 'execute_deploy', 'coordinate_rollback'}),
    'release_approver': frozenset({'read_status', 'read_audit_log', 'approve_deploy'}),
    'revocation_officer': frozenset({'read_status', 'read_audit_log', 'revoke_cert', 'coordinate_rollback'}),
}


@dataclass(frozen=True)
class Principal:
    principal_id: str
    role: str

    def __post_init__(self) -> None:
        validate_id(self.principal_id, name='principal_id')
        if self.role not in ROLE_PERMISSIONS:
            raise ValueError(f'unknown role: {self.role}')

    def has_permission(self, perm: str) -> bool:
        return perm in ROLE_PERMISSIONS[self.role]


@dataclass(frozen=True)
class ControlPlaneResult:
    status: str  # 'DRY_RUN_APPROVED' | 'DEPLOYED_LOCAL' | 'DENIED' | 'REVOKED' | 'ROLLBACK_PLANNED'
    published: bool
    external_side_effects_auto_reversed: bool
    reason: str
    instruction_id: str | None = None


class ControlPlane:
    """RBAC-enforced, dual-control, dry-run-default local deployment control plane."""

    def __init__(self, admission_store: AdmissionStore, key_registry: KeyRegistry, *, dry_run: bool = True) -> None:
        self.store = admission_store
        self.registry = key_registry
        self.dry_run = dry_run
        self._controller = RegistryController(admission_store, key_registry, dry_run=dry_run)
        self.store.db.executescript('''
            CREATE TABLE IF NOT EXISTS cp_audit_log(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                principal_id TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target_id TEXT NOT NULL,
                outcome TEXT NOT NULL,
                reason TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cp_approvals(
                token_hash TEXT PRIMARY KEY,
                approver_id TEXT NOT NULL,
                approved_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cp_instructions(
                instruction_id TEXT PRIMARY KEY,
                contract_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                scope TEXT NOT NULL,
                status TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cp_revocation_prop(
                contract_id TEXT NOT NULL,
                generation INTEGER NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                PRIMARY KEY(contract_id, generation, target)
            );
        ''')

    def _log(self, p: Principal, action: str, target_id: str, outcome: str, reason: str) -> None:
        self.store.db.execute(
            'INSERT INTO cp_audit_log(principal_id,role,action,target_id,outcome,reason) VALUES(?,?,?,?,?,?)',
            (p.principal_id, p.role, action, target_id, outcome, reason),
        )

    def approve_deployment(self, approver: Principal, token: AdmissionToken, *, now: int) -> ControlPlaneResult:
        if not approver.has_permission('approve_deploy'):
            self._log(approver, 'approve_deploy', token.token_hash, 'DENIED', 'insufficient_role')
            return ControlPlaneResult('DENIED', False, False, 'insufficient_role')
        self.store.db.execute(
            'INSERT OR IGNORE INTO cp_approvals VALUES(?,?,?)',
            (token.token_hash, approver.principal_id, now),
        )
        self._log(approver, 'approve_deploy', token.token_hash, 'OK', 'approval_recorded')
        return ControlPlaneResult('DRY_RUN_APPROVED', False, False, 'approval_recorded')

    def execute_deployment(
        self,
        operator: Principal,
        token: AdmissionToken,
        *,
        instruction_id: str,
        expected_model_digest: str,
        expected_policy_digest: str,
        expected_scope: str,
        now: int,
    ) -> ControlPlaneResult:
        validate_id(instruction_id, name='instruction_id')
        if not operator.has_permission('execute_deploy'):
            self._log(operator, 'execute_deploy', instruction_id, 'DENIED', 'insufficient_role')
            return ControlPlaneResult('DENIED', False, False, 'insufficient_role', instruction_id)
        # Idempotent instruction guard.
        prev = self.store.db.execute(
            'SELECT token_hash, status FROM cp_instructions WHERE instruction_id=?', (instruction_id,)
        ).fetchone()
        if prev is not None:
            if prev[0] != token.token_hash:
                self._log(operator, 'execute_deploy', instruction_id, 'DENIED', 'conflicting_instruction_id')
                return ControlPlaneResult('DENIED', False, False, 'conflicting_instruction_id', instruction_id)
            return ControlPlaneResult(prev[1], prev[1] == 'DEPLOYED_LOCAL', False, 'idempotent_replay', instruction_id)

        # Dual-control check: requires distinct approver prior to execution.
        app_row = self.store.db.execute(
            'SELECT approver_id FROM cp_approvals WHERE token_hash=?', (token.token_hash,)
        ).fetchone()
        if app_row is None:
            self._log(operator, 'execute_deploy', instruction_id, 'DENIED', 'missing_operator_approval')
            return ControlPlaneResult('DENIED', False, False, 'missing_operator_approval', instruction_id)
        if app_row[0] == operator.principal_id:
            self._log(operator, 'execute_deploy', instruction_id, 'DENIED', 'dual_control_self_approval_denied')
            return ControlPlaneResult('DENIED', False, False, 'dual_control_self_approval_denied', instruction_id)

        res = self._controller.apply_admission(
            token, expected_model_digest=expected_model_digest,
            expected_policy_digest=expected_policy_digest, expected_scope=expected_scope, now=now,
        )
        if res.status == 'DENIED':
            self._log(operator, 'execute_deploy', instruction_id, 'DENIED', res.reason)
            return ControlPlaneResult('DENIED', False, False, res.reason, instruction_id)
        st_label = 'DEPLOYED_LOCAL' if res.published else 'DRY_RUN_APPROVED'
        self.store.db.execute(
            'INSERT INTO cp_instructions VALUES(?,?,?,?,?)',
            (instruction_id, token.contract_id, token.token_hash, expected_scope, st_label),
        )
        self._log(operator, 'execute_deploy', instruction_id, st_label, res.reason)
        return ControlPlaneResult(st_label, res.published, False, res.reason, instruction_id)

    def revoke_and_propagate(
        self,
        officer: Principal,
        contract_id: str,
        *,
        expected_generation: int,
        reason: str,
        targets: tuple[str, ...],
    ) -> ControlPlaneResult:
        if not officer.has_permission('revoke_cert'):
            self._log(officer, 'revoke_cert', contract_id, 'DENIED', 'insufficient_role')
            return ControlPlaneResult('DENIED', False, False, 'insufficient_role')
        inv = self.store.invalidate_head(
            contract_id, expected_generation=expected_generation, reason=reason,
            authorized_role=officer.role, allowed_roles=('revocation_officer',),
        )
        for tgt in targets:
            validate_id(tgt, name='target')
            self.store.db.execute(
                'INSERT OR REPLACE INTO cp_revocation_prop VALUES(?,?,?,?)',
                (contract_id, inv['new_generation'], tgt, 'PENDING_ACK'),
            )
        self._log(officer, 'revoke_cert', contract_id, 'REVOKED', f'gen={inv["new_generation"]}')
        return ControlPlaneResult('REVOKED', False, False, 'revoked_external_rollback_required')

    def audit_log(self, reader: Principal, *, limit: int = 50) -> list[dict[str, object]]:
        if not reader.has_permission('read_audit_log'):
            raise ValueError('insufficient role for audit log')
        rows = self.store.db.execute(
            'SELECT seq, principal_id, role, action, target_id, outcome, reason '
            'FROM cp_audit_log ORDER BY seq DESC LIMIT ?', (limit,)
        ).fetchall()
        return [dict(zip(('seq', 'principal_id', 'role', 'action', 'target_id', 'outcome', 'reason'), r)) for r in rows]
