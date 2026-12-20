"""C156: Hardened RBAC dual-control deployment control plane tests."""
from pathlib import Path
import unittest
import uuid

from eqee.aegis_admission import AdmissionStore, issue_admission_token
from eqee.aegis_canonical import digest
from eqee.aegis_control_plane import ControlPlane, Principal
from eqee.aegis_promotion import AuditReceipt, sign_audit_receipt
from eqee.signing import Ed25519PrivateKey, KeyRegistry


class AegisControlPlaneTests(unittest.TestCase):
    def test_rbac_dual_control_dry_run_idempotency_and_revocation(self):
        rt = Path('tests/runtime'); rt.mkdir(exist_ok=True)
        db = rt / f'cp-{uuid.uuid4().hex}.db'
        priv = Ed25519PrivateKey.generate()
        reg = KeyRegistry(); reg.add('k1', priv.public_key(), node='ctrl', group='g')
        cid = digest('cp-c', b'1'); md = digest('cp-m', b'1'); pd = digest('cp-p', b'1')
        rec = sign_audit_receipt(
            AuditReceipt(
                contract_id=cid, generation=0, risk_horizon='h-cp', risk_limit=[1, 20],
                total_risk_spent=[1, 20], unique_risk_events={'a1': [1, 20]},
                registered_denominator=100, k_failures=1, before_bounds=[0, 100],
                after_bounds=[80, 98], by_scenario={'none': [90, 90]}, decision='PASS',
                evidence_basis='hybrid_deterministic_statistical', audit_refs=(),
                trust_mode='authenticated', deploy_authorized=False,
            ),
            priv, key_id='k1', node='ctrl', group='g',
        )
        tok = issue_admission_token(
            rec, private_key=priv, key_registry=reg, key_id='k1', node='ctrl', group='g',
            model_digest=md, policy_digest=pd, scope='canary', current_generation=0,
            current_receipt_hash=rec.receipt_hash, issued_at=1, expires_at=100, now=1,
        )
        reader = Principal('alice', 'reader')
        approver = Principal('bob', 'release_approver')
        operator = Principal('carol', 'operator')
        officer = Principal('dave', 'revocation_officer')

        with AdmissionStore(db) as store:
            store.register_head(cid, generation=0, receipt_hash=rec.receipt_hash, scope='canary')
            cp = ControlPlane(store, reg, dry_run=True)
            # Reader cannot approve or execute.
            self.assertEqual(cp.approve_deployment(reader, tok, now=5).status, 'DENIED')
            # Execution without approval fails.
            self.assertEqual(cp.execute_deployment(operator, tok, instruction_id='i1', expected_model_digest=md, expected_policy_digest=pd, expected_scope='canary', now=6).reason, 'missing_operator_approval')
            # Dual-control self-approval fails.
            self.assertEqual(cp.approve_deployment(operator, tok, now=6).status, 'DRY_RUN_APPROVED')
            self.assertEqual(cp.execute_deployment(operator, tok, instruction_id='i1', expected_model_digest=md, expected_policy_digest=pd, expected_scope='canary', now=7).reason, 'dual_control_self_approval_denied')

        # Distinct approver + operator in dry-run mode succeeds WITHOUT publishing.
        db2 = rt / f'cp2-{uuid.uuid4().hex}.db'
        with AdmissionStore(db2) as store:
            store.register_head(cid, generation=0, receipt_hash=rec.receipt_hash, scope='canary')
            cp = ControlPlane(store, reg, dry_run=True)
            cp.approve_deployment(approver, tok, now=5)
            r = cp.execute_deployment(operator, tok, instruction_id='inst-1', expected_model_digest=md, expected_policy_digest=pd, expected_scope='canary', now=6)
            self.assertEqual(r.status, 'DRY_RUN_APPROVED')
            self.assertFalse(r.published)
            self.assertFalse(r.external_side_effects_auto_reversed)
            # Idempotent replay returns same result.
            r_dup = cp.execute_deployment(operator, tok, instruction_id='inst-1', expected_model_digest=md, expected_policy_digest=pd, expected_scope='canary', now=7)
            self.assertEqual(r_dup.reason, 'idempotent_replay')
            # Revocation propagates & explicitly warns external rollback required.
            rv = cp.revoke_and_propagate(officer, cid, expected_generation=0, reason='fault', targets=('edge-1', 'edge-2'))
            self.assertEqual(rv.status, 'REVOKED')
            self.assertFalse(rv.external_side_effects_auto_reversed)
            self.assertEqual(len(cp.audit_log(reader)), 3)
