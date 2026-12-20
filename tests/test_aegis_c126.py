"""C126-C129: Scoped admission tokens, dry-run registry controller, CAS store, and repair/successor."""
from fractions import Fraction
from pathlib import Path
import unittest
import uuid

from eqee.aegis_admission import (
    AdmissionStore,
    RegistryController,
    evaluate_repair_and_issue,
    issue_admission_token,
    verify_admission_token,
)
from eqee.aegis_canonical import digest
from eqee.aegis_promotion import AuditReceipt, sign_audit_receipt
from eqee.aegis_risk import RiskLedger
from eqee.aegis_types import DecisionStatus
from eqee.signing import Ed25519PrivateKey, KeyRegistry


def _make_receipt(
    *,
    contract_id: str | None = None,
    generation: int = 0,
    decision: str = 'PASS',
    trust_mode: str = 'authenticated',
    risk_horizon: str = 'h-adm',
    risk_limit=(1, 20),
    risk_spent=(1, 20),
    events=None,
):
    cid = contract_id or digest('c126-contract', b'1')
    ev = events if events is not None else {'auditA': [1, 40], 'auditB': [1, 40]}
    return AuditReceipt(
        contract_id=cid,
        generation=generation,
        risk_horizon=risk_horizon,
        risk_limit=list(risk_limit),
        total_risk_spent=list(risk_spent),
        unique_risk_events=ev,
        registered_denominator=2000,
        k_failures=1,
        before_bounds=[0, 2000],
        after_bounds=[1762, 1898],
        by_scenario={'none': [1830, 1830], 'R': [1762, 1898]},
        decision=decision,
        evidence_basis='hybrid_deterministic_statistical',
        audit_refs=(),
        trust_mode=trust_mode,
        deploy_authorized=False,
    )


class AegisAdmissionTests(unittest.TestCase):
    def _tmp_db(self, prefix: str = 'adm') -> Path:
        root = Path('tests/runtime')
        root.mkdir(exist_ok=True)
        return root / f'{prefix}-{uuid.uuid4().hex}.db'

    def _keys(self):
        priv = Ed25519PrivateKey.generate()
        reg = KeyRegistry()
        reg.add('k-ctrl', priv.public_key(), node='release-ctrl', group='controllers')
        return priv, reg

    def test_c126_scoped_admission_token_strict_gates(self):
        priv, reg = self._keys()
        model_d = digest('c126-model', b'm1')
        policy_d = digest('c126-policy', b'p1')
        r_ok = sign_audit_receipt(_make_receipt(), priv, key_id='k-ctrl', node='release-ctrl', group='controllers')

        # Authenticated valid PASS receipt yields scoped signed AdmissionToken.
        tok = issue_admission_token(
            r_ok,
            private_key=priv,
            key_registry=reg,
            key_id='k-ctrl',
            node='release-ctrl',
            group='controllers',
            model_digest=model_d,
            policy_digest=policy_d,
            scope='canary-eu',
            current_generation=0,
            current_receipt_hash=r_ok.receipt_hash,
            issued_at=10,
            expires_at=100,
            now=10,
        )
        ok, reason = verify_admission_token(
            tok,
            reg,
            expected_model_digest=model_d,
            expected_policy_digest=policy_d,
            expected_scope='canary-eu',
            expected_contract_id=r_ok.contract_id,
            current_generation=0,
            current_receipt_hash=r_ok.receipt_hash,
            now=20,
        )
        self.assertTrue(ok, reason)
        self.assertEqual(reason, 'authorized')

        # Wrong scope, wrong model, wrong policy, expired, superseded generation, or retired key fail closed.
        for label, kw in (
            ('wrong_scope', dict(expected_scope='prod-global')),
            ('wrong_model', dict(expected_model_digest=digest('other', b'm'))),
            ('wrong_policy', dict(expected_policy_digest=digest('other', b'p'))),
            ('wrong_contract', dict(expected_contract_id=digest('other', b'c'))),
            ('expired', dict(now=100)),
            ('stale_gen', dict(current_generation=1)),
            ('stale_head', dict(current_receipt_hash=digest('other', b'h'))),
        ):
            base = dict(
                expected_model_digest=model_d, expected_policy_digest=policy_d,
                expected_scope='canary-eu', expected_contract_id=r_ok.contract_id,
                current_generation=0, current_receipt_hash=r_ok.receipt_hash, now=20,
            )
            base.update(kw)
            v_ok, v_rsn = verify_admission_token(tok, reg, **base)
            self.assertFalse(v_ok, f'{label} unexpectedly succeeded: {v_rsn}')

        # Retired key rejects token.
        reg.retire('k-ctrl')
        v_ok, _ = verify_admission_token(
            tok, reg, expected_model_digest=model_d, expected_policy_digest=policy_d,
            expected_scope='canary-eu', expected_contract_id=r_ok.contract_id,
            current_generation=0, current_receipt_hash=r_ok.receipt_hash, now=20,
        )
        self.assertFalse(v_ok)

        # Fixture receipts, ABSTAIN, and FAIL can NEVER mint an AdmissionToken.
        priv2, reg2 = self._keys()
        for bad_kwargs in (
            dict(trust_mode='research_fixture'),
            dict(decision='ABSTAIN'),
            dict(decision='FAIL'),
        ):
            rb = sign_audit_receipt(_make_receipt(**bad_kwargs), priv2, key_id='k-ctrl', node='release-ctrl', group='controllers')
            with self.assertRaises(ValueError):
                issue_admission_token(
                    rb, private_key=priv2, key_registry=reg2,
                    key_id='k-ctrl', node='release-ctrl', group='controllers',
                    model_digest=model_d, policy_digest=policy_d, scope='canary-eu',
                    current_generation=0, current_receipt_hash=rb.receipt_hash,
                    issued_at=10, expires_at=100, now=10,
                )

    def test_c127_c128_dry_run_controller_and_durable_cas_transcripts(self):
        priv, reg = self._keys()
        model_d = digest('c127-m', b'1')
        policy_d = digest('c127-p', b'1')
        db = self._tmp_db('adm-cas')
        r0 = sign_audit_receipt(_make_receipt(generation=0), priv, key_id='k-ctrl', node='release-ctrl', group='controllers')
        tok = issue_admission_token(
            r0, private_key=priv, key_registry=reg,
            key_id='k-ctrl', node='release-ctrl', group='controllers',
            model_digest=model_d, policy_digest=policy_d, scope='local-canary',
            current_generation=0, current_receipt_hash=r0.receipt_hash,
            issued_at=10, expires_at=100, now=10,
        )
        with AdmissionStore(db) as store:
            self.assertEqual(store.schema_version(), 1)
            store.register_head(r0.contract_id, generation=0, receipt_hash=r0.receipt_hash, scope='local-canary')

            # Persistent consumed_transcripts survives reopen and prevents cross-restart replay.
            t_dig = digest('tx', b'challenge-1')
            self.assertTrue(store.consume_transcript(t_dig, audit_id='auditA', contract_id=r0.contract_id, expires_at=100))
            with self.assertRaises(ValueError):
                store.consume_transcript(t_dig, audit_id='auditA', contract_id=r0.contract_id, expires_at=100)

            # Dry-run controller defaults to dry_run=True and NEVER mutates published release pointer.
            ctrl_dry = RegistryController(store, reg, dry_run=True)
            res_dry = ctrl_dry.apply_admission(
                tok, expected_model_digest=model_d, expected_policy_digest=policy_d,
                expected_scope='local-canary', now=20,
            )
            self.assertEqual(res_dry.status, 'DRY_RUN_VALID')
            self.assertFalse(res_dry.published)
            self.assertIsNone(store.current_release(r0.contract_id, 'local-canary'))

            # Live local controller commits release only when head/gen/token match.
            ctrl_live = RegistryController(store, reg, dry_run=False)
            res_live = ctrl_live.apply_admission(
                tok, expected_model_digest=model_d, expected_policy_digest=policy_d,
                expected_scope='local-canary', now=20,
            )
            self.assertEqual(res_live.status, 'PUBLISHED_LOCAL')
            self.assertTrue(res_live.published)
            self.assertEqual(store.current_release(r0.contract_id, 'local-canary')['receipt_hash'], r0.receipt_hash)

            # Authorized invalidation bumps generation; old token cannot authorize again,
            # while prior committed operation is honestly recorded as not retroactively undone.
            inv = store.invalidate_head(
                r0.contract_id, expected_generation=0, reason='runtime_r_fault',
                authorized_role='revocation_officer', allowed_roles=('revocation_officer',),
            )
            self.assertEqual(inv['new_generation'], 1)
            self.assertTrue(inv['prior_release_requires_operator_rollback'])
            res_stale = ctrl_live.apply_admission(
                tok, expected_model_digest=model_d, expected_policy_digest=policy_d,
                expected_scope='local-canary', now=25,
            )
            self.assertEqual(res_stale.status, 'DENIED')
            self.assertFalse(res_stale.published)

        # Reopen confirms consumed transcript persists across restarts.
        with AdmissionStore(db) as store:
            self.assertTrue(store.is_transcript_consumed(t_dig))
            self.assertEqual(store.head_state(r0.contract_id)['generation'], 1)

    def test_c129_repair_and_successor_issuance_policy(self):
        priv, reg = self._keys()
        model_d = digest('c129-m', b'1')
        policy_d = digest('c129-p', b'1')
        db = self._tmp_db('adm-rep')
        risk_db = self._tmp_db('adm-risk')
        r0 = sign_audit_receipt(_make_receipt(generation=0), priv, key_id='k-ctrl', node='release-ctrl', group='controllers')
        r_bad = sign_audit_receipt(_make_receipt(generation=1, decision='ABSTAIN'), priv, key_id='k-ctrl', node='release-ctrl', group='controllers')
        r_good = sign_audit_receipt(_make_receipt(generation=1, decision='PASS'), priv, key_id='k-ctrl', node='release-ctrl', group='controllers')
        with RiskLedger(risk_db) as rl:
            rl.configure_horizon('h-adm', 'scope-adm', Fraction(1, 20))
            rl.reserve('auditA', risk_horizon='h-adm', contract_id=r0.contract_id, generation=0,
                       alpha=Fraction(1, 40), sample_size=100, context_digest=digest('x', b'a'), expires_at=100)
            rl.mark_completed('auditA')
            rl.reserve('auditB', risk_horizon='h-adm', contract_id=r0.contract_id, generation=0,
                       alpha=Fraction(1, 40), sample_size=100, context_digest=digest('x', b'b'), expires_at=100)
            rl.mark_completed('auditB')
            with AdmissionStore(db) as store:
                store.register_head(r0.contract_id, generation=0, receipt_hash=r0.receipt_hash, scope='local-canary')
                store.invalidate_head(
                    r0.contract_id, expected_generation=0, reason='fault_detected',
                    authorized_role='revocation_officer', allowed_roles=('revocation_officer',),
                )
                # Failed/ABSTAIN successor denies and recommends rollback (never issues token).
                d_fail = evaluate_repair_and_issue(
                    store, r_bad, private_key=priv, key_registry=reg,
                    key_id='k-ctrl', node='release-ctrl', group='controllers',
                    model_digest=model_d, policy_digest=policy_d, scope='local-canary',
                    expected_generation=1, issued_at=20, expires_at=120, now=20,
                    risk_ledger=rl,
                )
                self.assertEqual(d_fail.status, 'ROLLBACK_REQUIRED')
                self.assertIsNone(d_fail.token)

                # Verified PASS successor issues token and advances head atomically.
                d_ok = evaluate_repair_and_issue(
                    store, r_good, private_key=priv, key_registry=reg,
                    key_id='k-ctrl', node='release-ctrl', group='controllers',
                    model_digest=model_d, policy_digest=policy_d, scope='local-canary',
                    expected_generation=1, issued_at=20, expires_at=120, now=20,
                    risk_ledger=rl,
                )
                self.assertEqual(d_ok.status, 'SUCCESSOR_ISSUED')
                self.assertIsNotNone(d_ok.token)
                self.assertEqual(store.head_state(r0.contract_id)['receipt_hash'], r_good.receipt_hash)

                # If an audit event is subsequently invalidated in RiskLedger, successor repair denies!
                rl.invalidate('auditA', reason='post_hoc_bug')
                r_good2 = sign_audit_receipt(_make_receipt(generation=2, decision='PASS'), priv, key_id='k-ctrl', node='release-ctrl', group='controllers')
                store.invalidate_head(
                    r0.contract_id, expected_generation=1, reason='audit_bug',
                    authorized_role='revocation_officer', allowed_roles=('revocation_officer',),
                )
                d_inv = evaluate_repair_and_issue(
                    store, r_good2, private_key=priv, key_registry=reg,
                    key_id='k-ctrl', node='release-ctrl', group='controllers',
                    model_digest=model_d, policy_digest=policy_d, scope='local-canary',
                    expected_generation=2, issued_at=30, expires_at=130, now=30,
                    risk_ledger=rl,
                )
                self.assertEqual(d_inv.status, 'ROLLBACK_REQUIRED')
                self.assertIsNone(d_inv.token)
