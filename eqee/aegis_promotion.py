"""EQEE-X Aegis scenario-aware statistical evidence promotion and receipts (C116-C120).

Connects authenticated binary score reports, exact hypergeometric audits, the
durable SQLite risk ledger, correlated-failure domains, and the unique-shard
scenario engine without double-counting N or risk events.

Every receipt and planner output enforces deploy_authorized=False until Phase 07
deployment enforcement is implemented.
"""
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
import sqlite3
from typing import Mapping, Sequence

from .aegis_audit import evaluate_audit_outcome
from .aegis_canonical import canonical_bytes, digest, fraction_pair, is_sha256_hex, parse_canonical
from .aegis_constraints import Constraint
from .aegis_domains import DomainRegistry
from .aegis_paths import EvidencePath
from .aegis_report import AuditSpec, BinaryScoreReport, evaluate_audit_eligibility
from .aegis_risk import RiskLedger, TERMINAL_NO_RETRY_STATES
from .aegis_scenarios import RobustResult, ScenarioFamily, evaluate_scenarios
from .aegis_types import DecisionStatus, Interval, Limits, validate_id
from .signing import Ed25519PrivateKey, KeyRegistry, _require_backend

REQUIRED_STATISTICAL_DOMAIN_KINDS = frozenset({
    'auditor', 'reference_evaluator', 'rng', 'commitment', 'manifest',
})
AUDIT_RECEIPT_HASH_DOMAIN = 'eqee-aegis/1:audit-receipt-hash'
AUDIT_RECEIPT_SIGN_DOMAIN = 'eqee-aegis/1:audit-receipt-sign'
VALID_PLAN_ACTIONS = frozenset({'OPEN_PLANE', 'AUDIT_SAMPLE', 'ALT_PATH', 'EXACT_FALLBACK', 'HOLD_DECIDED'})


def validate_statistical_path_deps(path: EvidencePath, domain_registry: DomainRegistry) -> None:
    """Ensure a statistical path explicitly depends on all 5 required trust domain kinds."""
    if type(path) is not EvidencePath:
        raise ValueError('EvidencePath required')
    if not isinstance(domain_registry, DomainRegistry):
        raise ValueError('DomainRegistry required')
    if path.evidence_kind != 'statistical':
        raise ValueError('validate_statistical_path_deps requires statistical EvidencePath')
    domain_registry.validate_deps(path.requires)
    present_kinds = {domain_registry.get(d).kind for d in path.requires}
    missing = REQUIRED_STATISTICAL_DOMAIN_KINDS - present_kinds
    if missing:
        raise ValueError(
            f'statistical path {path.path_id} missing required domain kinds: {sorted(missing)}'
        )


def promote_audit_to_path(
    spec: AuditSpec,
    report: BinaryScoreReport,
    sample: Sequence[tuple[int, int, int]],
    domain_registry: DomainRegistry,
    risk_ledger: RiskLedger,
    *,
    data_lineage: str,
    field_name: str = 'correct_count',
    version: int = 1,
    runtime_failed: bool = False,
    integrity_failed: bool = False,
    manifest_valid: bool = True,
    reference_valid: bool = True,
) -> tuple[EvidencePath | None, str]:
    """Promote a validated statistical audit sample into a typed statistical EvidencePath.

    Never refunds alpha on failure/compute limit; strictly separates runtime
    disqualification from commitment/manifest/reference integrity failures.
    """
    if type(spec) is not AuditSpec or type(report) is not BinaryScoreReport:
        raise ValueError('AuditSpec and BinaryScoreReport required')
    if not isinstance(domain_registry, DomainRegistry) or not isinstance(risk_ledger, RiskLedger):
        raise ValueError('DomainRegistry and RiskLedger required')
    spec.validate_against_report(report)
    eligible, elig_reason = evaluate_audit_eligibility(
        runtime_failed=runtime_failed,
        integrity_failed=integrity_failed,
        manifest_valid=manifest_valid,
        reference_valid=reference_valid,
    )
    if not eligible:
        risk_ledger.invalidate(spec.audit_id, reason=elig_reason)
        return None, elig_reason

    status = risk_ledger.allocation_status(spec.audit_id)
    if status in TERMINAL_NO_RETRY_STATES:
        return None, f'risk_allocation_{status.lower()}'

    domain_registry.validate_deps(spec.required_domains)
    outcome = evaluate_audit_outcome(
        report.sample_count,
        report.claimed_correct,
        sample,
        spec.alpha,
        max_work=spec.max_cdf_work,
    )
    if outcome.status != 'OK' or outcome.interval is None:
        risk_ledger.mark_failed(spec.audit_id, reason=outcome.reason)
        return None, 'compute_limit_abstain'

    path = EvidencePath(
        path_id=spec.audit_id,
        shard_id=spec.shard_id,
        version=version,
        cells={field_name: outcome.interval},
        requires=spec.required_domains,
        provenance=spec.evaluator_id,
        data_lineage=data_lineage,
        audit_ids=(spec.audit_id,),
        expires_at=spec.expires_at,
        trust_mode=spec.trust_mode,
        evidence_kind='statistical',
        alpha_allocation=spec.alpha,
        risk_event_id=spec.audit_id,
    )
    validate_statistical_path_deps(path, domain_registry)
    risk_ledger.mark_completed(spec.audit_id, reason='promoted_statistical')
    return path, 'promoted_statistical'


@dataclass(frozen=True)
class JointRiskResult:
    robust: RobustResult
    risk_spent: Fraction
    risk_limit: Fraction
    unique_risk_events: dict[str, Fraction]
    evidence_basis: str


def evaluate_joint_risk_scenarios(
    constraints: Sequence[Constraint],
    paths_by_shard: Mapping[str, Sequence[EvidencePath]],
    hard_domains: Mapping[tuple[str, str], Interval],
    family: ScenarioFamily,
    *,
    domain_registry: DomainRegistry,
    risk_limit: Fraction,
    risk_ledger: RiskLedger | None = None,
    risk_horizon: str | None = None,
    limits: Limits | None = None,
    now: int | None = None,
) -> JointRiskResult:
    """Evaluate exact unique-shard scenarios with deduplicated statistical risk accounting."""
    if type(risk_limit) is not Fraction or not (Fraction(0) <= risk_limit < Fraction(1)):
        raise ValueError('risk_limit must be an exact Fraction in [0, 1)')
    if not isinstance(domain_registry, DomainRegistry):
        raise ValueError('DomainRegistry required')

    unique_events: dict[str, Fraction] = {}
    has_det = False
    has_stat = False
    for plist in paths_by_shard.values():
        for path in plist:
            domain_registry.validate_deps(path.requires)
            if path.evidence_kind == 'statistical':
                validate_statistical_path_deps(path, domain_registry)
                has_stat = True
                eid = path.risk_event_id
                assert eid is not None
                if eid in unique_events and unique_events[eid] != path.alpha_allocation:
                    raise ValueError(f'conflicting alpha for shared risk_event_id: {eid}')
                unique_events[eid] = path.alpha_allocation
                if risk_ledger is not None:
                    st = risk_ledger.allocation_status(eid)
                    if st in TERMINAL_NO_RETRY_STATES:
                        empty = RobustResult(
                            {}, {}, (), DecisionStatus.ABSTAIN,
                            risk_ledger.spent(risk_horizon) if risk_horizon else sum(unique_events.values(), Fraction(0)),
                            'registered_unique_shards', f'invalidated_risk_event:{eid}',
                        )
                        spent_now = empty.risk_spent
                        return JointRiskResult(empty, spent_now, risk_limit, dict(unique_events), 'none_abstain')
            else:
                has_det = True

    active_sum = sum(unique_events.values(), Fraction(0))
    if risk_ledger is not None:
        if risk_horizon is None:
            raise ValueError('risk_horizon required when risk_ledger is supplied')
        ledger_spent = risk_ledger.spent(risk_horizon)
        total_spent = max(active_sum, ledger_spent)
    else:
        total_spent = active_sum

    if total_spent > risk_limit:
        empty = RobustResult(
            {}, {}, (), DecisionStatus.ABSTAIN, total_spent,
            'registered_unique_shards', 'risk_budget_exceeded',
        )
        return JointRiskResult(empty, total_spent, risk_limit, dict(unique_events), 'none_abstain')

    robust = evaluate_scenarios(
        constraints, paths_by_shard, hard_domains, family,
        limits=limits, risk_spent=total_spent, now=now,
    )
    if robust.status == DecisionStatus.ABSTAIN and robust.reason in ('path_contradiction', 'scenario_cap_exceeded') or robust.reason.startswith('equivocation:'):
        basis = 'none_abstain'
    elif has_det and has_stat:
        basis = 'hybrid_deterministic_statistical'
    elif has_stat:
        basis = 'statistical'
    else:
        basis = 'deterministic'
    return JointRiskResult(robust, total_spent, risk_limit, dict(unique_events), basis)


@dataclass(frozen=True)
class PlannerAction:
    action_id: str
    kind: str  # 'OPEN_PLANE' | 'AUDIT_SAMPLE' | 'ALT_PATH' | 'EXACT_FALLBACK'
    cost_bytes: int
    alpha_cost: Fraction
    covers: frozenset[tuple[str, ...]]
    depends_on: frozenset[str]
    estimated_only: bool = False

    def __post_init__(self) -> None:
        validate_id(self.action_id, name='action_id')
        if self.kind not in ('OPEN_PLANE', 'AUDIT_SAMPLE', 'ALT_PATH', 'EXACT_FALLBACK'):
            raise ValueError(f'invalid action kind: {self.kind}')
        if type(self.cost_bytes) is not int or self.cost_bytes < 0:
            raise ValueError('cost_bytes must be nonnegative strict int')
        if type(self.alpha_cost) is not Fraction or not (Fraction(0) <= self.alpha_cost < Fraction(1)):
            raise ValueError('alpha_cost must be an exact Fraction in [0, 1)')
        if type(self.estimated_only) is not bool:
            raise ValueError('estimated_only must be strict bool')


@dataclass(frozen=True)
class PlanDecision:
    action_kind: str
    action_id: str | None
    reason: str
    projected_gain_is_verified: bool = False
    deploy_authorized: bool = False


def unified_plan_action(
    current_status: DecisionStatus,
    *,
    critical_scenarios: Sequence[tuple[str, ...]],
    candidates: Sequence[PlannerAction],
    remaining_alpha: Fraction,
    remaining_bytes: int,
    high_discrepancy_detected: bool = False,
    audit_compute_limited: bool = False,
) -> PlanDecision:
    """Select next evidence action across progressive precision, audit, alt-path, or exact fallback."""
    if current_status in (DecisionStatus.PASS, DecisionStatus.FAIL):
        return PlanDecision('HOLD_DECIDED', None, f'already_{current_status.value.lower()}')
    if high_discrepancy_detected:
        return PlanDecision('EXACT_FALLBACK', None, 'high_discrepancy_exact_reference_required')
    if audit_compute_limited:
        return PlanDecision('EXACT_FALLBACK', None, 'audit_compute_limit_exact_reference_required')
    crit_set = frozenset(critical_scenarios)
    if not crit_set:
        return PlanDecision('EXACT_FALLBACK', None, 'no_identifiable_critical_scenario')

    feasible = []
    for cand in candidates:
        if cand.estimated_only:
            continue
        if cand.cost_bytes > remaining_bytes or cand.alpha_cost > remaining_alpha:
            continue
        uncovered = crit_set & cand.covers
        if not uncovered:
            continue
        # Cannot count an action whose own dependency is inside every scenario it claims to cover.
        surviving_covers = [s for s in uncovered if not (cand.depends_on & set(s))]
        if not surviving_covers:
            continue
        score = (Fraction(cand.cost_bytes, len(surviving_covers)), cand.alpha_cost, cand.action_id)
        feasible.append((score, cand))
    if not feasible:
        return PlanDecision('EXACT_FALLBACK', None, 'no_feasible_budgeted_action')
    _, chosen = min(feasible, key=lambda pair: pair[0])
    return PlanDecision(
        chosen.kind, chosen.action_id, 'selected_min_cost_per_critical_scenario',
        projected_gain_is_verified=False, deploy_authorized=False,
    )


@dataclass(frozen=True)
class AuditReceipt:
    contract_id: str
    generation: int
    risk_horizon: str
    risk_limit: list[int]
    total_risk_spent: list[int]
    unique_risk_events: dict[str, list[int]]
    registered_denominator: int
    k_failures: int
    before_bounds: list[int]
    after_bounds: list[int]
    by_scenario: dict[str, list[int]]
    decision: str
    evidence_basis: str
    audit_refs: tuple[dict[str, object], ...]
    trust_mode: str = 'research_fixture'
    deploy_authorized: bool = False
    key_id: str = ''
    node: str = ''
    group: str = ''
    signature: str = ''

    def __post_init__(self) -> None:
        if not is_sha256_hex(self.contract_id):
            raise ValueError('invalid contract_id')
        validate_id(self.risk_horizon, name='risk_horizon')
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('invalid generation')
        if type(self.registered_denominator) is not int or self.registered_denominator <= 0:
            raise ValueError('invalid registered_denominator')
        if type(self.k_failures) is not int or self.k_failures < 0:
            raise ValueError('invalid k_failures')
        if self.decision not in ('PASS', 'FAIL', 'ABSTAIN'):
            raise ValueError('invalid decision')
        if self.trust_mode not in ('research_fixture', 'authenticated'):
            raise ValueError('invalid trust_mode')
        # Phase 06 enforces deploy_authorized=False until Phase 07 deployment enforcement.
        if self.deploy_authorized is not False:
            raise ValueError('deploy_authorized must remain False in Phase 06')

    def body_dict(self) -> dict[str, object]:
        return {
            'after_bounds': list(self.after_bounds),
            'audit_refs': [dict(r) for r in self.audit_refs],
            'before_bounds': list(self.before_bounds),
            'by_scenario': {k: list(v) for k, v in sorted(self.by_scenario.items())},
            'contract_id': self.contract_id,
            'decision': self.decision,
            'deploy_authorized': self.deploy_authorized,
            'evidence_basis': self.evidence_basis,
            'generation': self.generation,
            'k_failures': self.k_failures,
            'registered_denominator': self.registered_denominator,
            'risk_horizon': self.risk_horizon,
            'risk_limit': list(self.risk_limit),
            'total_risk_spent': list(self.total_risk_spent),
            'trust_mode': self.trust_mode,
            'unique_risk_events': {k: list(v) for k, v in sorted(self.unique_risk_events.items())},
        }

    def to_dict(self) -> dict[str, object]:
        data = self.body_dict()
        data.update({
            'group': self.group, 'key_id': self.key_id,
            'node': self.node, 'signature': self.signature,
        })
        return data

    def canonical_payload(self) -> bytes:
        return canonical_bytes(self.to_dict())

    @property
    def receipt_hash(self) -> str:
        return digest(AUDIT_RECEIPT_HASH_DOMAIN, canonical_bytes(self.body_dict()))


def sign_audit_receipt(
    receipt: AuditReceipt, private_key, *, key_id: str, node: str, group: str
) -> AuditReceipt:
    _require_backend()
    if type(receipt) is not AuditReceipt:
        raise ValueError('AuditReceipt required')
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError('Ed25519PrivateKey required')
    msg = digest(AUDIT_RECEIPT_SIGN_DOMAIN, canonical_bytes(receipt.body_dict())).encode('ascii')
    sig_hex = private_key.sign(msg).hex()
    return AuditReceipt(
        **{**receipt.body_dict(), 'key_id': key_id, 'node': node, 'group': group, 'signature': sig_hex}
    )


def verify_audit_receipt(receipt: AuditReceipt, key_registry: KeyRegistry) -> bool:
    if type(receipt) is not AuditReceipt or not isinstance(key_registry, KeyRegistry):
        return False
    if not (receipt.key_id and receipt.node and receipt.group and receipt.signature):
        return False
    msg = digest(AUDIT_RECEIPT_SIGN_DOMAIN, canonical_bytes(receipt.body_dict())).encode('ascii')
    return key_registry.verify_bytes(receipt.key_id, receipt.node, receipt.group, msg, receipt.signature)


def replay_audit_receipt(
    receipt: AuditReceipt,
    *,
    sum_constraint: Constraint,
    decision_constraint: Constraint,
    primary_paths: Mapping[str, Sequence[EvidencePath]],
    hard_domains: Mapping[tuple[str, str], Interval],
    family: ScenarioFamily,
    domain_registry: DomainRegistry,
    audit_inputs: Sequence[tuple[AuditSpec, BinaryScoreReport, Sequence[tuple[int, int, int]], str]],
    field_name: str = 'correct_count',
) -> bool:
    """Independently recompute every audit interval, scenario bound, risk total, and decision."""
    if type(receipt) is not AuditReceipt:
        return False
    r_limit = Fraction(receipt.risk_limit[0], receipt.risk_limit[1])
    before = evaluate_joint_risk_scenarios(
        (sum_constraint,), primary_paths, hard_domains, family,
        domain_registry=domain_registry, risk_limit=r_limit,
    )
    if before.robust.robust.get(sum_constraint.constraint_id) is None:
        return False
    if before.robust.robust[sum_constraint.constraint_id].to_list() != receipt.before_bounds:
        return False

    enhanced: dict[str, list[EvidencePath]] = {k: list(v) for k, v in primary_paths.items()}
    ref_by_id = {ref['audit_id']: ref for ref in receipt.audit_refs}
    if len(ref_by_id) != len(audit_inputs):
        return False
    for spec, report, sample, lineage in audit_inputs:
        spec.validate_against_report(report)
        if spec.audit_id not in ref_by_id:
            return False
        outcome = evaluate_audit_outcome(
            report.sample_count, report.claimed_correct, sample, spec.alpha, max_work=spec.max_cdf_work
        )
        if outcome.status != 'OK' or outcome.interval is None:
            return False
        ref = ref_by_id[spec.audit_id]
        if (
            ref.get('report_root') != report.report_root
            or ref.get('interval') != outcome.interval.to_list()
            or ref.get('upper_disagreements') != outcome.upper_disagreements
            or ref.get('observed_disagreements') != outcome.observed_disagreements
            or ref.get('sample_size') != outcome.sample_size
            or ref.get('alpha') != list(fraction_pair(spec.alpha))
        ):
            return False
        path = EvidencePath(
            path_id=spec.audit_id, shard_id=spec.shard_id, version=1,
            cells={field_name: outcome.interval}, requires=spec.required_domains,
            provenance=spec.evaluator_id, data_lineage=lineage,
            audit_ids=(spec.audit_id,), expires_at=spec.expires_at,
            trust_mode=spec.trust_mode, evidence_kind='statistical',
            alpha_allocation=spec.alpha, risk_event_id=spec.audit_id,
        )
        enhanced.setdefault(spec.shard_id, []).append(path)

    after_sum = evaluate_joint_risk_scenarios(
        (sum_constraint,), enhanced, hard_domains, family,
        domain_registry=domain_registry, risk_limit=r_limit,
    )
    after_dec = evaluate_joint_risk_scenarios(
        (decision_constraint,), enhanced, hard_domains, family,
        domain_registry=domain_registry, risk_limit=r_limit,
    )
    expected_by_scen = {
        ('+').join(sorted(sr.failed)) or 'none': sr.bounds_by_constraint[sum_constraint.constraint_id].to_list()
        for sr in after_sum.robust.by_scenario
    }
    expected_events = {k: list(fraction_pair(v)) for k, v in sorted(after_sum.unique_risk_events.items())}
    return (
        after_sum.robust.robust[sum_constraint.constraint_id].to_list() == receipt.after_bounds
        and expected_by_scen == receipt.by_scenario
        and after_dec.robust.status.value == receipt.decision
        and after_sum.evidence_basis == receipt.evidence_basis
        and expected_events == receipt.unique_risk_events
        and list(fraction_pair(after_sum.risk_spent)) == receipt.total_risk_spent
    )


def save_audit_receipt(db_path: str | Path, receipt: AuditReceipt) -> str:
    """Persist an immutable AuditReceipt in an isolated audit_receipts SQLite table."""
    target = Path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    rhash = receipt.receipt_hash
    payload = receipt.canonical_payload()
    db = sqlite3.connect(target, timeout=15, isolation_level=None)
    try:
        db.execute('PRAGMA busy_timeout=15000')
        mode = db.execute('PRAGMA journal_mode').fetchone()[0]
        if str(mode).lower() != 'wal':
            db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        db.execute('''
            CREATE TABLE IF NOT EXISTS aegis_audit_receipts(
                receipt_hash TEXT PRIMARY KEY,
                contract_id TEXT NOT NULL,
                risk_horizon TEXT NOT NULL,
                generation INTEGER NOT NULL,
                payload BLOB NOT NULL
            )
        ''')
        db.execute('BEGIN IMMEDIATE')
        old = db.execute(
            'SELECT payload FROM aegis_audit_receipts WHERE receipt_hash=?', (rhash,)
        ).fetchone()
        if old is not None:
            if old[0] != payload:
                db.execute('ROLLBACK')
                raise ValueError('conflicting audit receipt hash')
            db.execute('COMMIT')
            return rhash
        db.execute(
            'INSERT INTO aegis_audit_receipts VALUES(?,?,?,?,?)',
            (rhash, receipt.contract_id, receipt.risk_horizon, receipt.generation, payload),
        )
        db.execute('COMMIT')
        return rhash
    finally:
        db.close()


def read_audit_receipts_ro(path: str | Path, *, limit: int = 20) -> list[dict[str, object]]:
    """Bounded read-only query of persisted Aegis audit receipts."""
    if type(limit) is not int or not (1 <= limit <= 100):
        raise ValueError('limit must be in [1, 100]')
    target = Path(path).resolve()
    if not target.is_file():
        raise ValueError('audit database does not exist')
    db = sqlite3.connect(target.as_uri() + '?mode=ro', uri=True, timeout=1)
    try:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='aegis_audit_receipts'"
        ).fetchone()
        if not exists:
            return []
        rows = db.execute(
            'SELECT receipt_hash, payload FROM aegis_audit_receipts '
            'WHERE length(payload)<=262144 ORDER BY rowid DESC LIMIT ?',
            (limit,),
        ).fetchall()
        out = []
        for rhash, payload in rows:
            parsed = parse_canonical(payload, max_bytes=262144)
            parsed['receipt_hash'] = rhash
            parsed['deploy_authorized'] = False
            out.append(parsed)
        return out
    finally:
        db.close()
