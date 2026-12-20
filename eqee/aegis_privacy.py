"""EQEE-X Aegis privacy-aware evidence handling and optional analyzed DP (C153).

Provides data minimization, HMAC pseudonymization separating real client IDs
from evaluation records, receipt redaction, metadata leakage analysis, and an
opt-in Laplace DP count release mechanism with explicit epsilon accounting
(basic sequential composition) and conservative bound-widening disclosure.

CRITICAL: DP is NEVER applied silently to exact or statistical bounds; any
noisy DP count is explicitly flagged dp_noisy=True with its sensitivity=1,
epsilon, and failure probability beta.
"""
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import hmac
import math
import secrets
from typing import Mapping

from .aegis_types import validate_id

PSEUDONYM_DOMAIN = b'eqee-aegis/2:pseudonym:'


def pseudonymize_identity(real_id: str, secret_key: bytes, *, scope: str) -> str:
    """One-way HMAC-SHA256 pseudonym separating identities from evaluation payloads."""
    validate_id(real_id, name='real_id')
    validate_id(scope, name='scope')
    if type(secret_key) is not bytes or len(secret_key) < 32:
        raise ValueError('pseudonym secret_key must be >= 32 bytes')
    return hmac.new(secret_key, PSEUDONYM_DOMAIN + scope.encode('utf-8') + b'\x00' + real_id.encode('utf-8'), hashlib.sha256).hexdigest()[:24]


def minimize_report_fields(report_dict: Mapping[str, object], *, include_bits: bool = False) -> dict[str, object]:
    """Strip member lists, raw samples, and optional bit vectors before external export."""
    keep = (
        'contract_id', 'generation', 'sample_count', 'claimed_correct',
        'report_root', 'runtime_domain', 'commitment_domain', 'manifest_domain',
    )
    out = {k: report_dict[k] for k in keep if k in report_dict}
    if include_bits and 'packed_bits' in report_dict:
        out['packed_bits'] = report_dict['packed_bits']
    return out


def redact_receipt(receipt_dict: Mapping[str, object]) -> dict[str, object]:
    """Remove per-shard identifiers, node hostnames, and key material metadata."""
    redacted_refs = [
        {
            'sample_size': r.get('sample_size'),
            'observed_disagreements': r.get('observed_disagreements'),
            'upper_disagreements': r.get('upper_disagreements'),
            'alpha': r.get('alpha'),
        }
        for r in receipt_dict.get('audit_refs', ())
    ]
    return {
        'contract_id': receipt_dict.get('contract_id'),
        'generation': receipt_dict.get('generation'),
        'registered_denominator': receipt_dict.get('registered_denominator'),
        'decision': receipt_dict.get('decision'),
        'before_bounds': receipt_dict.get('before_bounds'),
        'after_bounds': receipt_dict.get('after_bounds'),
        'total_risk_spent': receipt_dict.get('total_risk_spent'),
        'risk_limit': receipt_dict.get('risk_limit'),
        'audit_refs_redacted': redacted_refs,
        'deploy_authorized': receipt_dict.get('deploy_authorized', False),
        'redacted': True,
    }


def analyze_metadata_leakage(sample_size: int, population_size: int, *, exposes_shard_counts: bool, exposes_timing: bool, exposes_raw_bits: bool) -> dict[str, object]:
    risks = []
    if exposes_raw_bits:
        risks.append('high:raw_per_record_bits_expose_individual_outcomes')
    if exposes_shard_counts:
        risks.append('medium:small_shard_counts_may_expose_subgroup_performance')
    if exposes_timing:
        risks.append('low:timing_side_channel_may_correlate_with_sample_difficulty')
    if population_size > 0 and sample_size / population_size > 0.25:
        risks.append('medium:large_audit_sample_fraction_increases_exposure')
    return {
        'sample_fraction': round(sample_size / population_size, 4) if population_size > 0 else None,
        'risk_items': risks,
        'dp_protection_active': False,
    }


@dataclass(frozen=True)
class DPCountRelease:
    noisy_count: float
    epsilon_spent: float
    sensitivity: int
    mechanism: str
    failure_beta_interval: tuple[float, float]
    dp_noisy: bool = True
    affects_exact_guarantee: bool = True


class LaplaceDPLedger:
    """Opt-in pure epsilon-DP Laplace mechanism (basic sequential composition) for sensitivity=1 counts."""

    def __init__(self, epsilon_budget: float) -> None:
        if not (type(epsilon_budget) in (int, float) and math.isfinite(epsilon_budget) and epsilon_budget > 0):
            raise ValueError('epsilon_budget must be finite positive number')
        self.epsilon_budget = float(epsilon_budget)
        self.epsilon_spent = 0.0

    @property
    def remaining(self) -> float:
        return max(0.0, self.epsilon_budget - self.epsilon_spent)

    def release_count(self, true_count: int, *, epsilon: float, beta: float = 0.05) -> DPCountRelease:
        if type(true_count) is not int or true_count < 0:
            raise ValueError('true_count must be nonnegative strict int')
        if not (math.isfinite(epsilon) and epsilon > 0):
            raise ValueError('epsilon must be finite positive')
        if not (0 < beta < 1):
            raise ValueError('beta must lie strictly in (0, 1)')
        if self.epsilon_spent + epsilon > self.epsilon_budget + 1e-12:
            raise ValueError(f'epsilon DP budget exhausted: {self.epsilon_spent} + {epsilon} > {self.epsilon_budget}')
        # Exact CSPRNG inverse CDF for Laplace(0, b = 1/epsilon).
        u = (secrets.randbelow(2**53 - 2) + 1) / float(2**53) - 0.5
        scale = 1.0 / epsilon
        noise = -scale * math.copysign(1.0, u) * math.log(1.0 - 2.0 * abs(u))
        self.epsilon_spent += epsilon
        noisy = true_count + noise
        radius = scale * math.log(1.0 / beta)  # P(|Lap(0,b)| > b ln(1/beta)) = beta
        return DPCountRelease(
            noisy_count=noisy,
            epsilon_spent=epsilon,
            sensitivity=1,
            mechanism='laplace_pure_eps_dp_csprng',
            failure_beta_interval=(noisy - radius, noisy + radius),
            dp_noisy=True,
            affects_exact_guarantee=True,
        )
