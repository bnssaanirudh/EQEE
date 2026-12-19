"""C11: Safe adapter from existing eqee.contracts.DecisionContract."""
from fractions import Fraction
import unittest

from eqee.aegis_constraints import Constraint, Term
from eqee.aegis_contract import FieldSpec, from_legacy
from eqee.aegis_types import Interval
from eqee.contracts import ClientSupport, DecisionContract


def legacy_contract(**overrides):
    defaults = dict(
        tenant_id='tenant',
        round_id='round-1',
        coordinator_epoch=1,
        model_digest='a' * 64,
        dataset_manifest_digest='b' * 64,
        preprocessing_digest='c' * 64,
        schema_digest='d' * 64,
        metric='accuracy',
        comparator='ge',
        threshold=0.8,
        population='registered',
        expected_support=(ClientSupport('s1', 'g1', 2), ClientSupport('s2', 'g2', 1)),
        missingness_policy='worst_case',
        trust_policy='synthetic_fixture',
        deadline=500.0,
        byte_limit=10_000,
        cpu_limit_seconds=5.0,
        value_range=(0.0, 1.0),
    )
    defaults.update(overrides)
    return DecisionContract(**defaults)


class AegisLegacyAdapterTests(unittest.TestCase):
    def _manifest(self):
        return {'s1': ('u1', 'u2'), 's2': ('u3',)}

    def _fields(self):
        return {
            's1': (FieldSpec('correct_count', Interval(0, 2), Fraction(1), True),),
            's2': (FieldSpec('correct_count', Interval(0, 1), Fraction(1), True),),
        }

    def _constraints(self):
        return (Constraint('acc', (Term('s1', 'correct_count', -5), Term('s2', 'correct_count', -5)), 12),)

    def test_adapts_registered_support_without_upgrading_trust(self):
        legacy = legacy_contract()
        v1 = from_legacy(
            legacy,
            self._manifest(),
            self._fields(),
            self._constraints(),
            baseline_digest='1' * 64,
            evaluator_digest='2' * 64,
            issued_at=10,
            expires_at=500,
        )
        self.assertEqual(v1.total_support, legacy.expected_total)
        self.assertEqual(v1.model_digest, legacy.model_digest)
        self.assertEqual(v1.dataset_manifest_digest, legacy.dataset_manifest_digest)
        self.assertEqual(v1.trust_mode, 'research_fixture')

    def test_mismatched_support_or_admitted_only_rejected(self):
        legacy = legacy_contract()
        # Wrong shard member count vs expected_support
        with self.assertRaises(ValueError):
            from_legacy(
                legacy,
                {'s1': ('u1',), 's2': ('u2', 'u3')},
                {
                    's1': (FieldSpec('correct_count', Interval(0, 1), Fraction(1), True),),
                    's2': (FieldSpec('correct_count', Interval(0, 2), Fraction(1), True),),
                },
                self._constraints(),
                baseline_digest='1' * 64,
                evaluator_digest='2' * 64,
                issued_at=10,
                expires_at=500,
            )
        # Missing shard in manifest rejected
        with self.assertRaises(ValueError):
            from_legacy(
                legacy,
                {'s1': ('u1', 'u2')},
                {'s1': (FieldSpec('correct_count', Interval(0, 2), Fraction(1), True),)},
                (Constraint('acc', (Term('s1', 'correct_count', -1),), 1),),
                baseline_digest='1' * 64,
                evaluator_digest='2' * 64,
                issued_at=10,
                expires_at=500,
            )
        # Admitted-only legacy contract cannot pretend to be registered
        with self.assertRaises(ValueError):
            from_legacy(
                legacy_contract(population='admitted'),
                self._manifest(),
                self._fields(),
                self._constraints(),
                baseline_digest='1' * 64,
                evaluator_digest='2' * 64,
                issued_at=10,
                expires_at=500,
            )
