import math
import unittest

from eqee.locality import DecisionRule, FailureLocalityGraph
from eqee.state import EvaluationState, aggregate_states


def valid_state(**changes):
    values = dict(
        schema_version=1,
        loss_sum=2.0,
        sample_count=10,
        correct_count=7,
        confusion_matrix=((4, 1), (2, 3)),
        class_support=(5, 5),
        calibration_count=(4, 6),
        calibration_confidence_sum=(1.0, 4.2),
        calibration_correct_count=(2, 5),
        brier_sum=1.8,
    )
    values.update(changes)
    return EvaluationState(**values)


class EvaluationStateTests(unittest.TestCase):
    def test_metrics_have_hand_checked_values(self):
        state = valid_state()
        self.assertAlmostEqual(state.mean_loss, 0.2)
        self.assertAlmostEqual(state.accuracy, 0.7)
        self.assertAlmostEqual(state.brier_score, 0.18)
        self.assertAlmostEqual(state.expected_calibration_error, 0.18)

    def test_rejects_cross_field_count_mismatch(self):
        invalid = (
            dict(confusion_matrix=((4, 1), (2, 2))),
            dict(class_support=(6, 4)),
            dict(correct_count=6),
            dict(calibration_count=(4, 5)),
            dict(calibration_correct_count=(2, 7)),
        )
        for changes in invalid:
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    valid_state(**changes)

    def test_rejects_invalid_types_ranges_and_schema(self):
        invalid = (
            dict(schema_version=2),
            dict(sample_count=0),
            dict(sample_count=True),
            dict(loss_sum=math.nan),
            dict(loss_sum=-0.1),
            dict(confusion_matrix=((4, -1), (2, 5))),
            dict(confusion_matrix=((7,), (3,))),
            dict(calibration_confidence_sum=(1.0, 6.1)),
            dict(brier_sum=20.1),
        )
        for changes in invalid:
            with self.subTest(changes=changes):
                with self.assertRaises(ValueError):
                    valid_state(**changes)

    def test_huge_integer_numeric_fields_fail_closed(self):
        huge = 10 ** 1000
        for changes in (dict(loss_sum=huge), dict(brier_sum=huge),
                        dict(calibration_confidence_sum=(huge, 0.0))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                valid_state(**changes)

    def test_aggregation_preserves_sufficient_statistics_and_coverage(self):
        report = aggregate_states(
            [valid_state(), valid_state(loss_sum=3.0, correct_count=6,
                                        confusion_matrix=((3, 2), (2, 3)),
                                        calibration_correct_count=(1, 5),
                                        brier_sum=2.2)],
            expected_total_support=25,
        )
        self.assertEqual(report.state.sample_count, 20)
        self.assertEqual(report.state.confusion_matrix, ((7, 3), (4, 6)))
        self.assertAlmostEqual(report.state.mean_loss, 0.25)
        self.assertAlmostEqual(report.state.accuracy, 0.65)
        self.assertEqual(report.excluded_support, 5)
        self.assertAlmostEqual(report.coverage, 0.8)


class FailureLocalityTests(unittest.TestCase):
    def test_dependency_closure_and_minimum_recovery_scope(self):
        graph = FailureLocalityGraph(
            version=1,
            state_fields={'loss_sum', 'sample_count', 'confusion_matrix'},
            edges={
                'loss_sum': {'mean_loss'},
                'sample_count': {'mean_loss', 'accuracy'},
                'confusion_matrix': {'accuracy', 'per_class_recall'},
                'mean_loss': {'deployment_gate'},
                'accuracy': {'deployment_gate'},
            },
        )
        self.assertEqual(
            graph.affected_outputs({'loss_sum'}),
            {'mean_loss', 'deployment_gate'},
        )
        self.assertEqual(
            graph.recovery_scope({'per_class_recall'}),
            {'confusion_matrix'},
        )
        self.assertEqual(
            graph.recovery_scope({'deployment_gate'}),
            {'loss_sum', 'sample_count', 'confusion_matrix'},
        )

    def test_rejects_cycles_unknown_nodes_and_versions(self):
        with self.assertRaises(ValueError):
            FailureLocalityGraph(1, {'a'}, {'a': {'b'}, 'b': {'a'}})
        with self.assertRaises(ValueError):
            FailureLocalityGraph(1, {'missing'}, {'a': {'b'}})
        with self.assertRaises(ValueError):
            FailureLocalityGraph(2, {'a'}, {'a': {'b'}})

    def test_threshold_rule_uses_uncertainty_interval(self):
        loss_gate = DecisionRule('mean_loss', 'le', 0.5)
        self.assertEqual(loss_gate.evaluate(0.45, error=0.02), 'accept')
        self.assertEqual(loss_gate.evaluate(0.55, error=0.02), 'reject')
        self.assertEqual(loss_gate.evaluate(0.50, error=0.02), 'abstain')

        accuracy_gate = DecisionRule('accuracy', 'ge', 0.8)
        self.assertEqual(accuracy_gate.evaluate(0.85, error=0.01), 'accept')
        self.assertEqual(accuracy_gate.evaluate(0.75, error=0.01), 'reject')
        self.assertEqual(accuracy_gate.evaluate(0.80, error=0.01), 'abstain')


if __name__ == '__main__':
    unittest.main()
