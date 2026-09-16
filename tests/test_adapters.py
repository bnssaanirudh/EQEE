import unittest

from eqee.adapters import dependency_status, state_from_predictions


class PredictionAdapterTests(unittest.TestCase):
    def test_builds_valid_multiclass_sufficient_statistics(self):
        state = state_from_predictions(
            labels=(0, 1, 2, 1),
            probabilities=(
                (0.8, 0.1, 0.1),
                (0.2, 0.7, 0.1),
                (0.2, 0.5, 0.3),
                (0.1, 0.2, 0.7),
            ),
            losses=(0.2, 0.3, 1.2, 1.5),
            calibration_bins=15,
        )
        self.assertEqual(state.sample_count, 4)
        self.assertEqual(state.correct_count, 2)
        self.assertEqual(state.class_support, (1, 2, 1))
        self.assertEqual(state.confusion_matrix, ((1, 0, 0), (0, 1, 1), (0, 1, 0)))
        self.assertEqual(sum(state.calibration_count), 4)
        self.assertAlmostEqual(state.loss_sum, 3.2)

    def test_supports_binary_and_fifty_bin_stress_shapes(self):
        binary = state_from_predictions(
            (0, 1), ((0.6, 0.4), (0.3, 0.7)), (0.5, 0.4),
            calibration_bins=2,
        )
        stress = state_from_predictions(
            tuple(range(100)),
            tuple(tuple(1.0 if i == j else 0.0 for j in range(100))
                  for i in range(100)),
            (0.0,) * 100,
            calibration_bins=50,
        )
        self.assertEqual(len(binary.calibration_count), 2)
        self.assertEqual(len(stress.class_support), 100)
        self.assertEqual(len(stress.calibration_count), 50)
        self.assertEqual(stress.accuracy, 1.0)

    def test_rejects_bad_probability_or_label_contracts(self):
        invalid = (
            ((0,), ((0.2, 0.2),), (1.0,)),
            ((2,), ((0.2, 0.8),), (1.0,)),
            ((0, 1), ((0.2, 0.8),), (1.0,)),
        )
        for labels, probabilities, losses in invalid:
            with self.subTest(labels=labels), self.assertRaises(ValueError):
                state_from_predictions(labels, probabilities, losses)

    def test_huge_numeric_inputs_are_rejected_as_value_errors(self):
        huge = 10 ** 1000
        with self.assertRaises(ValueError):
            state_from_predictions((0, 1), ((0.5, 0.5), (0.5, 0.5)),
                                   (huge, 1.0))
        with self.assertRaises(ValueError):
            state_from_predictions((0,), ((huge, 0.0),), (1.0,))


class DependencyDiagnosticTests(unittest.TestCase):
    def test_reports_optional_frameworks_without_import_failure(self):
        statuses = dependency_status()
        self.assertEqual(set(statuses), {"flwr", "torch"})
        for status in statuses.values():
            self.assertIsInstance(status.available, bool)
            self.assertTrue(status.install_hint)


if __name__ == "__main__":
    unittest.main()
