"""C30: Conservative calibration (ECE), Brier, and count conservation checks."""
from fractions import Fraction
import unittest

from eqee.aegis_constraints import (
    ece_interval_bound,
    validate_calibration_conservation,
)
from eqee.aegis_types import Interval


class AegisCalibrationConservationTests(unittest.TestCase):
    def test_hand_computed_ece_contained_and_conservation_checks(self):
        # Two bins over N=10:
        # Bin 0: count=4, correct=2 (acc=0.5), conf_sum in [24, 28] at scale 1/10 => avg_conf in [0.6, 0.7]
        #        |acc - avg_conf| * count in [4*0.1, 4*0.2] = [0.4, 0.8]
        # Bin 1: count=6, correct=5 (acc=5/6), conf_sum in [48, 54] at scale 1/10 => avg_conf in [0.8, 0.9]
        #        |acc - avg_conf| * count in [0, 6*(1/15)] = [0, 0.4]
        # Exact ECE in [0.4/10, 1.2/10] = [1/25, 3/25]
        validate_calibration_conservation(
            sample_count=10,
            correct_count=7,
            bin_counts=(4, 6),
            bin_correct=(2, 5),
        )
        lo, hi = ece_interval_bound(
            bin_counts=(4, 6),
            bin_correct=(2, 5),
            bin_conf_intervals=(Interval(24, 28), Interval(48, 54)),
            scale=Fraction(1, 10),
        )
        self.assertEqual((lo, hi), (Fraction(1, 25), Fraction(3, 25)))
        # Hand-checked point (conf_sum = 26, 50): ECE = (|2-2.6| + |5-5.0|) / 10 = 0.06
        self.assertTrue(lo <= Fraction(6, 100) <= hi)

        # Inconsistent totals rejected
        with self.assertRaises(ValueError):
            validate_calibration_conservation(sample_count=10, correct_count=7, bin_counts=(4, 5), bin_correct=(2, 5))
        with self.assertRaises(ValueError):
            validate_calibration_conservation(sample_count=10, correct_count=7, bin_counts=(4, 6), bin_correct=(2, 4))
        with self.assertRaises(ValueError):
            validate_calibration_conservation(sample_count=10, correct_count=7, bin_counts=(4, 6), bin_correct=(5, 2))
        # Confidence sum exceeding bin count rejected
        with self.assertRaises(ValueError):
            ece_interval_bound(
                bin_counts=(4, 6),
                bin_correct=(2, 5),
                bin_conf_intervals=(Interval(24, 41), Interval(48, 54)),
                scale=Fraction(1, 10),
            )
