"""C05: Frozen exact integer Interval operations and endpoint cap enforcement."""
from dataclasses import FrozenInstanceError
import unittest

from eqee.aegis_types import (
    DEFAULT_MAX_ABS_ENDPOINT,
    Interval,
    add_intervals,
    intersect,
    scale_interval,
)


class AegisIntervalTests(unittest.TestCase):
    def test_exact_operations_and_immutability(self):
        self.assertEqual(intersect(Interval(2, 5), Interval(4, 7)), Interval(4, 5))
        self.assertEqual(scale_interval(-2, Interval(-2, 3)), Interval(-6, 4))
        self.assertEqual(scale_interval(0, Interval(-5, 9)), Interval(0, 0))
        self.assertEqual(scale_interval(3, Interval(1, 4)), Interval(3, 12))
        self.assertEqual(add_intervals(Interval(-5, 2), Interval(1, 6)), Interval(-4, 8))
        iv = Interval(1, 2)
        with self.assertRaises(FrozenInstanceError):
            iv.lo = 0

    def test_contradiction_bool_and_endpoint_caps(self):
        with self.assertRaises(ValueError):
            intersect(Interval(1, 3), Interval(4, 6))
        for lo, hi in ((5, 4), (True, 1), (0, False), (1.0, 2), ('1', 2)):
            with self.subTest(lo=lo, hi=hi), self.assertRaises(ValueError):
                Interval(lo, hi)
        huge = DEFAULT_MAX_ABS_ENDPOINT + 1
        with self.assertRaises(ValueError):
            Interval(0, huge)
        with self.assertRaises(ValueError):
            scale_interval(2, Interval(0, DEFAULT_MAX_ABS_ENDPOINT))
        with self.assertRaises(ValueError):
            add_intervals(Interval(0, DEFAULT_MAX_ABS_ENDPOINT), Interval(0, 1))
        with self.assertRaises(ValueError):
            scale_interval(True, Interval(1, 2))
