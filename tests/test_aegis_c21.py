"""C21: BlockDescriptor signed/offset fixed-point representation and prefix bounds."""
from fractions import Fraction
import unittest

from eqee.aegis_commitment import BlockDescriptor, prefix_interval
from eqee.aegis_types import Interval


class AegisBlockDescriptorTests(unittest.TestCase):
    def test_four_bit_prefix_and_complete_bounds(self):
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=1, context='ctx-1')
        # Four-bit z=9 (1001b): 2-bit MSB prefix 2 (10b) -> [8, 11]; complete 4-bit prefix 9 -> [9, 9]
        self.assertEqual(prefix_interval(desc, prefix_bits=2, prefix_value=2), Interval(8, 11))
        self.assertEqual(prefix_interval(desc, prefix_bits=4, prefix_value=9), Interval(9, 9))
        self.assertEqual(prefix_interval(desc, prefix_bits=0, prefix_value=0), Interval(0, 15))
        # Signed offset representation: offset=-8 maps z=9 to value 1, [8,11] to [0,3]
        signed = BlockDescriptor(width=4, offset=-8, scale=Fraction(1), count=1, context='ctx-s')
        self.assertEqual(prefix_interval(signed, prefix_bits=2, prefix_value=2), Interval(0, 3))
        self.assertEqual(prefix_interval(signed, prefix_bits=4, prefix_value=9), Interval(1, 1))

    def test_invalid_descriptor_and_prefix_rejected(self):
        for kwargs in (
            {'width': 0}, {'width': 65}, {'width': True},
            {'offset': 1.5}, {'offset': True},
            {'scale': Fraction(0)}, {'scale': Fraction(-1)}, {'scale': 1},
            {'count': 0}, {'count': 129}, {'context': ''},
        ):
            base = dict(width=4, offset=0, scale=Fraction(1), count=1, context='c')
            base.update(kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                BlockDescriptor(**base)
        desc = BlockDescriptor(width=4, offset=0, scale=Fraction(1), count=1, context='c')
        with self.assertRaises(ValueError):
            prefix_interval(desc, prefix_bits=5, prefix_value=0)
        with self.assertRaises(ValueError):
            prefix_interval(desc, prefix_bits=2, prefix_value=4)
        with self.assertRaises(ValueError):
            prefix_interval(desc, prefix_bits=-1, prefix_value=0)
