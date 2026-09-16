import copy
import math
import random
import unittest

from eqee.codec import Packet, allocate, decode, encode
from eqee.evidence import Capsule, Gate, quorum, witness
from eqee.recovery import Ledger


class CodecTests(unittest.TestCase):
    def test_modes_and_bounds(self):
        xs = [0.001, 0.33, 1.001, 23.75]
        for mode in ('f64', 'f32', 'f16', 'u8'):
            packet = encode(xs, mode)
            self.assertEqual(len(xs), len(decode(packet)))
            self.assertLessEqual(max(abs(a-b) for a,b in zip(xs, decode(packet))), packet.error)
            self.assertEqual(packet.nbytes, len(packet.wire))

    def test_exact_counts_above_float_precision(self):
        xs = [0, 2**53+1, 2**64-1]
        self.assertEqual(decode(encode(xs, 'count')), xs)

    def test_invalid_numeric_input(self):
        for xs, mode in [([], 'f32'), ([math.nan], 'f32'), ([math.inf], 'u8'), ([-1], 'count'), ([1.5], 'count'), ([65536.0], 'f16')]:
            with self.assertRaises(ValueError):
                encode(xs, mode)

    def test_constant_u8(self):
        self.assertEqual(decode(encode([2.5]*10, 'u8')), [2.5]*10)

    def test_randomized_10000_numeric_vectors(self):
        rng = random.Random(613)
        for _ in range(10000):
            values = [rng.uniform(-100, 100) for _ in range(4)]
            for mode in ('f64', 'f32', 'f16', 'u8'):
                packet = encode(values, mode)
                self.assertLessEqual(max(abs(a-b) for a,b in zip(values, decode(packet))), packet.error)

    def test_malformed_packet(self):
        packet = encode([1.0, 2.0], 'f32')
        for wire in (packet.wire[:-1], packet.wire+b'\x00', b'\xff'+packet.wire[1:]):
            with self.assertRaises(ValueError):
                decode(Packet(wire, packet.error, packet.entropy))

    def test_budget_is_hard(self):
        blocks = {'loss': [0.2, 0.3, 0.4], 'telemetry': [1.0, 1.1]}
        with self.assertRaises(ValueError):
            allocate(blocks, {'loss': 1, 'telemetry': 0}, 1)
        result = allocate(blocks, {'loss': 1, 'telemetry': 0}, 150)
        self.assertLessEqual(sum(p.nbytes for p in result.values()), 150)
        self.assertEqual(result['loss'].error, 0)


def capsule(node='n0', **changes):
    data = dict(node=node, round_id=1, seq=1, challenge='c1', model='m1', config='v1', timestamp=10.0, support=100, quality=1.0, group='a', witness=witness(4), valid=True)
    data.update(changes)
    return Capsule(**data)


class EvidenceTests(unittest.TestCase):
    def test_admission_replay_and_binding(self):
        gate = Gate(1, 'c1', 'm1', 'v1', witness(4))
        self.assertTrue(gate.admit(capsule(), 10))
        self.assertFalse(gate.admit(capsule(), 10))
        for changes in ({'model':'bad'}, {'challenge':'bad'}, {'timestamp':-100}, {'timestamp':11}, {'quality':math.nan}, {'witness':(100.,)}):
            self.assertFalse(gate.admit(capsule('other', **changes), 10))

    def test_coverage_and_cap(self):
        nodes = [capsule(str(i), group=str(i%2)) for i in range(4)]
        self.assertEqual(quorum(nodes)['decision'], 'accept')
        self.assertEqual(quorum(nodes[:1])['decision'], 'abstain')
        self.assertEqual(quorum([capsule(str(i)) for i in range(4)])['reason'], 'coverage')
        biased = [capsule('big', group='b')] + [capsule(str(i), support=1) for i in range(3)]
        self.assertEqual(quorum(biased)['reason'], 'influence_cap')

    def test_zero_evidence_and_duplicates(self):
        self.assertEqual(quorum([capsule(str(i), quality=0) for i in range(4)])['decision'], 'abstain')
        self.assertEqual(quorum([capsule()]*4)['reason'], 'duplicate_identity')

    def test_quorum_rejects_malformed_unhashable_and_huge_evidence(self):
        self.assertEqual(quorum([capsule(node=[], group='a')])['reason'], 'invalid_evidence')
        self.assertEqual(quorum([capsule(str(i), support=10 ** 1000,
                                          group=str(i % 2)) for i in range(4)])['reason'],
                         'invalid_evidence')

    def test_low_evidence_majority_does_not_dominate(self):
        strong = [capsule('s'+str(i), group=str(i%2)) for i in range(3)]
        weak = [capsule('w'+str(i), group=str(i%2), quality=0.01, valid=False) for i in range(7)]
        self.assertEqual(quorum(strong+weak)['decision'], 'accept')


class RecoveryTests(unittest.TestCase):
    def test_inverse_and_idempotency(self):
        ledger = Ledger({'loss':16, 'count':123})
        ledger.apply('loss', 32, 'a1')
        ledger.apply('loss', 32, 'a1')
        self.assertEqual(len(ledger.entries), 1)
        ledger.undo('a1')
        self.assertEqual(ledger.state, {'loss':16, 'count':123})
        self.assertTrue(ledger.verify())

    def test_conflict_and_tamper(self):
        ledger = Ledger({'loss':16})
        ledger.apply('loss', 32, 'a1')
        with self.assertRaises(ValueError):
            ledger.apply('loss', 64, 'a1')
        ledger.apply('loss', 64, 'a2')
        with self.assertRaises(ValueError):
            ledger.undo('a1')
        ledger.entries[0]['after'] = 9
        self.assertFalse(ledger.verify())


if __name__ == '__main__':
    unittest.main()
