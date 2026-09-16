import dataclasses
import random
import unittest
from pathlib import Path

from eqee.capabilities import Capabilities, negotiate
from eqee.codec import decode
from eqee.evidence import Capsule
from eqee.precision import FieldPolicy
from eqee.precision import decode_state, encode_state
from eqee.replay import SQLiteReplayWindow
from eqee.sensitivity import (
    build_field_policies,
    compare_allocators,
    estimate_sensitivity,
)
from eqee.signing import KeyRegistry, generate_private_key, sign_capsule
from eqee.state import EvaluationState
from eqee.witnesses import (
    calibrate_tolerance,
    classify_witness,
    localize_witness,
    operator_witness,
)


def state(**changes):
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


class SensitivityTests(unittest.TestCase):
    def test_known_additive_metrics_have_hand_derived_sensitivity(self):
        current = state()
        self.assertAlmostEqual(estimate_sensitivity(current, "loss_sum", 1.0), 0.1)
        self.assertAlmostEqual(estimate_sensitivity(current, "brier_sum", 1.0), 0.1)
        self.assertAlmostEqual(
            estimate_sensitivity(current, "calibration_confidence_sum", 0.1),
            0.1,
        )

    def test_policy_builder_combines_measured_and_configured_risk(self):
        policies = build_field_policies(
            state(),
            uncertainty={name: 0.1 for name in ("loss_sum", "calibration_confidence_sum", "brier_sum")},
            witness_risk={name: 0.2 for name in ("loss_sum", "calibration_confidence_sum", "brier_sum")},
            criticality={name: 0.3 for name in ("loss_sum", "calibration_confidence_sum", "brier_sum")},
        )
        self.assertIsInstance(policies["loss_sum"], FieldPolicy)
        self.assertAlmostEqual(policies["loss_sum"].importance, 0.7)

    def test_exhaustive_allocator_never_has_worse_objective_than_greedy(self):
        comparison = compare_allocators(
            {"a": [0.123, 1.234], "b": [3.456, 4.567]},
            {"a": 4.0, "b": 1.0},
            budget=44,
        )
        self.assertLessEqual(comparison.exhaustive_objective, comparison.greedy_objective)
        self.assertLessEqual(comparison.exhaustive_bytes, 44)
        self.assertLessEqual(comparison.greedy_bytes, 44)

    def test_10000_semantic_states_preserve_exact_invariants(self):
        rng = random.Random(8401)
        policies = {
            name: FieldPolicy(1.0, 0.1, 0.1, 0.1)
            for name in ("loss_sum", "calibration_confidence_sum", "brier_sum")
        }
        for _ in range(10_000):
            n = rng.randrange(4, 102, 2)
            support0 = n // 2
            support1 = n - support0
            correct0 = rng.randint(0, support0)
            correct1 = rng.randint(0, support1)
            current = state(
                sample_count=n,
                correct_count=correct0 + correct1,
                loss_sum=rng.random() * n,
                confusion_matrix=((correct0, support0-correct0),
                                  (support1-correct1, correct1)),
                class_support=(support0, support1),
                calibration_count=(support0, support1),
                calibration_confidence_sum=(rng.random()*support0,
                                            rng.random()*support1),
                calibration_correct_count=(correct0, correct1),
                brier_sum=rng.random() * 2 * n,
            )
            restored = decode_state(encode_state(current, policies, budget=1_000))
            self.assertEqual(restored.sample_count, n)
            self.assertEqual(restored.correct_count, current.correct_count)
            self.assertEqual(restored.confusion_matrix, current.confusion_matrix)
            self.assertEqual(restored.class_support, current.class_support)
            self.assertEqual(restored.calibration_count, current.calibration_count)
            self.assertEqual(
                restored.calibration_correct_count,
                current.calibration_correct_count,
            )


class CapabilityTests(unittest.TestCase):
    def test_negotiates_highest_schema_common_codecs_and_smallest_limit(self):
        server = Capabilities((1, 2), ("f64", "f32", "f16"), 1_000_000)
        client = Capabilities((1,), ("f32", "f16", "u8"), 64_000)
        result = negotiate(server, client)
        self.assertEqual(result.schema_version, 1)
        self.assertEqual(result.codecs, ("f32", "f16"))
        self.assertEqual(result.max_payload_bytes, 64_000)

    def test_no_common_schema_or_codec_fails(self):
        with self.assertRaises(ValueError):
            negotiate(Capabilities((1,), ("f64",), 10),
                      Capabilities((2,), ("f64",), 10))
        with self.assertRaises(ValueError):
            negotiate(Capabilities((1,), ("f64",), 10),
                      Capabilities((1,), ("u8",), 10))


class ReplayTests(unittest.TestCase):
    def replay_path(self):
        path = Path(__file__).parent / "runtime" / "replay.sqlite3"
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(path) + suffix)
            candidate.unlink(missing_ok=True)
            self.addCleanup(candidate.unlink, missing_ok=True)
        return path

    def test_replay_state_survives_restart_and_expires_by_time(self):
        path = self.replay_path()
        window = SQLiteReplayWindow(path, ttl_seconds=30)
        self.assertTrue(window.admit("node", round_id=1, sequence=1, now=10))
        self.assertFalse(window.admit("node", round_id=1, sequence=1, now=11))
        window.close()

        reopened = SQLiteReplayWindow(path, ttl_seconds=30)
        self.assertFalse(reopened.admit("node", round_id=1, sequence=1, now=12))
        self.assertTrue(reopened.admit("node", round_id=1, sequence=2, now=12))
        self.assertTrue(reopened.admit("node", round_id=1, sequence=1, now=50))
        reopened.close()

    def test_replay_and_sensitivity_large_numbers_fail_closed(self):
        with self.assertRaises(ValueError):
            SQLiteReplayWindow(Path(__file__).parent / "runtime" / "huge-replay.sqlite3",
                               ttl_seconds=10 ** 1000)
        with self.assertRaises(ValueError):
            estimate_sensitivity(state(), "loss_sum", perturbation=10 ** 1000)
        path = Path(__file__).parent / "runtime" / "huge-now.sqlite3"
        window = SQLiteReplayWindow(path)
        self.addCleanup(window.close)
        with self.assertRaises(ValueError):
            window.admit("node", round_id=1, sequence=1, now=10 ** 1000)


class SigningTests(unittest.TestCase):
    def capsule(self):
        return Capsule("n1", 1, 1, "c", "m", "v", 10.0, 10, 1.0,
                       "g", (1.0, 2.0), True, "a" * 64)

    def test_signature_verifies_and_tampering_or_retirement_fails(self):
        private_key = generate_private_key()
        registry = KeyRegistry()
        registry.add("key-1", private_key.public_key(), node="n1", group="g")
        signed = sign_capsule(self.capsule(), private_key, "key-1")
        self.assertTrue(registry.verify(signed))
        self.assertFalse(registry.verify(dataclasses.replace(signed, support=11)))
        registry.retire("key-1")
        self.assertFalse(registry.verify(signed))


class WitnessTests(unittest.TestCase):
    def test_calibrated_probe_accepts_honest_variation_and_detects_faults(self):
        reference = operator_witness(7, mode="f64")
        honest = [reference, operator_witness(7, mode="f64")]
        tolerance = calibrate_tolerance(reference, honest, absolute_floor=1e-12)
        self.assertEqual(classify_witness(reference, reference, tolerance), "consistent")

        faulty = operator_witness(8, mode="f64")
        self.assertEqual(classify_witness(reference, faulty, tolerance), "divergent")
        localized = localize_witness(
            reference,
            operator_witness(7, mode="f16"),
            tolerance,
            ("preprocessing", "numeric_mode", "operator_order", "reduction"),
        )
        self.assertIn("numeric_mode", localized)


if __name__ == "__main__":
    unittest.main()
