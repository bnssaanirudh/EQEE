import unittest
import dataclasses
from pathlib import Path

from eqee.evidence import Capsule, witness
from eqee.locality import DecisionRule
from eqee.persistence import SQLiteLedger
from eqee.pipeline import RoundController, Submission
from eqee.precision import FieldPolicy, decode_state, encode_state
from eqee.replay import SQLiteReplayWindow
from eqee.schema import payload_digest, state_from_payload, state_to_payload, verify_payload
from eqee.signing import KeyRegistry, generate_private_key, sign_capsule
from eqee.state import EvaluationState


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


class SchemaTests(unittest.TestCase):
    def test_canonical_payload_round_trip_and_digest(self):
        payload = state_to_payload(state())
        self.assertEqual(payload, state_to_payload(state()))
        self.assertEqual(state_from_payload(payload), state())
        expected = payload_digest(payload)
        self.assertTrue(verify_payload(payload, expected))
        self.assertFalse(verify_payload(payload + b" ", expected))

    def test_rejects_oversized_malformed_and_unknown_fields(self):
        payload = state_to_payload(state())
        with self.assertRaises(ValueError):
            state_from_payload(payload, max_bytes=len(payload) - 1)
        with self.assertRaises(ValueError):
            state_from_payload(b'{"schema_version":NaN}')
        with self.assertRaises(ValueError):
            state_from_payload(payload[:-1] + b',"unexpected":1}')
        with self.assertRaises(ValueError):
            state_from_payload(b'{"schema_version":1,"schema_version":1}')

    def test_huge_json_integer_is_rejected_as_a_value_error(self):
        payload = (b'{"schema_version":1,"loss_sum":' + b"9" * 1000
                   + b',"sample_count":10,"correct_count":7,"confusion_matrix":'
                   b'[[4,1],[2,3]],"class_support":[5,5],"calibration_count":'
                   b'[4,6],"calibration_confidence_sum":[1.0,4.2],'
                   b'"calibration_correct_count":[2,5],"brier_sum":1.8}')
        with self.assertRaises(ValueError):
            state_from_payload(payload)


class PrecisionTests(unittest.TestCase):
    def test_preserves_exact_fields_and_respects_total_budget(self):
        policies = {
            "loss_sum": FieldPolicy(10.0, 0.0, 0.0, 1.0),
            "calibration_confidence_sum": FieldPolicy(1.0, 0.0, 0.0, 1.0),
            "brier_sum": FieldPolicy(1.0, 0.0, 0.0, 1.0),
        }
        encoded = encode_state(state(loss_sum=2.003), policies, budget=227)
        restored = decode_state(encoded)
        self.assertLessEqual(encoded.total_bytes, 227)
        self.assertNotEqual(encoded.modes["loss_sum"], "f16")
        self.assertEqual(restored.sample_count, 10)
        self.assertEqual(restored.confusion_matrix, ((4, 1), (2, 3)))
        self.assertEqual(restored.class_support, (5, 5))
        self.assertAlmostEqual(restored.loss_sum, 2.003, places=6)

    def test_rejects_budget_below_exact_and_minimum_lossy_state(self):
        policies = {
            name: FieldPolicy(1.0, 0.0, 0.0, 1.0)
            for name in ("loss_sum", "calibration_confidence_sum", "brier_sum")
        }
        with self.assertRaises(ValueError):
            encode_state(state(), policies, budget=220)


def submission(node, group, *, payload=None, digest=None):
    state_payload = payload if payload is not None else state_to_payload(state())
    state_digest = digest if digest is not None else payload_digest(state_payload)
    capsule = Capsule(
        node=node,
        round_id=1,
        seq=1,
        challenge="challenge",
        model="model",
        config="config",
        timestamp=10.0,
        support=10,
        quality=1.0,
        group=group,
        witness=witness(9),
        valid=True,
        payload_digest=state_digest,
    )
    return Submission(capsule, state_payload)


class PipelineTests(unittest.TestCase):
    def test_valid_round_aggregates_state_and_applies_metric_rule(self):
        controller = RoundController(
            round_id=1,
            challenge="challenge",
            model="model",
            config="config",
            reference_witness=witness(9),
            decision_rule=DecisionRule("accuracy", "ge", 0.65),
            minimum_coverage=0.75,
        )
        result = controller.evaluate(
            [submission(str(index), str(index % 2)) for index in range(4)],
            now=10.0,
            expected_total_support=40,
        )
        self.assertEqual(result.decision, "accept")
        self.assertEqual(result.reason, "bounded_metric")
        self.assertAlmostEqual(result.metric_value, 0.7)
        self.assertAlmostEqual(result.coverage, 1.0)
        self.assertEqual(result.admitted_nodes, ("0", "1", "2", "3"))
        self.assertEqual(result.rejected_nodes, ())

    def test_tampered_payload_is_rejected_and_low_coverage_abstains(self):
        controller = RoundController(
            round_id=1,
            challenge="challenge",
            model="model",
            config="config",
            reference_witness=witness(9),
            decision_rule=DecisionRule("accuracy", "ge", 0.65),
            minimum_coverage=0.9,
        )
        reports = [submission(str(index), str(index % 2)) for index in range(4)]
        reports[0] = submission("0", "0", payload=reports[0].payload + b" ",
                                digest=reports[0].capsule.payload_digest)
        result = controller.evaluate(reports, now=10.0, expected_total_support=40)
        self.assertEqual(result.decision, "abstain")
        self.assertEqual(result.reason, "coverage")
        self.assertAlmostEqual(result.coverage, 0.75)
        self.assertEqual(result.rejected_nodes, ("0",))

    def test_required_signatures_and_persistent_replay_are_enforced(self):
        replay_path = Path(__file__).parent / "runtime" / "pipeline-replay.sqlite3"
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(replay_path) + suffix)
            candidate.unlink(missing_ok=True)
            self.addCleanup(candidate.unlink, missing_ok=True)
        registry = KeyRegistry()
        reports = []
        for index in range(4):
            private_key = generate_private_key()
            key_id = f"round-key-{index}"
            registry.add(key_id, private_key.public_key(),
                         node=str(index), group=str(index % 2))
            report = submission(str(index), str(index % 2))
            reports.append(dataclasses.replace(
                report,
                capsule=sign_capsule(report.capsule, private_key, key_id),
            ))

        replay = SQLiteReplayWindow(replay_path)
        first = RoundController(
            round_id=1,
            challenge="challenge",
            model="model",
            config="config",
            reference_witness=witness(9),
            decision_rule=DecisionRule("accuracy", "ge", 0.65),
            replay_window=replay,
            key_registry=registry,
            require_signature=True,
        ).evaluate(reports, now=10.0, expected_total_support=40)
        self.assertEqual(first.decision, "accept")
        replay.close()

        reopened = SQLiteReplayWindow(replay_path)
        second = RoundController(
            round_id=1,
            challenge="challenge",
            model="model",
            config="config",
            reference_witness=witness(9),
            decision_rule=DecisionRule("accuracy", "ge", 0.65),
            replay_window=reopened,
            key_registry=registry,
            require_signature=True,
        ).evaluate(reports, now=11.0, expected_total_support=40)
        self.assertEqual(second.decision, "abstain")
        self.assertEqual(second.reason, "no_admissible_state")
        self.assertEqual(second.rejected_nodes, ("0", "1", "2", "3"))
        reopened.close()

    def test_required_signature_rejects_unsigned_capsule(self):
        registry = KeyRegistry()
        controller = RoundController(
            round_id=1,
            challenge="challenge",
            model="model",
            config="config",
            reference_witness=witness(9),
            decision_rule=DecisionRule("accuracy", "ge", 0.65),
            key_registry=registry,
            require_signature=True,
        )
        result = controller.evaluate(
            [submission(str(index), str(index % 2)) for index in range(4)],
            now=10.0,
            expected_total_support=40,
        )
        self.assertEqual(result.reason, "no_admissible_state")


class PersistenceTests(unittest.TestCase):
    def ledger_path(self, name):
        path = Path(__file__).parent / "runtime" / name
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(str(path) + suffix)
            candidate.unlink(missing_ok=True)
            self.addCleanup(candidate.unlink, missing_ok=True)
        return path

    def test_state_and_idempotent_action_survive_reopen(self):
        path = self.ledger_path("reopen.sqlite3")
        ledger = SQLiteLedger(path, {"loss_precision": 16})
        ledger.apply("loss_precision", 32, "A1-1", expected_version=0)
        ledger.apply("loss_precision", 32, "A1-1", expected_version=0)
        ledger.close()

        reopened = SQLiteLedger(path)
        self.assertEqual(reopened.snapshot(), {"loss_precision": 32})
        self.assertTrue(reopened.verify())
        reopened.undo("A1-1")
        self.assertEqual(reopened.snapshot(), {"loss_precision": 16})
        reopened.close()

    def test_stale_version_and_conflicting_undo_fail_closed(self):
        ledger = SQLiteLedger(self.ledger_path("conflict.sqlite3"), {"bits": 16})
        with self.assertRaises(ValueError):
            ledger.apply("bits", 32, "bad", expected_version=1)
        ledger.apply("bits", 32, "A1", expected_version=0)
        ledger.apply("bits", 64, "A2", expected_version=1)
        with self.assertRaises(ValueError):
            ledger.undo("A1")
        ledger.close()


if __name__ == "__main__":
    unittest.main()
