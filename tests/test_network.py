import unittest

from eqee.network import NetworkEvent, NetworkPolicy, simulate_network, summarize_network


class NetworkSimulationTests(unittest.TestCase):
    def test_healthy_trace_is_complete_and_reproducible(self):
        policy = NetworkPolicy(base_delay_ms=10, jitter_ms=2, seed=7)
        first = simulate_network(client_count=4, rounds=3, payload_bytes=120,
                                 policy=policy)
        second = simulate_network(client_count=4, rounds=3, payload_bytes=120,
                                  policy=policy)
        self.assertEqual(first, second)
        summary = summarize_network(first, client_count=4, rounds=3)
        self.assertEqual(summary["sent_messages"], 12)
        self.assertEqual(summary["delivered_messages"], 12)
        self.assertEqual(summary["application_bytes"], 1440)
        self.assertEqual(summary["full_coverage_rounds"], 3)
        self.assertEqual(summary["fault_detection_delay_rounds"], None)
        self.assertLessEqual(summary["delay_p50_ms"], summary["delay_p95_ms"])
        self.assertLessEqual(summary["delay_p95_ms"], summary["delay_p99_ms"])
        self.assertEqual(summary["trace_sha256"],
                         summarize_network(second, client_count=4, rounds=3)["trace_sha256"])

    def test_injected_dropout_has_a_defined_observable_delay(self):
        events = simulate_network(
            client_count=5, rounds=4, payload_bytes=64,
            policy=NetworkPolicy(base_delay_ms=1, jitter_ms=0, seed=2),
            fault_nodes=("0", "1"), fault_round=3,
        )
        summary = summarize_network(events, client_count=5, rounds=4,
                                    fault_nodes=("0", "1"), fault_round=3)
        self.assertEqual(summary["dropout_messages"], 4)
        self.assertEqual(summary["first_fault_signal_round"], 3)
        self.assertEqual(summary["fault_detection_delay_rounds"], 1)
        self.assertEqual(summary["full_coverage_rounds"], 2)
        self.assertEqual(summary["delivered_application_bytes"], 5 * 2 * 64 + 3 * 2 * 64)

    def test_losses_and_dropouts_conserve_message_and_byte_accounting(self):
        events = simulate_network(
            client_count=20, rounds=5, payload_bytes=200,
            policy=NetworkPolicy(loss_probability=.2, dropout_probability=.1, seed=41),
        )
        summary = summarize_network(events, client_count=20, rounds=5)
        self.assertEqual(summary["events"], 100)
        self.assertEqual(summary["delivered_messages"] + summary["missing_messages"], 100)
        self.assertEqual(summary["application_bytes"], 20_000)
        self.assertEqual(
            summary["delivered_application_bytes"]
            + (summary["missing_messages"] * 200),
            summary["application_bytes"],
        )
        self.assertGreater(summary["missing_messages"], 0)
        self.assertLess(summary["delivery_rate"], 1.0)

    def test_invalid_policy_and_trace_values_fail_closed(self):
        for kwargs in (
            {"loss_probability": 1.1},
            {"jitter_ms": -1},
            {"seed": True},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                NetworkPolicy(**kwargs)
        with self.assertRaises(ValueError):
            simulate_network(client_count=2, rounds=2, payload_bytes=1,
                             policy=NetworkPolicy(), fault_nodes=("2",), fault_round=1)
        with self.assertRaises(ValueError):
            simulate_network(client_count=2, rounds=2, payload_bytes=1,
                             policy=NetworkPolicy(), fault_nodes=(["0"],), fault_round=1)
        with self.assertRaises(ValueError):
            summarize_network((NetworkEvent(1, "0", 1, True, 1.0, "delivered"),),
                              client_count=2, rounds=1)
        events = simulate_network(client_count=2, rounds=1, payload_bytes=1,
                                  policy=NetworkPolicy())
        with self.assertRaises(ValueError):
            summarize_network(events, client_count=2, rounds=1,
                              fault_nodes=("unknown",), fault_round=1)
        with self.assertRaises(ValueError):
            NetworkEvent(1, "0", 1, False, 0.0, [])


if __name__ == "__main__":
    unittest.main()
