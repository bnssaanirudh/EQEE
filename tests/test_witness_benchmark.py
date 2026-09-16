import unittest

from eqee.witness_benchmark import run_witness_matrix


class WitnessBenchmarkTests(unittest.TestCase):
    def test_confusion_matrix_accounts_for_every_probe(self):
        result = run_witness_matrix(range(20))
        confusion = result["confusion"]
        self.assertEqual(sum(confusion.values()), 100)
        self.assertEqual(confusion["fp"], 0)
        self.assertEqual(confusion["tn"], 20)
        self.assertEqual(set(result["by_fault"]), {
            "numeric_mode", "preprocessing", "operator_order", "seed",
        })


if __name__ == "__main__":
    unittest.main()
