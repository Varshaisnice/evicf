import json
import unittest

from evicf import model_select as MS


class TestRuleFile(unittest.TestCase):
    def test_the_frozen_rule_file_has_what_the_owner_specified(self):
        rule, sha = MS.load_rule()
        self.assertEqual(len(sha), 64)
        self.assertEqual(rule["candidates"], ["gemini-3.5-flash-lite", "gemma-4-26b-a4b-it", "gemma-4-31b-it"])
        self.assertEqual(rule["bakeoff_cases"]["real"], 3)
        self.assertEqual(rule["bakeoff_cases"]["synthetic_with_withheld_context"], 2)
        self.assertEqual(rule["limit_fraction"], 0.85)
        self.assertEqual(rule["daily_fraction"], 0.90)
        self.assertEqual(rule["larger_first_for_ties"][0], "gemma-4-31b-it")
        self.assertIn("stop and tell the owner", rule["criteria"]["5_none_qualifies"])

    def test_limits_in_the_rule_file_equal_the_limits_in_config(self):
        from evicf.config import MODEL_LIMITS

        rule, _ = MS.load_rule()
        for m, v in rule["limits"].items():
            self.assertEqual((v["rpm"], v["tpm"], v["rpd"]), (MODEL_LIMITS[m].rpm, MODEL_LIMITS[m].tpm, MODEL_LIMITS[m].rpd))


def S(validity=1.0, latency=8.0, acc=0.6, calls=3.0, tokens=3200.0, ok=True):
    return {"available": ok, "json_validity": validity, "median_latency_s": latency, "evicf_accuracy": acc, "evicf_calls_per_case": calls, "tokens_per_call": tokens}


class TestProjection(unittest.TestCase):
    def setUp(self):
        self.rule, _ = MS.load_rule()

    def test_gemma_is_bound_by_tokens_per_minute_and_flash_lite_by_requests_and_the_daily_allowance(self):
        g = MS.project_matrix(self.rule, "gemma-4-31b-it", 3.0, 3200.0, 8.0)
        self.assertEqual(g["calls"], 360 * 5)
        self.assertEqual(g["binding_limit"], "tokens_per_minute_limit")
        self.assertAlmostEqual(g["hours"], 1800 * 3200 / 13_600 / 60, delta=0.01)
        f = MS.project_matrix(self.rule, "gemini-3.5-flash-lite", 3.0, 3200.0, 8.0)
        self.assertEqual(f["binding_limit"], "requests_per_minute_limit")
        self.assertAlmostEqual(f["days_of_allowance_needed"], 1800 / 450, delta=0.01)

    def test_latency_can_be_the_binding_limit_for_a_slow_model(self):
        p = MS.project_matrix(self.rule, "gemma-4-31b-it", 3.0, 100.0, 60.0)
        self.assertEqual(p["binding_limit"], "latency_with_workers")


class TestChoose(unittest.TestCase):
    def setUp(self):
        self.rule, _ = MS.load_rule()

    def test_flash_lite_fails_the_allowance_criterion_and_the_best_qualifying_model_wins(self):
        d = MS.choose(self.rule, {"gemini-3.5-flash-lite": S(acc=1.0), "gemma-4-26b-a4b-it": S(acc=0.6), "gemma-4-31b-it": S(acc=0.8)})
        self.assertEqual(d["chosen"], "gemma-4-31b-it")
        self.assertFalse(d["evaluations"]["gemini-3.5-flash-lite"]["qualifies"])  # 1,800 calls > 2 days x 450
        self.assertTrue(any("daily allowance" in f for f in d["evaluations"]["gemini-3.5-flash-lite"]["failed"]))

    def test_ties_go_to_the_larger_model(self):
        d = MS.choose(self.rule, {"gemma-4-26b-a4b-it": S(acc=0.8), "gemma-4-31b-it": S(acc=0.8)})
        self.assertEqual(d["chosen"], "gemma-4-31b-it")
        self.assertIn("tie", d["reason"])

    def test_json_validity_below_90_percent_disqualifies_even_the_most_accurate(self):
        d = MS.choose(self.rule, {"gemma-4-26b-a4b-it": S(acc=1.0, validity=0.85), "gemma-4-31b-it": S(acc=0.4)})
        self.assertEqual(d["chosen"], "gemma-4-31b-it")

    def test_median_latency_above_20_seconds_disqualifies(self):
        d = MS.choose(self.rule, {"gemma-4-31b-it": S(latency=25.0)})
        self.assertIsNone(d["chosen"])

    def test_a_matrix_longer_than_10_hours_disqualifies(self):
        d = MS.choose(self.rule, {"gemma-4-31b-it": S(tokens=9000.0, calls=5.0)})  # 360*7 calls x 9000 tokens / 13,600 per min is > 10 h
        self.assertIsNone(d["chosen"])
        self.assertTrue(any("h (>" in f for f in d["evaluations"]["gemma-4-31b-it"]["failed"]))

    def test_none_qualifying_stops_and_says_so(self):
        d = MS.choose(self.rule, {"gemini-3.5-flash-lite": S(), "gemma-4-31b-it": S(ok=False)})
        self.assertIsNone(d["chosen"])
        self.assertIn("stop and tell the owner", d["reason"])
        self.assertIn("model unavailable", d["evaluations"]["gemma-4-31b-it"]["failed"][0])

    def test_accuracy_never_rescues_a_model_that_fails_the_gates(self):
        d = MS.choose(self.rule, {"gemini-3.5-flash-lite": S(acc=1.0)})
        self.assertIsNone(d["chosen"])


if __name__ == "__main__":
    unittest.main()
