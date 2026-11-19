import unittest

from _fixtures import make_case_data
from evicf import run_case
from evicf.agents.mock import mock_client
from evicf.agents.models import CaseResult
from evicf.eval.triage import CATEGORIES, leakage_findings, triage_case, triage_table
from evicf.trace_text import format_trace


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.real, cls.syn = make_case_data()

    @classmethod
    def tearDownClass(cls):
        cls.data.close()

    def run_one(self, sid, system="evicf", level=0, wh=False, ip="anon"):
        return run_case(sid, system, ip, level, wh, client=mock_client(), data=self.data)


class TestTrace(Base):
    def test_trace_text_shows_the_reasoning_first_and_the_answer_key_last(self):
        res = self.run_one(self.syn[0], wh=True)
        text = format_trace(res)
        for needle in ("CASE FILE", "model call 1: analyst", "REPLY:", "verifier (plain code)", "evidence request, round 1", "revision after evidence", "FINAL", "ANSWER KEY"):
            self.assertIn(needle, text)
        self.assertGreater(text.index("ANSWER KEY"), text.index("FINAL"))
        self.assertNotIn("PROMPT:", text)
        self.assertIn("PROMPT:", format_trace(res, include_prompts=True))
        self.assertNotIn("ANSWER KEY", format_trace(res, show_answer=False))

    def test_every_event_of_the_trace_is_rendered(self):
        res = self.run_one(self.syn[3], level=0.3)
        text = format_trace(res)
        self.assertEqual(text.count("--- model call"), len([e for e in res.trace if e["type"] == "call_finished"]))
        self.assertEqual(text.count("--- verifier"), len([e for e in res.trace if e["type"] == "verifier_result"]))

    def test_an_invalid_reply_is_shown_as_returned_not_hidden(self):
        res = self.run_one(self.syn[0])
        for e in res.trace:
            if e["type"] == "call_finished":
                e["response"] = '{"kind": "benign",}'
                break
        self.assertIn("not valid JSON as returned", format_trace(res))


class TestTriage(Base):
    def test_a_clean_correct_case_has_no_category(self):
        for sid in self.real + self.syn:
            res = self.run_one(sid)
            if res.correct and res.final.verdict != "ABSTAIN" and not res.final.unsupported_claims:
                self.assertEqual(triage_case(res), [], sid)
                return
        self.fail("no clean case found")

    def test_categories_are_all_known_names(self):
        seen = set()
        for sid in self.real + self.syn:
            for system in ("evicf", "baseline_single"):
                for level, wh in ((0, False), (0.5, False), (0, sid.startswith("syn-"))):
                    seen |= set(triage_case(self.run_one(sid, system, level, wh)))
        self.assertTrue(seen <= set(CATEGORIES), seen - set(CATEGORIES))
        self.assertIn("unsupported_value", seen)  # the mock baselines state exact values for blurred cells
        self.assertIn("never_abstains", seen)

    def test_wrong_verdict_and_needless_abstain_are_detected(self):
        res = self.run_one(self.syn[0])
        wrong = res.model_copy(deep=True)
        wrong.final.verdict = "ALERT" if res.ground_truth.expected_decision == "BENIGN" else "BENIGN"
        self.assertIn("wrong_verdict", triage_case(wrong))
        abst = res.model_copy(deep=True)
        abst.final.verdict = "ABSTAIN"
        self.assertIn("abstains_needlessly", triage_case(abst))  # nothing was missing in this clean case

    def test_withheld_context_with_the_right_request_is_not_a_wrong_request(self):
        res = self.run_one(self.syn[0], wh=True)
        self.assertNotIn("wrong_request", triage_case(res))
        bad = res.model_copy(deep=True)
        bad.final.requested_evidence[0].name = "access_policy" if res.final.requested_evidence[0].name != "access_policy" else "scheduled_jobs"
        self.assertIn("wrong_request", triage_case(bad))

    def test_invalid_json_is_counted_from_repairs_or_a_failed_case(self):
        res = self.run_one(self.syn[0])
        res.trace[2]["repairs"] = 1
        self.assertIn("invalid_json", triage_case(res))
        self.assertIn("invalid_json", triage_case(self.run_one(self.syn[1]), failed_error="reply stayed invalid"))

    def test_invented_references_come_from_the_verifier(self):
        res = self.run_one(self.syn[0])
        res.trace.append({"type": "verifier_result", "ok": False, "unsupported_claims": ["x"], "details": [{"claim": "x", "reason": "unknown_event"}]})
        self.assertIn("invented_reference", triage_case(res))

    def test_leakage_is_flagged_when_ground_truth_text_reaches_a_prompt(self):
        res = self.run_one(self.syn[0])
        self.assertEqual(leakage_findings(res), [])
        for e in res.trace:
            if e["type"] == "call_finished":
                e["prompt"] += f" {res.ground_truth.twin_id}"
                break
        self.assertTrue(leakage_findings(res))
        self.assertIn("leakage", triage_case(res))

    def test_table_counts_cases_per_system(self):
        results = [self.run_one(sid, sy) for sid in self.syn[:4] for sy in ("evicf", "baseline_single")]
        t = triage_table(results)
        self.assertEqual((t["evicf"]["cases"], t["baseline_single"]["cases"]), (4, 4))


if __name__ == "__main__":
    unittest.main()
