"""Post-hoc twin-counterfactual analysis on small MADE-UP cases (this is NOT a result): definitions, majority rule, trivial reference, labelling."""
import json
import tempfile
import unittest
from pathlib import Path

from evicf.eval.twin_cf import LABEL, analyse, majority, names_factor, names_record
from evicf.final_report import final_report_md
from tests.test_final_report import site


def case(sid, twin, truth, verdict, items, differs="authorization_window", tested=3, flips=0, wh=False):
    return {"scenario_id": sid, "system": "evicf", "condition": {"ip_mode": "anon", "corruption_level": 0.0, "context_withheld": wh},
            "ground_truth": {"twin_id": twin, "differs_in": differs, "expected_decision": truth, "decisive_context_keys": ["approved_changes"]},
            "final": {"verdict": verdict, "counterfactuals": items, "stability": {"perturbations_tested": tested, "flips": flips}}}


class TestTwinCF(unittest.TestCase):
    def test_naming_rules(self):
        items = [{"factor": "approved_changes status", "changed_to": "expired", "verdict": "ALERT"}, {"factor": "src_host device_role", "changed_to": "workstation", "verdict": "ALERT"}]
        self.assertEqual(len(names_record(items, ["approved_changes"])), 1)
        self.assertEqual(len(names_factor(items, ["approved_changes"], "authorization_window")), 1)  # 'expired' is a window keyword
        self.assertEqual(len(names_factor(items, ["approved_changes"], "authorization_scope")), 0)  # no port/scope word
        self.assertEqual(names_record(items, ["device_roles"]), [items[1]])  # plural key matches the singular text

    def test_majority_tie_is_no_prediction(self):
        self.assertIsNone(majority([{"verdict": "ALERT"}, {"verdict": "BENIGN"}]))
        self.assertEqual(majority([{"verdict": "ALERT"}, {"verdict": "ALERT"}, {"verdict": "BENIGN"}]), "ALERT")
        self.assertIsNone(majority([]))

    def test_analysis_on_one_made_up_pair(self):
        good = [{"factor": "approved_changes status", "changed_to": "expired", "verdict": "ALERT"}]
        bad = [{"factor": "approved_changes status", "changed_to": "approved", "verdict": "BENIGN"}]
        with tempfile.TemporaryDirectory() as d:
            for c in (case("syn-0001", "pair-001", "BENIGN", "BENIGN", good), case("syn-0002", "pair-001", "ALERT", "ALERT", bad, flips=1)):
                (Path(d) / f"{c['scenario_id']}__evicf__anon__c00__w0.json").write_text(json.dumps(c), encoding="utf-8")
            res = analyse(Path(d))
        lv = res["levels"]["full|0.0"]
        m = {x["name"]: x for x in lv["metrics"]}
        self.assertEqual(res["label"], LABEL)
        self.assertEqual(lv["n_cases"], 2)
        self.assertEqual(m["named the decisive record (any counterfactual)"]["value"], 1.0)
        self.assertEqual(m["predicted twin verdict = twin's real answer (all cases)"]["value"], 1.0)  # ALERT predicted for the ALERT twin, BENIGN for the BENIGN twin
        self.assertEqual(m["trivial reference: 'opposite of A's own verdict' = twin's real answer"]["value"], 1.0)
        self.assertEqual(lv["irrelevant"]["flips"], 1)
        self.assertEqual(lv["irrelevant"]["changes_tested"], 6)

    def test_report_section_is_labelled_and_omitted_without_data(self):
        s = site()
        self.assertNotIn("Post-hoc", final_report_md(s))
        with tempfile.TemporaryDirectory() as d:
            for c in (case("syn-0001", "pair-001", "BENIGN", "BENIGN", []), case("syn-0002", "pair-001", "ALERT", "ALERT", [])):
                (Path(d) / f"{c['scenario_id']}__evicf__anon__c00__w0.json").write_text(json.dumps(c), encoding="utf-8")
            s["posthoc_twin_cf"] = analyse(Path(d))
        md = final_report_md(s)
        self.assertIn("## 9. Post-hoc analysis", md)
        self.assertIn("post-hoc, defined after the main results", md)


if __name__ == "__main__":
    unittest.main()
