"""Secondary analyses A1-A3 on MADE-UP rows (this is NOT a result): selective-prediction maths, the justification rule, and that the offline gate copy equals the frozen gate."""
import unittest

from evicf.agents import gate as gate_mod
from evicf.agents.models import AnalystOutput, CounterfactualOutput
from evicf.agents.verifier import VerifierReport
from evicf.eval import secondary as sec
from evicf.final_report import final_report_md
from tests.test_final_report import site


def row(sid, verdict, truth="ALERT", group=None, system="evicf", set_="synthetic", corr=0.0, wh=False, **kw):
    base = {"scenario_id": sid, "system": system, "set": set_, "corruption": corr, "withheld": wh, "truth": truth, "verdict": verdict, "group": group or sid, "attacker_stratum": False,
            "confidence": None, "analyst_verdict": verdict, "gate_reasons": [], "decisive_context_withheld": False, "decisive_field_corrupted": False, "differs_in": "x", "trace": []}
    return {**base, **kw}


class TestSelective(unittest.TestCase):
    def test_coverage_accuracy_answered_and_main_metric(self):
        rs = [row("a", "ALERT"), row("b", "ABSTAIN"), row("c", "BENIGN"), row("d", "ALERT")]  # truth is ALERT for all: right, abstain, wrong, right
        self.assertEqual(sec._cov(rs), 0.75)
        self.assertAlmostEqual(sec._acc_answered(rs), 2 / 3)
        self.assertEqual(sec._acc_all(rs), 0.5)  # abstentions counted wrong: the MAIN metric is unchanged
        cells = sec.selective_prediction(rs)["cells"]
        self.assertEqual(cells[0]["n"], 4)
        self.assertEqual(cells[0]["n_answered"], 3)

    def test_confidence_sweep_has_the_frozen_point(self):
        rs = [row("a", "ALERT", system="baseline_conf", confidence=0.9, analyst_verdict="ALERT"), row("b", "ABSTAIN", system="baseline_conf", confidence=0.4, analyst_verdict="ALERT")]
        cell = [c for c in sec.selective_prediction(rs)["cells"] if c["system"] == "baseline_conf"][0]
        pts = {p["threshold"]: p for p in cell["risk_coverage_points"]}
        self.assertEqual(pts[0.7]["coverage"], 0.5)
        self.assertTrue(pts[0.7]["frozen"])
        self.assertEqual(pts[0.0]["coverage"], 1.0)


class TestAbstentionAudit(unittest.TestCase):
    def test_justified_when_context_withheld_or_decisive_field_corrupted(self):
        rs = [row("w", "ABSTAIN", wh=True, decisive_context_withheld=True), row("f", "ABSTAIN", corr=0.3, decisive_field_corrupted=True), row("u", "ABSTAIN", corr=0.3),
              row("k", "ALERT", corr=0.3)]
        full = [c for c in sec.abstention_audit([r for r in rs if not r["withheld"]])["justification"] if c["slice"] == "synthetic_full" and c["corruption"] == 0.3][0]
        self.assertEqual((full["abstentions"], full["justified"], full["unjustified"]), (2, 1, 1))
        wh = [c for c in sec.abstention_audit([r for r in rs if r["withheld"]])["justification"] if c["slice"] == "synthetic_withheld"][0]
        self.assertEqual((wh["abstentions"], wh["justified"], wh["unjustified"]), (1, 1, 0))

    def test_real_traffic_has_rates_only(self):
        out = sec.abstention_audit([row("r1", "ABSTAIN", set_="real"), row("r2", "ALERT", set_="real")])
        self.assertEqual(out["justification"], [])
        self.assertEqual(out["rates"][0]["abstain_rate"], 0.5)


class TestGateReplay(unittest.TestCase):
    def test_variant_with_nothing_disabled_equals_the_frozen_gate(self):
        cit = [{"kind": "event", "event_id": "e1", "field": "dst_port", "value": 22}]
        for verdict, gaps, cfv in (("ALERT", [], "BENIGN"), ("ABSTAIN", [{"kind": "field", "name": "dst_port", "blocking": True}], "ALERT"), ("BENIGN", [], "BENIGN")):
            an = AnalystOutput.model_validate({"verdict": verdict, "citations": cit, "gaps": gaps})
            cf = CounterfactualOutput.model_validate({"counterfactuals": [{"factor": "f", "changed_to": "g", "verdict": cfv, "plausible": True}], "perturbations": [{"detail": "d", "verdict": verdict}]})
            rep = VerifierReport(ok=True, claims_checked=1)
            self.assertEqual(sec.decide_variant(an, cf, rep)[0], gate_mod.decide(an, cf, rep).verdict)

    def test_switching_a_rule_off_removes_only_its_effect(self):
        an = AnalystOutput.model_validate({"verdict": "BENIGN", "citations": [{"kind": "event", "event_id": "e1", "field": "dst_port", "value": 22}]})
        cf = CounterfactualOutput.model_validate({"perturbations": [{"detail": "d", "verdict": "ALERT"}]})  # an irrelevant change flips the verdict -> R1
        rep = VerifierReport(ok=True, claims_checked=1)
        self.assertEqual(sec.decide_variant(an, cf, rep), ("ABSTAIN", ["R1"]))
        self.assertEqual(sec.decide_variant(an, cf, rep, frozenset(["R1"])), ("BENIGN", []))
        self.assertEqual(sec.decide_variant(an, cf, rep, frozenset(["R2", "R3"]))[0], "ABSTAIN")

    def test_the_analysts_own_abstain_passes_through_even_with_r3_off(self):
        an = AnalystOutput.model_validate({"verdict": "ABSTAIN", "gaps": [{"kind": "field", "name": "timestamp", "blocking": True}]})
        rep = VerifierReport(ok=True, claims_checked=0)
        self.assertEqual(sec.decide_variant(an, None, rep, frozenset(["R3"]))[0], "ABSTAIN")


class TestReportSection(unittest.TestCase):
    def test_section_is_labelled_and_absent_without_data(self):
        s = site()
        self.assertNotIn("## 10.", final_report_md(s))
        rs = [row("a", "ALERT", group="p1"), row("b", "BENIGN", truth="BENIGN", group="p1")]
        s["posthoc_selective"], s["posthoc_abstention"] = sec.selective_prediction(rs), sec.abstention_audit(rs)
        s["posthoc_gate"] = {"label": sec.LABEL, "diagnostic": sec.GATE_LABEL, "limits": "x", "replay_check": {"cases_replayed": 0, "frozen_gate_reproduces_saved_verdict": 0, "variant_reproduces_saved_verdict": 0,
                                                                                                              "skipped_no_inputs": 0, "mismatches": []}, "cells": []}
        md = final_report_md(s)
        self.assertIn("## 10. Secondary analyses (post-hoc / exploratory, defined after the main results)", md)
        self.assertIn("diagnostic; test-set peeking by design; do not cite as performance", md)


if __name__ == "__main__":
    unittest.main()
