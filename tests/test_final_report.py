"""The report generator reads only a site dict; check it on small made-up data (this is NOT a result) and that it never calls an incomplete cell complete."""
import unittest

from evicf.eval.claim import claim_test
from evicf.final_report import final_report_md, has_final_results, results_section_md


def llm(system, set_, subset, level, wh, acc, n=60, ip="anon", **kw):
    base = {"system": system, "kind": "llm", "source": "measured", "backend": "gemini", "set": set_, "subset": subset, "ip_mode": ip, "corruption": level, "context_withheld": wh,
            "n": n, "accuracy": acc, "ci_low": acc - 0.1, "ci_high": acc + 0.1, "abstain_rate": 0.1, "recall": 0.5, "false_benign_rate": 0.2, "false_alert_rate": 0.1,
            "claims_made": 50, "unsupported_claims": 1, "unsupported_claim_rate": 0.02}
    return {**base, **kw}


def site():
    rows, rules, pf = [], [], []
    for lv in (0, 0.3, 0.5):
        for s in ("baseline_single", "baseline_conf", "evicf", "evicf_nocf"):
            for set_, subset, wh in (("real", "week1", False), ("real", "week1_no_attacker_stratum", False), ("synthetic", "week1", False), ("synthetic", "week1", True)):
                rows.append(llm(s, set_, subset, lv, wh, 0.6 if s == "evicf" else 0.5, request_correctness={"cases_needing_a_request": 4, "recall": 0.9, "precision": 1.0} if s == "evicf" else None))
        for set_, subset, wh in (("real", "week1", False), ("real", "week1_no_attacker_stratum", False), ("synthetic", "week1", False), ("synthetic", "week1", True)):
            for name in ("rule:shortcut::c. dst port, mostly-malicious", "rule:shortcut::f. mean packets per flow", "rule:j5_abstain", "rule:j5", "rule:keyword"):
                rules.append({"system": name, "kind": "rule", "source": "measured", "set": set_, "subset": subset, "ip_mode": "anon", "corruption": lv, "context_withheld": wh,
                              "n": 60, "accuracy": 0.9, "ci_low": 0.8, "ci_high": 1.0, "abstain_rate": 0.0, "recall": 0.9, "false_benign_rate": 0.1, "false_alert_rate": 0.1,
                              "claims_made": 0, "unsupported_claims": 0, "unsupported_claim_rate": None})
        pf.append(llm("evicf", "synthetic", "week1", lv, False, 0.7, differs_in="missing"))
    cr = [{"scenario_id": f"s{i}", "system": s, "corr": lv, "verdict": "ALERT", "truth": "ALERT", "set": "real", "withheld": False, "ip_mode": "anon",
           "claims_made": 1, "unsupported": 0, "group": f"s{i}"} for i in range(5) for s in ("evicf", "baseline_single", "baseline_conf") for lv in (0.0, 0.3, 0.5)]
    return {"meta": {"prompt_hashes": {"analyst": "a" * 64}, "generated_at": "now"}, "llm": rows, "rules": rules, "per_factor": pf, "claim_test": claim_test(cr, {"real": 60, "synthetic": 60, "synthetic_withheld": 60}),
            "usage": [{"system": "evicf", "set": "real", "corruption": 0, "context_withheld": False, "ip_mode": "anon", "cases": 2, "calls": 5, "cache_hits": 1, "in_tokens": 100,
                       "out_tokens": 10, "cost_usd_estimated": 0.01, "latency_s": 4.0}],
            "completeness": {"updated_utc": "t", "total_jobs": 10, "summary": {"done": 8, "failed_infra": 1, "failed_format": 0, "failed_safety": 0, "pending": 1}, "stopped": "spend line",
                             "cells": {"A_main|evicf|real|c0": {"planned": 10, "done": 8, "failed_infra": 1, "failed_format": 0, "failed_safety": 0, "pending": 1}},
                             "failed_to_run": [{"job_id": "scn-1|evicf|anon|c0|w0", "state": "failed_infra", "attempts": 4, "error": "x"}]}}


class TestFinalReport(unittest.TestCase):
    def test_report_has_every_section_and_flags_partial_cells(self):
        md = final_report_md(site())
        for h in ("## 2. Completeness", "## 3. Results per slice", "## 4. Where EviCF does NOT beat a baseline", "## 5. The headline claim, tested", "## 6. Synthetic accuracy per factor",
                  "## 7. Raw IP addresses", "## 8. Cost and usage"):
            self.assertIn(h, md)
        self.assertIn("NOT every planned job is done", md)
        self.assertIn("**partial**", md)
        self.assertIn("scn-1|evicf|anon|c0|w0", md)
        self.assertIn("**Answer:", md)
        self.assertIn("WITHOUT the attacker-address stratum", md)

    def test_incomplete_claim_slices_are_unclear(self):
        self.assertIn("UNCLEAR in every slice", final_report_md(site()))

    def test_fact_sheet_section_is_tbd_without_real_results_and_generated_with_them(self):
        self.assertIn("TBD, filled after final runs", results_section_md(None))
        self.assertIn("TBD, filled after final runs", results_section_md({"llm": [], "rules": []}))
        s = site()
        self.assertTrue(has_final_results(s))
        txt = results_section_md(s)
        self.assertIn("Generated from `results/site_data.json`", txt)
        for banned in ("novel", "outperform", "proves", "state-of-the-art", "first to"):
            self.assertNotIn(banned, txt.lower())


if __name__ == "__main__":
    unittest.main()
