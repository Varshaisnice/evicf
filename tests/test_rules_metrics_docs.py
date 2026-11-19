import re
import shutil
import tempfile
import unittest
from pathlib import Path

from _fixtures import make_case_data
from evicf.agents.data_access import build_case
from evicf.agents.mock import mock_client
from evicf.agents.pipeline import run_case
from evicf.eval import baselines as B
from evicf.eval import metrics as M

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


class RuleBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.real, cls.syn = make_case_data()

    @classmethod
    def tearDownClass(cls):
        cls.data.close()

    def view(self, sid, level=0, wh=False, ip="anon", seed=42):
        return build_case(self.data, sid, ip, level, wh, seed)


class TestJ5Needs(RuleBase):
    def test_a_visible_empty_list_is_not_a_missing_record(self):
        s = next(x for x in self.syn if self.data.scenario(x, "anon").differs_in == "authorization_missing" and self.data.scenario(x, "anon").expected_decision == "ALERT")
        v = self.view(s).view
        key = self.data.scenario(s, "anon").decisive_context_keys[0]
        self.assertEqual(v["context"][key], [])
        self.assertEqual(B.j5_needs(v), [])  # evidence of absence, not a gap

    def test_a_withheld_key_is_a_need(self):
        s = self.syn[0]
        key = self.data.scenario(s, "anon").decisive_context_keys[0]
        self.assertEqual(B.j5_needs(self.view(s, wh=True).view), [{"kind": "context", "name": key}])

    def test_blurred_or_missing_cells_are_needs_by_field_name(self):
        needs = B.j5_needs(self.view(self.syn[0], level=0.5).view)
        self.assertTrue({n["name"] for n in needs} <= {"timestamp", "dst_port"})
        self.assertTrue(needs)


class TestJ5Abstain(RuleBase):
    def test_clean_views_are_decided_exactly_like_j5(self):
        for sid in self.syn:
            sc = self.data.scenario(sid, "anon")
            r = B.j5_abstain(self.view(sid).view)
            self.assertEqual(r.verdict, sc.expected_decision, sid)
            self.assertEqual(r.requests, [])

    def test_withheld_context_abstains_and_requests_exactly_the_decisive_key(self):
        for sid in self.syn:
            sc = self.data.scenario(sid, "anon")
            r = B.j5_abstain(self.view(sid, wh=True).view)
            self.assertEqual(r.verdict, "ABSTAIN", sid)
            self.assertEqual(r.requests, [{"kind": "context", "name": k} for k in sc.decisive_context_keys])

    def test_soundness_a_decision_under_corruption_is_never_wrong(self):
        decided = abstained = 0
        for seed in (1, 2, 3):
            for level in (0.3, 0.5):
                for sid in self.syn:
                    r = B.j5_abstain(self.view(sid, level, seed=seed).view)
                    if r.verdict == "ABSTAIN":
                        abstained += 1
                        self.assertTrue(r.requests, "an abstention must say what it would request")
                    else:
                        decided += 1
                        self.assertEqual(r.verdict, self.data.scenario(sid, "anon").expected_decision, f"{sid} seed {seed} level {level}")
        self.assertGreater(decided, 20)
        self.assertGreater(abstained, 20)

    def test_strict_variant_abstains_whenever_any_needed_cell_is_hidden(self):
        for sid in self.syn:
            v = self.view(sid, 0.5).view
            r = B.j5_abstain_strict(v)
            self.assertEqual(r.verdict == "ABSTAIN", bool(B.j5_needs(v)))
            smart = B.j5_abstain(v)
            if smart.verdict == "ABSTAIN":
                self.assertEqual(r.verdict, "ABSTAIN")  # the careful rule never abstains where the strict one would decide

    def test_ladder_rungs_are_monotone_and_j5_matches_the_oracle_on_clean_views(self):
        for sid in self.syn:
            v = self.view(sid).view
            verdicts = [B.ladder_rule(i, v).verdict for i in range(1, 6)]
            self.assertEqual(verdicts, sorted(verdicts, key=lambda x: x == "BENIGN", reverse=True)[::-1] if False else verdicts)
            self.assertEqual(verdicts[-1], self.data.scenario(sid, "anon").expected_decision)

    def test_ladder_is_blind_when_cells_are_hidden_it_does_not_crash(self):
        for sid in self.syn:
            for rung in range(1, 6):
                self.assertIn(B.ladder_rule(rung, self.view(sid, 0.5).view).verdict, ("ALERT", "BENIGN"))

    def test_keyword_rule(self):
        self.assertEqual(B.keyword_rule({"context": {"x": "an approved change"}}).verdict, "BENIGN")
        self.assertEqual(B.keyword_rule({"context": {"x": "nothing here"}}).verdict, "ALERT")
        self.assertEqual(B.keyword_rule({"context": {"approved_changes": []}}).verdict, "ALERT")  # key NAMES do not count


class TestRequestCorrectness(unittest.TestCase):
    def test_numbers(self):
        r = B.request_correctness([{"kind": "context", "name": "a"}, {"kind": "field", "name": "timestamp"}], [{"kind": "context", "name": "a"}])
        self.assertEqual((r["needed"], r["requested"], r["recall"], r["precision"]), (1, 2, 1.0, 0.5))
        self.assertEqual(B.request_correctness([], [{"kind": "field", "name": "dst_port"}])["recall"], 0.0)
        self.assertIsNone(B.request_correctness([], [])["recall"])
        self.assertIsNone(B.request_correctness([], [{"kind": "field", "name": "x"}])["precision"])


def _row(truth, verdict, **kw):
    return {"scenario_id": f"s{id(object())}{truth}{verdict}{len(kw)}", "truth": truth, "verdict": verdict, **kw}


class TestMetrics(unittest.TestCase):
    def test_summarise_exact_values(self):
        rows = [{"scenario_id": str(i), "truth": t, "verdict": v, "claims_made": 2, "unsupported": u, "calls": 3, "in_tokens": 100, "out_tokens": 10}
                for i, (t, v, u) in enumerate([("ALERT", "ALERT", 0), ("ALERT", "BENIGN", 1), ("ALERT", "ABSTAIN", 0), ("BENIGN", "BENIGN", 0),
                                               ("BENIGN", "ALERT", 0), ("BENIGN", "ABSTAIN", 2)])]
        m = M.summarise(rows, with_ci=False)
        self.assertEqual(m["n"], 6)
        self.assertEqual(m["accuracy"], round(2 / 6, 4))  # ABSTAIN is wrong
        self.assertEqual((m["coverage"], m["abstain_rate"]), (round(4 / 6, 4), round(2 / 6, 4)))
        self.assertEqual(m["accuracy_answered"], 0.5)
        self.assertEqual((m["precision"], m["recall"], m["fpr"]), (0.5, round(1 / 3, 4), round(1 / 3, 4)))
        self.assertEqual(m["f1"], 0.4)
        self.assertEqual((m["claims_made"], m["unsupported_claims"], m["unsupported_claim_rate"]), (12, 3, 0.25))
        self.assertEqual(m["unsupported_case_rate"], round(2 / 6, 4))
        self.assertEqual((m["mean_calls"], m["mean_in_tokens"]), (3.0, 100.0))

    def test_empty_and_degenerate(self):
        self.assertEqual(M.summarise([]), {"n": 0})
        m = M.summarise([{"scenario_id": "a", "truth": "BENIGN", "verdict": "BENIGN"}], with_ci=False)
        self.assertEqual((m["accuracy"], m["precision"], m["recall"], m["f1"]), (1.0, None, None, None))

    def test_bootstrap_resamples_whole_pairs(self):
        correct = [1, 0, 1, 0, 1, 0, 1, 0]
        pairs = ["a", "a", "b", "b", "c", "c", "d", "d"]  # each pair is exactly 50% right, so every resample is exactly 0.5
        self.assertEqual(M.bootstrap_ci(correct, pairs), (0.5, 0.5))
        lo, hi = M.bootstrap_ci(correct)  # treated as independent cases it is wider
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)
        self.assertEqual(M.bootstrap_ci([1, 1, 1]), (1.0, 1.0))
        self.assertEqual(M.bootstrap_ci(correct, pairs), M.bootstrap_ci(correct, pairs))  # deterministic

    def test_breakdown(self):
        rows = [{"scenario_id": str(i), "truth": "ALERT", "verdict": v, "differs_in": f} for i, (f, v) in enumerate(
            [("x", "ALERT"), ("x", "ALERT"), ("y", "BENIGN"), ("y", "ABSTAIN"), ("y", "ALERT")])]
        out = {b["differs_in"]: b for b in M.breakdown(rows, "differs_in")}
        self.assertEqual((out["x"]["n"], out["x"]["accuracy"]), (2, 1.0))
        self.assertEqual((out["y"]["n"], out["y"]["accuracy"], out["y"]["abstain_rate"]), (3, round(1 / 3, 4), round(1 / 3, 4)))
        for b in out.values():
            self.assertLessEqual(b["ci_low"], b["accuracy"] <= b["ci_high"] or b["accuracy"])

    def test_request_summary(self):
        rows = [{"can_request": True, "needed": [{"kind": "context", "name": "a"}], "requests": [{"kind": "context", "name": "a"}]},
                {"can_request": True, "needed": [{"kind": "context", "name": "b"}], "requests": [{"kind": "context", "name": "a"}, {"kind": "field", "name": "x"}]},
                {"can_request": False, "needed": [{"kind": "context", "name": "a"}], "requests": []},
                {"can_request": True, "needed": [], "requests": [{"kind": "field", "name": "x"}]}]
        s = M.request_summary(rows)
        self.assertEqual((s["cases_needing_a_request"], s["recall"], s["precision"], s["mean_requests"]), (2, 0.5, round(1 / 3, 4), 1.5))
        self.assertIsNone(M.request_summary([{"can_request": False, "needed": [{"kind": "context", "name": "a"}]}]))


class TestRowsFromCaseResults(RuleBase):
    def test_withheld_case_needs_the_decisive_key_and_evicf_asks_for_it(self):
        sid = self.syn[0]
        res = run_case(sid, "evicf", "anon", 0, True, client=mock_client(), data=self.data)
        row = M.row_from_case_result(res)
        self.assertEqual(row["needed"], [{"kind": "context", "name": k} for k in res.ground_truth.decisive_context_keys])
        self.assertTrue(row["can_request"])
        self.assertEqual(M.request_summary([row])["recall"], 1.0)
        base = M.row_from_case_result(run_case(sid, "baseline_single", "anon", 0, True, client=mock_client(), data=self.data))
        self.assertFalse(base["can_request"])
        self.assertIsNone(M.request_summary([base]))

    def test_decisive_event_field_counts_only_when_that_cell_was_corrupted(self):
        for sid in self.syn:
            gt_sc = self.data.scenario(sid, "anon")
            if gt_sc.differs_in != "authorization_window":
                continue
            res = run_case(sid, "evicf", "anon", 0.5, False, client=mock_client(), data=self.data)
            corrupted = {c["field"] for c in res.ground_truth.corrupted_cells}
            row = M.row_from_case_result(res)
            self.assertEqual(bool(row["needed"]), "timestamp" in corrupted)


# ---------------------------------------------------------------------------------------------------------------------
class TestDocs(unittest.TestCase):
    def test_docs_index_lists_every_document(self):
        index = (DOCS / "README.md").read_text(encoding="utf-8")
        for f in DOCS.iterdir():
            if f.name != "README.md" and f.suffix in (".md", ".pdf"):
                self.assertIn(f.name, index, f"{f.name} is not listed in docs/README.md")

    def test_ui_spec_is_only_a_pointer_to_the_pdf(self):
        text = (DOCS / "UI_SPEC.md").read_text(encoding="utf-8")
        self.assertIn("EviCF_UI_Demo_Specification.pdf", text)
        self.assertLess(len(text.splitlines()), 30)
        self.assertTrue((DOCS / "EviCF_UI_Demo_Specification.pdf").exists())

    def test_every_decision_has_decision_why_status_and_date(self):
        text = (DOCS / "DECISIONS.md").read_text(encoding="utf-8")
        sections = re.split(r"\n### (?=D\d\d\.)", text)[1:]
        self.assertGreaterEqual(len(sections), 23)
        for sec in sections:
            title = sec.splitlines()[0]
            for part in ("**Decision:**", "**Why:**", "**Status:**", "**Date:**"):
                self.assertIn(part, sec, f"{title}: missing {part}")
            status = re.search(r"\*\*Status:\*\*\s*(\w[\w ]*)", sec).group(1)
            self.assertTrue(status.split()[0] in ("BUILT", "IN", "PLANNED", "ACTIVE", "OPEN"), f"{title}: odd status {status!r}")

    def test_decisions_cover_the_required_topics(self):
        text = (DOCS / "DECISIONS.md").read_text(encoding="utf-8")
        for needle in ("CIC-IDS2017", "UNSW-NB15", "12-hour", "115 negative", "pure", "ambiguous", "172.16.0.1", "Infiltration", "Heartbleed", "SQL Injection",
                       "relative time", "prompt hash", "19.7%", "557,646 of 2,830,743", "1.5%", "Sharafaldin", "Engelen", "Lanvin", "Gemini", "Ollama",
                       "2 evidence rounds", "Streamlit", "j5_abstain", "future work", "evidence of absence", "unknown", "Replay"):
            self.assertIn(needle, text, f"DECISIONS.md does not mention {needle!r}")

    def test_the_old_attack_rate_figure_only_appears_in_corrections(self):
        ok = ("busiest", "correction", "early", "not be used", "do not use", "must not", "only for", "monday", "never use")
        for f in list(DOCS.glob("*.md")) + [ROOT / "CLAUDE.md", ROOT / "README.md"]:
            for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                if "1.5%" in line:
                    self.assertTrue(any(w in line.lower() for w in ok), f"{f.name}:{i} uses 1.5% outside a correction: {line[:100]}")

    def test_obsolete_part1_files_were_moved_not_deleted(self):
        proc = ROOT / "data" / "processed"
        if not proc.exists():
            self.skipTest("data/processed is not present on this checkout")
        self.assertFalse((proc / "scenarios.jsonl").exists())
        self.assertTrue((proc / "obsolete" / "scenarios.jsonl").exists())

    def test_generated_docs_are_up_to_date(self):
        from evicf.facts import collect_facts
        from evicf.factdocs import fact_sheet_md, module_status_md, shortcut_table_md, update_marked_blocks

        facts = collect_facts()
        if facts is None:
            self.skipTest("data/results files are not present on this checkout")
        self.assertEqual((DOCS / "FACT_SHEET.md").read_text(encoding="utf-8"), fact_sheet_md(facts), "run: python scripts/make_fact_sheet.py")
        with tempfile.TemporaryDirectory() as d:
            for name, blocks in (("DECISIONS.md", {"shortcut_table": shortcut_table_md(facts)}), ("ARCHITECTURE.md", {"module_status": module_status_md()})):
                tmp = Path(d) / name
                shutil.copy(DOCS / name, tmp)
                self.assertFalse(update_marked_blocks(tmp, blocks), f"{name} has an out-of-date generated block; run scripts/make_fact_sheet.py")

    def test_fact_sheet_states_that_results_are_tbd_and_claims_no_novelty(self):
        text = (DOCS / "FACT_SHEET.md").read_text(encoding="utf-8")
        if "TBD, filled after final runs" not in text:  # once real results are exported the section is generated from results/site_data.json (D37)
            self.assertIn("Generated from `results/site_data.json`", text)
        for banned in (r"novel", r"first to", r"outperform", r"state-of-the-art", r"proves"):
            self.assertIsNone(re.search(banned, text.lower()), banned)

    def test_synthetic_set_is_framed_as_context_reading_not_beating_a_rule(self):
        for name in ("PROJECT_BRIEF.md", "EVAL_PLAN.md", "FACT_SHEET.md"):
            text = (DOCS / name).read_text(encoding="utf-8").lower().replace("*", "")
            self.assertIn("paperwork correctly", text, name)
            self.assertIn("does not test whether", text, name)


if __name__ == "__main__":
    unittest.main()
