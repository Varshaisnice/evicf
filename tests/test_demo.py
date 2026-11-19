"""Demo selection rules (Part C1) on MADE-UP cases (NOT results): each rule picks what it says, ties go to the lowest corruption then id, and a scenario is used once."""
import unittest

from evicf.demo import file_name, key_of, select_cases, story


def case(sid, system, lv, wh, verdict, truth="ALERT", **kw):
    gt = {"expected_decision": truth, "decisive_context_keys": kw.get("keys", []), "decisive_event_fields": kw.get("dfields", []), "corrupted_cells": kw.get("cor", [])}
    fin = {"verdict": verdict, "requested_evidence": kw.get("req", []), "revision_history": kw.get("rev", []), "unsupported_claims": kw.get("unsup", []), "gate_reasons": ["x"]}
    return {"scenario_id": sid, "system": system, "condition": {"ip_mode": "anon", "corruption_level": lv, "context_withheld": wh}, "final": fin, "ground_truth": gt,
            "correct": verdict == truth, "trace": [], "view": {}}


class TestDemo(unittest.TestCase):
    def build(self):
        cs = [
            case("syn-0001", "evicf", 0.0, True, "ALERT", keys=["k"], req=[{"name": "k", "found": True}], rev=[{"verdict_before": "ABSTAIN"}]),
            case("syn-0002", "evicf", 0.3, False, "ABSTAIN", dfields=["timestamp"], cor=[{"field": "timestamp"}]),
            case("scn-0003", "evicf", 0.0, False, "ALERT"), case("scn-0003", "baseline_single", 0.0, False, "BENIGN"),
            case("scn-0004", "evicf", 0.3, False, "ABSTAIN"),
            case("syn-0005", "evicf", 0.5, False, "ALERT", unsup=["a", "b"]), case("syn-0006", "evicf", 0.0, False, "ALERT", unsup=["a"]),
        ]
        return {key_of(d): d for d in cs}

    def test_each_rule_picks_the_expected_case(self):
        sel = select_cases(self.build(), lambda d: d["scenario_id"] == "scn-0004")
        self.assertEqual({k: v["key"][0] for k, v in sel.items()}, {"a": "syn-0001", "b": "syn-0002", "c": "scn-0003", "d": "scn-0004", "e": "syn-0005"})
        self.assertEqual(sel["b"]["tier"], 1)
        self.assertEqual(sel["c"]["tier"], 1)

    def test_rule_d_needs_the_port_rule_to_be_right(self):
        sel = select_cases(self.build(), lambda d: False)
        self.assertNotIn("d", sel)

    def test_file_name_matches_the_replay_naming(self):
        self.assertEqual(file_name(("syn-0002", "evicf", "anon", 0.0, True)), "syn-0002__evicf__anon__c00__w1.json")
        self.assertEqual(file_name(("scn-0006", "baseline_single", "anon", 0.3, False)), "scn-0006__baseline_single__anon__c30__w0.json")

    def test_story_ends_with_the_gate_line(self):
        d = self.build()[("syn-0001", "evicf", "anon", 0.0, True)]
        self.assertTrue(story(d)[-1].startswith("Decision Gate: final ALERT"))


if __name__ == "__main__":
    unittest.main()
