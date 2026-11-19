import re
import tempfile
import unittest

from evicf.agents.promptlib import CURRENT
from pathlib import Path

from _fixtures import make_case_data
from evicf import run_case
from evicf.agents.mock import mock_client
from evicf.agents.models import EVENT_TYPES, CaseResult
from evicf.agents.pipeline import (
    CONF_ABSTAIN_BELOW, CaseRunError, ReplayNotFound, case_filename, load_case_result, save_case_result,
)
from evicf.llm.backends import MockBackend
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient

IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.real, cls.syn = make_case_data()

    @classmethod
    def tearDownClass(cls):
        cls.data.close()

    def run_one(self, sid, system="evicf", ip="anon", level=0, wh=False, client=None, **kw):
        events: list[dict] = []
        res = run_case(sid, system, ip, level, wh, on_event=events.append, client=client or mock_client(), data=self.data, **kw)
        return res, events


class TestEventsAndResult(Base):
    def test_events_arrive_in_order_and_match_the_trace(self):
        res, events = self.run_one(self.syn[0])
        self.assertEqual(events, res.trace)
        types = [e["type"] for e in events]
        self.assertEqual((types[0], types[-1]), ("case_started", "final"))
        self.assertTrue(set(types) <= set(EVENT_TYPES))
        for i, t in enumerate(types):
            if t == "call_started":
                self.assertEqual(types[i + 1], "call_finished")
                self.assertEqual(events[i]["agent"], events[i + 1]["agent"])
        self.assertEqual(events[-1]["verdict"], res.final.verdict)

    def test_call_finished_carries_everything_the_ui_needs(self):
        res, events = self.run_one(self.syn[0])
        for e in (e for e in events if e["type"] == "call_finished"):
            for k in ("agent", "prompt", "response", "in_tokens", "out_tokens", "latency_s", "cache_hit", "cost_usd"):
                self.assertIn(k, e)
            self.assertIn("AGENT: ", e["prompt"])
            self.assertGreater(e["in_tokens"], 0)

    def test_usage_equals_the_sum_of_its_calls(self):
        res, _ = self.run_one(self.syn[3], level=0.3)
        calls = [e for e in res.trace if e["type"] == "call_finished"]
        self.assertEqual(res.usage.calls, len(calls))
        self.assertEqual(res.usage.in_tokens, sum(e["in_tokens"] for e in calls))
        self.assertEqual(res.usage.out_tokens, sum(e["out_tokens"] for e in calls))
        self.assertEqual(res.usage.cost_usd, 0.0)  # the mock backend is free

    def test_result_is_valid_json_and_round_trips(self):
        res, _ = self.run_one(self.syn[1], level=0.3)
        self.assertEqual(CaseResult.model_validate_json(res.model_dump_json()), res)
        self.assertEqual(res.schema_version, 1)
        self.assertEqual(res.meta.backend, "mock")
        self.assertEqual(res.condition.time_mode, "relative")

    def test_view_is_what_was_shown_and_is_corrupted(self):
        clean, _ = self.run_one(self.syn[2], level=0)
        dirty, _ = self.run_one(self.syn[2], level=0.5)
        self.assertEqual(len(clean.ground_truth.corrupted_cells), 0)
        self.assertGreater(len(dirty.ground_truth.corrupted_cells), 0)
        self.assertNotEqual(clean.view.events, dirty.view.events)
        self.assertEqual(clean.view.context, dirty.view.context)  # event corruption never touches the context

    def test_correct_means_verdict_equals_expected_and_abstain_is_never_correct(self):
        for sid in self.syn[:6] + self.real[:3]:
            res, _ = self.run_one(sid, level=0.5)
            self.assertEqual(res.correct, res.final.verdict == res.ground_truth.expected_decision)
            if res.final.verdict == "ABSTAIN":
                self.assertFalse(res.correct)

    def test_prompt_hashes_cover_the_agents_used(self):
        self.assertEqual(set(self.run_one(self.syn[0])[0].condition.prompt_hashes), {"analyst", "counterfactual", "requester"})
        self.assertEqual(set(self.run_one(self.syn[0], "baseline_single")[0].condition.prompt_hashes), {"baseline_single"})


class TestEvidenceRounds(Base):
    def test_withheld_context_leads_to_abstain_then_the_exact_key_is_requested_and_the_verdict_is_right(self):
        unstable = 0
        for sid in self.syn:
            res, events = self.run_one(sid, wh=True)
            if any(r.startswith("R1") for r in res.final.gate_reasons):  # the mock's deliberately unstable cases (about 1 in 13)
                unstable += 1
                self.assertEqual(res.final.verdict, "ABSTAIN", sid)
            else:
                self.assertEqual(res.final.verdict, res.ground_truth.expected_decision, sid)
            asked = [(r.kind, r.name) for r in res.final.requested_evidence]
            self.assertEqual(asked, [("context", k) for k in res.ground_truth.decisive_context_keys], sid)
            self.assertEqual(res.final.rounds, 2)
            self.assertEqual(len(res.final.revision_history), 1)
            key = res.ground_truth.decisive_context_keys[0]
            self.assertNotIn(key, res.view.context)  # the view shows what the agent was first given
            req = next(e for e in events if e["type"] == "evidence_requested")
            self.assertEqual(req["returned_value"], self.data.scenario(sid, "anon").context[key])
        self.assertTrue(0 < unstable < len(self.syn) // 4)

    def test_zero_evidence_rounds_means_a_single_pass_and_an_abstain(self):
        res, events = self.run_one(self.syn[0], wh=True, max_rounds=0)
        self.assertEqual((res.final.rounds, res.final.verdict), (1, "ABSTAIN"))
        self.assertFalse([e for e in events if e["type"] == "evidence_requested"])

    def test_at_most_two_evidence_rounds(self):
        for sid in self.syn:
            res, _ = self.run_one(sid, level=0.5)
            self.assertLessEqual(res.final.rounds, 3)
            self.assertLessEqual(len(res.final.requested_evidence), 2)

    def test_a_requested_field_comes_back_with_its_true_value(self):
        found = 0
        for sid in self.syn:
            res, _ = self.run_one(sid, level=0.5)
            truth = {(c["event_id"], c["field"]) for c in res.ground_truth.corrupted_cells}
            for r in res.final.requested_evidence:
                if r.kind == "field":
                    found += 1
                    self.assertIn((r.event_id, r.name), truth)  # only damaged cells are worth asking for
                    self.assertEqual(r.returned_value, getattr(self.data.scenario(sid, "anon").events[int(r.event_id[-2:])], r.name))
        self.assertGreater(found, 0)

    def test_an_unstable_verdict_is_not_rescued_by_evidence(self):
        hit = 0
        for sid in self.syn + self.real:
            res, _ = self.run_one(sid)
            if any(r.startswith("R1") for r in res.final.gate_reasons):
                hit += 1
                self.assertEqual(res.final.verdict, "ABSTAIN")
                self.assertGreater(res.final.stability.flips, 0)
                self.assertFalse(res.final.requested_evidence)
        self.assertGreater(hit, 0, "the mock is meant to produce a few unstable cases")


class TestBaselines(Base):
    def test_single_prompt_makes_one_call_and_cannot_request(self):
        res, events = self.run_one(self.syn[0], "baseline_single", level=0.3)
        self.assertEqual((res.usage.calls, res.final.rounds, res.final.requested_evidence), (1, 1, []))
        self.assertIn("verifier_result", [e["type"] for e in events])

    def test_confidence_baseline_abstains_below_the_threshold(self):
        res, _ = self.run_one(self.syn[0], "baseline_conf", level=0.5)
        if res.final.confidence is not None and res.final.confidence < CONF_ABSTAIN_BELOW:
            self.assertEqual(res.final.verdict, "ABSTAIN")
        clean, _ = self.run_one(self.syn[0], "baseline_conf", level=0)
        self.assertGreaterEqual(clean.final.confidence, CONF_ABSTAIN_BELOW)
        self.assertIn(clean.final.verdict, ("ALERT", "BENIGN"))

    def test_baselines_state_exact_values_for_blurred_cells_and_the_verifier_catches_it(self):
        flagged = sum(len(self.run_one(sid, "baseline_single", level=0.5)[0].final.unsupported_claims) > 0 for sid in self.syn + self.real)
        self.assertGreater(flagged, 0)
        flagged_evicf = sum(len(self.run_one(sid, "evicf", level=0.5)[0].final.unsupported_claims) > 0 for sid in self.syn + self.real)
        self.assertEqual(flagged_evicf, 0)  # the mock EviCF analyst is careful; a real model may not be


class TestAnonymisationAndLeakage(Base):
    def test_no_real_ip_anywhere_in_an_anonymised_run(self):
        for sid in self.real + self.syn[:6]:
            res, _ = self.run_one(sid, ip="anon", level=0.3)
            text = res.model_dump_json()
            self.assertFalse(IPV4.search(text.replace("0.0.0.0", "")), f"{sid}: an IP address leaked into the anonymised result")

    def test_the_raw_condition_does_show_ips(self):
        res, _ = self.run_one(self.real[0], ip="raw")
        self.assertTrue(IPV4.search(res.model_dump_json()))

    def test_no_ground_truth_in_any_prompt(self):
        forbidden_names = ("expected_decision", "decisive_context_keys", "irrelevant_context_keys", "differs_in", "twin_id", "attack_family",
                           "corrupted_cells", "decisive_event_fields", "ground_truth")
        checked = 0
        for sid in self.real + self.syn:
            for system in ("evicf", "baseline_single", "baseline_conf"):
                for level, wh in ((0, False), (0.5, False), (0, sid.startswith("syn-"))):
                    res, _ = self.run_one(sid, system, level=level, wh=wh)
                    gt = res.ground_truth
                    secrets = [gt.twin_id, gt.template, gt.differs_in, gt.family, "attack_family"] + list(forbidden_names)
                    for e in (e for e in res.trace if e["type"] == "call_finished"):
                        checked += 1
                        for s in filter(None, secrets):
                            self.assertNotIn(str(s), e["prompt"], f"{sid}/{system}: ground-truth text {s!r} reached a prompt")
        self.assertGreater(checked, 100)

    def test_every_prompt_template_states_the_reading_contract(self):
        from evicf.agents.promptlib import all_prompts

        for agent, p in all_prompts().items():
            text = p.system
            for phrase in ("evidence of absence", "UNKNOWN", "you may request it", "Never treat a missing record type as empty"):
                self.assertIn(phrase.lower(), text.lower(), f"{agent}: contract phrase {phrase!r} missing")
            for state in ("MISSING", "BLURRED", "CONFLICTING"):
                self.assertIn(state, text, f"{agent}: cell state {state} not explained")

    def test_real_cases_get_prompts_that_name_no_record_type_at_all(self):
        # DECISIONS D32: a prompt must not list context keys the case does not have
        from evicf.agents.promptlib import all_prompts

        for sid in self.real:
            view = self.run_one(sid)[0].view
            self.assertEqual(list(view.context), ["source_dataset"])
            for agent, p in all_prompts().items():
                system, user = p.render(view={"scenario_id": sid, **view.model_dump()}, evidence="(none yet)", analyst="{}", whatif="{}")
                for key in ("device_roles", "approved_changes", "scheduled_jobs", "access_policy"):
                    self.assertNotIn(key, system, f"{agent}: real case prompt mentions {key}")
                self.assertIn("NO authorisation records", system)

    def test_synthetic_guide_lists_exactly_the_keys_present_and_the_ones_not_provided(self):
        from evicf.agents.promptlib import context_guide

        for sid in self.syn:
            for wh in (False, True):
                res, _ = self.run_one(sid, wh=wh)
                ctx = res.view.context
                guide = context_guide(ctx)
                absent = [t for t in ctx["record_types_available"] if t not in ctx]
                self.assertEqual(bool(absent), wh)
                for t in absent:
                    self.assertIn(t, guide.split("Not provided")[1])
                if not absent:
                    self.assertIn("Every listed record type is present", guide)
                present_types = [t for t in ctx["record_types_available"] if t in ctx]
                if absent:
                    self.assertTrue(all(t not in guide.split("Not provided")[1].split(".")[0] for t in present_types))

    def test_prompt_hash_changes_when_a_prompt_changes(self):
        from evicf.agents.promptlib import load_prompt

        with tempfile.TemporaryDirectory() as d:
            import shutil

            from evicf.agents.promptlib import PROMPT_DIR

            for f in PROMPT_DIR.glob("*.md"):
                shutil.copy(f, d)
            before = load_prompt("analyst", Path(d)).sha256
            (Path(d) / f"{CURRENT['analyst']}.md").write_text((Path(d) / f"{CURRENT['analyst']}.md").read_text(encoding="utf-8") + "\nextra rule", encoding="utf-8")
            self.assertNotEqual(load_prompt("analyst", Path(d)).sha256, before)
            c1 = Path(d) / "_c1_contract_v2.md"
            changed = load_prompt("analyst", Path(d)).sha256
            c1.write_text(c1.read_text(encoding="utf-8") + "\nmore", encoding="utf-8")
            self.assertNotEqual(load_prompt("analyst", Path(d)).sha256, changed)  # the shared contract is part of every hash


class TestReplayAndFallback(Base):
    def test_replay_matches_live_exactly(self):
        with tempfile.TemporaryDirectory() as d:
            live, live_events = self.run_one(self.syn[4], level=0.3)
            save_case_result(live, Path(d))
            replayed_events: list[dict] = []
            rep = run_case(self.syn[4], "evicf", "anon", 0.3, False, on_event=replayed_events.append, mode="replay", replay_dir=Path(d))
            self.assertEqual(replayed_events, live_events)
            self.assertEqual(rep.final, live.final)
            self.assertEqual((rep.view, rep.usage, rep.ground_truth, rep.correct), (live.view, live.usage, live.ground_truth, live.correct))
            self.assertEqual((rep.meta.mode, live.meta.mode), ("replay", "live"))

    def test_replay_of_something_not_saved_says_so(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ReplayNotFound):
            run_case(self.syn[0], "evicf", "anon", 0.3, False, mode="replay", replay_dir=Path(d))

    def test_file_names_are_stable(self):
        self.assertEqual(case_filename("syn-0007", "evicf", "anon", 0.3, True), "syn-0007__evicf__anon__c30__w1.json")
        self.assertEqual(case_filename("scn-0001", "baseline_conf", "raw", 0, False), "scn-0001__baseline_conf__raw__c00__w0.json")

    def _broken_client(self):
        def boom(system, prompt):
            raise RuntimeError("network down")
        return LLMClient(MockBackend(responder=boom), LLMCache(":memory:"), max_retries=0, sleep=lambda s: None)

    def test_live_failure_without_a_saved_result_is_a_plain_error(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(CaseRunError) as cm:
            run_case(self.syn[0], "evicf", "anon", 0, False, client=self._broken_client(), data=self.data, replay_dir=Path(d))
        self.assertIn("no saved result", str(cm.exception))

    def test_live_failure_falls_back_to_the_saved_result_and_says_so(self):
        with tempfile.TemporaryDirectory() as d:
            good, _ = self.run_one(self.syn[0])
            save_case_result(good, Path(d))
            res = run_case(self.syn[0], "evicf", "anon", 0, False, client=self._broken_client(), data=self.data, replay_dir=Path(d))
            self.assertEqual(res.final, good.final)
            self.assertEqual(res.meta.mode, "replay")
            self.assertIn("Live run failed", res.meta.fallback)

    def test_the_cache_makes_a_repeated_live_run_free_and_identical(self):
        client = mock_client()
        first, _ = self.run_one(self.syn[0], client=client)
        second, _ = self.run_one(self.syn[0], client=client)
        self.assertFalse(any(e["cache_hit"] for e in first.trace if e["type"] == "call_finished"))
        self.assertTrue(all(e["cache_hit"] for e in second.trace if e["type"] == "call_finished"))
        self.assertEqual((second.usage.cache_hits, second.usage.calls), (first.usage.calls, first.usage.calls))
        self.assertEqual(second.final, first.final)

    def test_bad_arguments(self):
        with self.assertRaises(ValueError):
            run_case(self.syn[0], "nope", "anon", 0, client=mock_client(), data=self.data)
        with self.assertRaises(ValueError):
            run_case(self.syn[0], "evicf", "weird", 0, client=mock_client(), data=self.data)
        with self.assertRaises(ValueError):
            run_case(self.syn[0], "evicf", "anon", 0.25, client=mock_client(), data=self.data)
        with self.assertRaises(ValueError):
            run_case(self.syn[0], "evicf", "anon", 0, mode="somewhere", client=mock_client(), data=self.data)
        with self.assertRaises(ValueError):  # context withholding only exists for synthetic scenarios
            run_case(self.real[0], "evicf", "anon", 0, True, client=mock_client(), data=self.data)
        with self.assertRaises(KeyError):
            run_case("syn-9999", "evicf", "anon", 0, client=mock_client(), data=self.data)

    def test_save_and_load_round_trip(self):
        with tempfile.TemporaryDirectory() as d:
            res, _ = self.run_one(self.real[1], level=0.3)
            p = save_case_result(res, Path(d))
            self.assertEqual(load_case_result(p), res)


if __name__ == "__main__":
    unittest.main()
