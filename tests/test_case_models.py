import re
import unittest
from pathlib import Path

from pydantic import ValidationError

from evicf.agents import models as M

SPEC = (Path(__file__).resolve().parents[1] / "docs" / "INTERFACE_SPEC.md").read_text(encoding="utf-8")


class TestAgentOutputs(unittest.TestCase):
    def test_lenient_parsing_uppercases_verdicts_and_ignores_unknown_keys(self):
        a = M.AnalystOutput.model_validate({"verdict": "alert", "extra": 1, "citations": [{"kind": "event", "event_id": "e", "field": "dst_port", "value": 22}]})
        self.assertEqual(a.verdict, "ALERT")
        self.assertEqual(a.gaps, [])

    def test_bad_verdict_and_incomplete_citation_are_rejected(self):
        with self.assertRaises(ValidationError):
            M.AnalystOutput.model_validate({"verdict": "MAYBE"})
        with self.assertRaises(ValidationError):
            M.Citation.model_validate({"kind": "event", "event_id": "e"})  # no field
        with self.assertRaises(ValidationError):
            M.Citation.model_validate({"kind": "context"})  # no key

    def test_confidence_must_be_between_0_and_1(self):
        with self.assertRaises(ValidationError):
            M.BaselineConfOutput.model_validate({"verdict": "ALERT", "confidence": 1.5})
        self.assertEqual(M.BaselineConfOutput.model_validate({"verdict": "benign", "confidence": 0.4}).verdict, "BENIGN")

    def test_confidence_baseline_cannot_abstain_by_itself(self):
        with self.assertRaises(ValidationError):
            M.BaselineConfOutput.model_validate({"verdict": "ABSTAIN", "confidence": 0.9})

    def test_hypothesis_kind_is_case_insensitive(self):
        self.assertEqual(M.Hypothesis.model_validate({"kind": "Malicious"}).kind, "malicious")


class TestTraceEvents(unittest.TestCase):
    def test_every_event_type_round_trips_through_the_discriminated_union(self):
        samples = [
            M.CaseStarted(scenario_id="s", system="evicf", condition={}), M.CallStarted(agent="analyst"),
            M.CallFinished(agent="analyst", prompt="p", response="r", in_tokens=1, out_tokens=2, latency_s=0.1, cache_hit=True, cost_usd=0),
            M.EvidenceRequested(kind="context", name="approved_changes", round=1, returned_value=[]),
            M.VerifierResult(ok=True), M.Revision(round=1, verdict_before="ABSTAIN", verdict_after="BENIGN", reason="x"), M.FinalEvent(verdict="ALERT"),
        ]
        self.assertEqual([s.type for s in samples], list(M.EVENT_TYPES))
        for s in samples:
            self.assertEqual(M.trace_adapter.validate_python(s.model_dump(mode="json")).type, s.type)

    def test_unknown_event_type_is_rejected(self):
        with self.assertRaises(ValidationError):
            M.trace_adapter.validate_python({"type": "nope"})


class TestContractMatchesDocs(unittest.TestCase):
    """docs/INTERFACE_SPEC.md and the models must name the same fields."""

    def test_every_event_type_is_documented(self):
        for t in M.EVENT_TYPES:
            self.assertIn(f"`{t}`", SPEC)

    def test_event_fields_are_documented(self):
        for model in (M.CaseStarted, M.CallFinished, M.EvidenceRequested, M.VerifierResult, M.Revision, M.FinalEvent):
            for name in model.model_fields:
                if name != "type":
                    self.assertIn(f"`{name}`", SPEC, f"{model.__name__}.{name} is not in INTERFACE_SPEC.md")

    def test_case_result_fields_are_documented(self):
        for model in (M.CaseResult, M.Condition, M.Final, M.Usage, M.GroundTruth, M.Meta):
            for name in model.model_fields:
                self.assertIn(name, SPEC, f"{model.__name__}.{name} is not in INTERFACE_SPEC.md")

    def test_schema_version_is_the_documented_one(self):
        self.assertIn(f"`schema_version` is **{M.SCHEMA_VERSION}**", SPEC)

    def test_required_top_level_fields(self):
        for name in ("scenario_id", "system", "condition", "view", "final", "trace", "usage", "ground_truth", "correct", "schema_version"):
            self.assertIn(name, M.CaseResult.model_fields)
        self.assertEqual(set(M.Condition.model_fields) & {"ip_mode", "corruption_level", "time_mode", "context_withheld", "prompt_hashes"},
                         {"ip_mode", "corruption_level", "time_mode", "context_withheld", "prompt_hashes"})
        self.assertEqual({"verdict", "rationale", "minimal_evidence_event_ids", "counterfactuals", "stability", "requested_evidence", "rounds",
                          "revision_history", "unsupported_claims"} - set(M.Final.model_fields), set())

    def test_defaults_give_a_valid_minimal_result(self):
        r = M.CaseResult(scenario_id="s", system="evicf", condition=M.Condition(ip_mode="anon", corruption_level=0),
                         view=M.View(events=[], context={}), final=M.Final(verdict="ABSTAIN"),
                         ground_truth=M.GroundTruth(label="benign", expected_decision="BENIGN"), correct=False)
        self.assertEqual(M.CaseResult.model_validate_json(r.model_dump_json()), r)
        self.assertEqual(r.schema_version, 1)


if __name__ == "__main__":
    unittest.main()
