import json
import unittest

from evicf.schemas import Event, Scenario

GROUND_TRUTH_FIELDS = (
    "label", "attack_family", "source", "template", "twin_id", "expected_decision",
    "decisive_context_keys", "irrelevant_context_keys", "differs_in",
)


def _synthetic():
    ev = [Event(event_id=f"syn-0007-e{i}", timestamp=f"2017-07-04 09:00:0{i}", src_ip="10.0.0.1", dst_ip="10.0.0.2",
                dst_port=22, protocol="TCP") for i in range(3)]
    return Scenario(
        scenario_id="syn-0007", events=ev, label="benign", attack_family=None,
        context={"approved_changes": [{"ticket": "CHG-1", "status": "approved"}], "maintenance_notice": ["x"]},
        source="synthetic", template="scan_authorized_vs_rogue", twin_id="pair-0042",
        expected_decision="BENIGN", decisive_context_keys=["approved_changes"],
        irrelevant_context_keys=["maintenance_notice"], differs_in="approval_window",
    )


def _all_keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _all_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _all_keys(v)


class TestGroundTruthFields(unittest.TestCase):
    def test_roundtrip_keeps_every_new_field(self):
        s = _synthetic()
        again = Scenario.from_dict(json.loads(json.dumps(s.to_dict())))
        self.assertEqual(again.to_dict(), s.to_dict())
        self.assertEqual(again.differs_in, "approval_window")
        self.assertEqual(again.decisive_context_keys, ["approved_changes"])

    def test_old_jsonl_without_the_new_fields_still_loads(self):
        old = {"scenario_id": "scn-0001", "label": "malicious", "attack_family": "DoS Hulk",
               "context": {"source_dataset": "CIC-IDS2017"}, "events": [{"event_id": "e0"}]}
        s = Scenario.from_dict(old)
        self.assertEqual((s.source, s.template, s.twin_id, s.expected_decision, s.differs_in), ("cic", None, None, None, None))
        self.assertEqual((s.decisive_context_keys, s.irrelevant_context_keys), ([], []))

    def test_agent_view_exposes_no_ground_truth_in_either_time_mode(self):
        s = _synthetic()
        for mode in ("relative", "absolute"):
            view = s.agent_view(mode)
            self.assertEqual(set(view), {"scenario_id", "context", "events"})
            keys = set(_all_keys(view))
            for name in GROUND_TRUTH_FIELDS:
                self.assertNotIn(name, keys, f"{name} leaked as a key in {mode} view")
            text = json.dumps(view)
            for value in ("pair-0042", "scan_authorized_vs_rogue", "approval_window", "synthetic", "BENIGN", "ALERT"):
                self.assertNotIn(value, text, f"ground-truth value {value!r} leaked in {mode} view")

    def test_default_scenario_is_cic(self):
        self.assertEqual(Scenario("s", [], "benign").source, "cic")


if __name__ == "__main__":
    unittest.main()
