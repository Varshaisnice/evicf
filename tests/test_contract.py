"""Contract validation (C3) on small in-memory mock cases (NOT results): a valid case passes; a mock row in a real-only check, a real IP in an anonymised trace, a non-neutral case_label
and a missing key in site_data are each caught; an invented IPv4 that is not a real address is not a leak."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from _fixtures import make_case_data
from evicf.agents.mock import mock_client
from evicf.agents.pipeline import run_case, save_case_result, write_replay_index
from evicf.contract_check import check_case, check_replay_dir, check_site


class TestContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.real, cls.syn = make_case_data()
        cls.res = run_case(cls.syn[0], "evicf", "anon", 0.3, client=mock_client(), data=cls.data, allow_fallback=False)
        cls.d = json.loads(cls.res.model_dump_json())

    def test_a_valid_mock_case_passes_when_mock_is_allowed_and_fails_when_real_only(self):
        self.assertEqual(check_case(self.d, "x", real_only=False), [])
        v = check_case(self.d, "x", real_only=True)
        self.assertTrue(any("mock row" in x for x in v), v)

    def test_a_real_ip_in_an_anonymised_trace_is_caught_but_an_invented_one_is_not(self):
        d = copy.deepcopy(self.d)
        call = next(e for e in d["trace"] if e["type"] == "call_finished")
        call["response"] += ' "changed_to": "172.16.0.1"'
        self.assertTrue(any("real IP" in x for x in check_case(d, "x", False, real_ips={"172.16.0.1"})))
        self.assertEqual(check_case(d, "x", False, real_ips={"10.9.9.9"}), [])  # an address the model made up is not one of the data's addresses

    def test_a_real_ip_in_the_anonymised_view_is_caught(self):
        d = copy.deepcopy(self.d)
        d["view"]["events"][0]["src_ip"] = "172.16.0.1"
        self.assertTrue(any("anonymised view" in x for x in check_case(d, "x", False)))

    def test_wrong_schema_version_and_correct_flag_are_caught(self):
        d = copy.deepcopy(self.d)
        d["schema_version"] = 9
        d["correct"] = not d["correct"]
        v = check_case(d, "x", False)
        self.assertTrue(any("schema_version" in x for x in v) and any("`correct`" in x for x in v), v)

    def test_case_label_neutrality_and_index_consistency(self):
        with tempfile.TemporaryDirectory() as tmp:
            save_case_result(self.res, Path(tmp))
            write_replay_index(Path(tmp))
            v, counts = check_replay_dir(Path(tmp), real_only=False)
            self.assertEqual(v, [], v)
            self.assertEqual(counts["files"], 1)
            idx = json.loads((Path(tmp) / "index.json").read_text(encoding="utf-8"))
            idx[0]["case_label"] = "Case 1, malicious SSH-Patator traffic"
            (Path(tmp) / "index.json").write_text(json.dumps(idx), encoding="utf-8")
            v, _ = check_replay_dir(Path(tmp), real_only=False)
            self.assertTrue(any("not neutral" in x for x in v), v)

    def test_site_data_required_keys_and_mock_rows(self):
        site = {"meta": {"generated_at": "t", "schema_version": 1, "seed": 42, "prompt_hashes": {}, "llm_backend_note": "x"}, "dataset": {}, "shortcut_audit": {}, "rules": [], "per_factor": [],
                "per_template": [], "request_correctness": [], "replay_index": [], "scenario_index": [{"scenario_id": "scn-0001", "set": "real", "split": "test", "week1": True}],
                "llm": [{"system": "evicf", "kind": "llm", "source": "mock", "backend": "mock", "set": "real", "subset": "x", "ip_mode": "anon", "corruption": 0, "context_withheld": False,
                         "n": 4, "accuracy": 0.5, "abstain_rate": 0.0}]}
        self.assertTrue(any("mock row" in x for x in check_site(site, real_only=True)))
        self.assertEqual(check_site(site, real_only=False), [])
        del site["rules"]
        self.assertTrue(any("missing key 'rules'" in x for x in check_site(site, real_only=False)))
        site["rules"] = []
        site["scenario_index"][0]["expected_decision"] = "ALERT"
        self.assertTrue(any("ground truth" in x for x in check_site(site, real_only=False)))


if __name__ == "__main__":
    unittest.main()
