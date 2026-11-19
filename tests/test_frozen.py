"""After the freeze (configs/frozen_week1.json) nothing frozen may change: prompts, shared contract, gate and verifier code, threshold, model, test scenario ids, job list.
If one of these tests fails, someone changed something that the final run depends on. Do not edit the freeze to make the test pass."""
import hashlib
import json
import unittest
from pathlib import Path

import pandas as pd

from evicf.agents import gate
from evicf.agents.pipeline import CONF_ABSTAIN_BELOW, SYSTEMS
from evicf.agents.promptlib import CURRENT, PROMPT_DIR, prompt_hashes
from evicf.config import ROOT, Settings

FROZEN = ROOT / "configs" / "frozen_week1.json"


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


@unittest.skipUnless(FROZEN.exists(), "no freeze yet")
class TestFrozen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fz = json.loads(FROZEN.read_text(encoding="utf-8"))

    def test_prompt_hashes_are_unchanged(self):
        self.assertEqual(prompt_hashes(), self.fz["prompt_hashes"])

    def test_every_prompt_file_and_the_contract_are_byte_identical(self):
        for name, digest in self.fz["prompt_files_sha256"].items():
            self.assertEqual(sha(PROMPT_DIR / name), digest, f"{name} changed after the freeze")
        self.assertEqual(sorted(f"{s}.md" for s in CURRENT.values()), sorted(n for n in self.fz["prompt_files_sha256"] if not n.startswith("_")))

    def test_frozen_code_is_byte_identical(self):
        for name, digest in self.fz["frozen_code_sha256"].items():
            self.assertEqual(sha(ROOT / name), digest, f"{name} changed after the freeze")

    def test_gate_threshold_model_and_systems(self):
        self.assertEqual(gate.GATE_VERSION, self.fz["gate_version"])
        self.assertEqual(CONF_ABSTAIN_BELOW, self.fz["confidence_threshold"])
        self.assertEqual(Settings().model, self.fz["model"])
        self.assertEqual(list(SYSTEMS), self.fz["systems"])
        self.assertEqual(Settings().temperature, self.fz["temperature"])

    def test_test_scenarios_and_job_list_are_unchanged(self):
        s = Settings()
        real = pd.read_csv(s.manifest_path)
        syn = pd.read_csv(s.manifest_synth_path)
        self.assertEqual(sorted(real[(real["split"] == "test") & (real["week1"].astype(bool))]["scenario_id"]), self.fz["test_scenarios"]["real"])
        self.assertEqual(sorted(syn[(syn["split"] == "test") & (syn["week1"].astype(bool))]["scenario_id"]), self.fz["test_scenarios"]["synthetic"])
        self.assertEqual(sha(ROOT / self.fz["job_list"]["path"]), self.fz["job_list"]["sha256"])
        self.assertEqual(sha(s.manifest_path), self.fz["manifests_sha256"]["manifest.csv"])
        self.assertEqual(sha(s.manifest_synth_path), self.fz["manifests_sha256"]["manifest_synth.csv"])

    def test_no_test_scenario_was_read_during_dev(self):
        self.assertTrue(self.fz["no_test_reads_during_dev"]["ok"])
        self.assertEqual(self.fz["no_test_reads_during_dev"]["test_ids_seen"], [])
        self.assertEqual(len(self.fz["test_scenarios"]["real"]), 60)
        self.assertEqual(len(self.fz["test_scenarios"]["synthetic"]), 60)


if __name__ == "__main__":
    unittest.main()
