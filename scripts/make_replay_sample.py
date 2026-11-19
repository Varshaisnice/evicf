"""Write a small replay sample from the MOCK backend, in the real CaseResult format, so the UI can be built before any real run.

  python scripts/make_replay_sample.py

12 cases from the DEV splits (6 real, 6 synthetic = 3 twin pairs; the test split is never used for samples), each at corruption
0 / 30 / 50% with all three systems on the anonymised view, plus the raw view at level 0 and the withheld-context variant of the
synthetic cases at every level. Everything is scripted mock output (meta.backend == "mock"): it shows the plumbing, not results.
Also writes results/replay/index.json.
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.agents.data_access import CaseData
from evicf.agents.mock import mock_client
from evicf.agents.pipeline import SYSTEMS, load_case_result, run_case, save_case_result, write_replay_index
from evicf.config import Settings

LEVELS = (0, 0.3, 0.5)


def main() -> None:
    s = Settings()
    out = Path("results/replay")
    out.mkdir(parents=True, exist_ok=True)
    for f in out.glob("*.json"):  # replace the old MOCK sample only; real (gemini) traces saved here are never deleted
        if f.name != "index.json" and load_case_result(f).meta.backend == "mock":
            f.unlink()
    rng = random.Random("42:replay-sample")
    real = pd.read_csv(s.manifest_path)
    real = real[(real["split"] == "dev") & (real["stratum"] != "benign_attacker_ip")]
    # 3 malicious + 3 benign real dev cases
    real_ids = rng.sample(sorted(real[real["label"] == "malicious"]["scenario_id"]), 3) + rng.sample(sorted(real[real["label"] == "benign"]["scenario_id"]), 3)
    syn = pd.read_csv(s.manifest_synth_path)
    pairs = rng.sample(sorted(syn[syn["split"] == "dev"]["twin_id"].unique()), 3)
    syn_ids = sorted(syn[syn["twin_id"].isin(pairs)]["scenario_id"])

    data, client = CaseData(s), mock_client()
    jobs = []
    for sid in real_ids + syn_ids:
        for system in SYSTEMS:
            for level in LEVELS:
                jobs.append((sid, system, "anon", level, False))
        for system in ("evicf", "baseline_single"):
            jobs.append((sid, system, "raw", 0, False))
    for sid in syn_ids:
        for system in SYSTEMS:
            for level in LEVELS:
                jobs.append((sid, system, "anon", level, True))
    for sid, system, ip, level, wh in jobs:
        res = run_case(sid, system, ip, level, wh, client=client, data=data, settings=s)
        save_case_result(res, out)
    index = write_replay_index(out)
    print(f"wrote {len(index)} CaseResults and index.json to {out} ({len(set(i['scenario_id'] for i in index))} cases; backend=mock)")
    data.close()


if __name__ == "__main__":
    main()
