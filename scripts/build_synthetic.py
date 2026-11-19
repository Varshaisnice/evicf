"""Part 3, Step 4: build the synthetic twin set (raw + anonymised) and save it.

  python scripts/build_synthetic.py        # reads configs/protocol_synth.json (parameters), writes the files below

Writes
  data/processed/synth_raw.jsonl   + evidence_store_synth_raw.sqlite     (real IPs in events; context never has IPs)
  data/processed/synth_anon.jsonl  + evidence_store_synth_anon.sqlite    (IPs -> host-A, host-B, ...)
  data/processed/manifest_synth.csv  ground truth, split, week-1 flag... NEVER shown to agents
  configs/protocol_synth.json        parameters stay; the "outcome" block is refreshed with counts + hash
The stores hold the FULL context. The "withheld" condition is applied to what agents SEE (withhold_decisive_context);
the decisive key stays retrievable through EvidenceStore.request_context.
Real and synthetic sets are kept in separate files; results are always reported separately.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.config import Settings
from evicf.data.anonymise import anonymise_all
from evicf.data.loader import load_all_flows, make_windows, save_scenarios
from evicf.data.store import EvidenceStore
from evicf.data.synth import build_synthetic


def main() -> None:
    s = Settings()
    params = json.loads(s.protocol_synth_path.read_text())["parameters"]
    flows, _ = load_all_flows(sorted(Path("data/raw").glob("*.csv")), cache_path=s.flows_cache_path)
    wins = make_windows(flows, 8)
    exclude = set(pd.read_csv(s.manifest_path)["window_id"])  # never reuse a window from the real sets
    raw, manifest, info = build_synthetic(
        flows, wins, exclude, seed=params["seed"], pairs_per_cell=params["pairs_per_cell"],
        dev_fraction=params["dev_fraction"], week1_pairs=params["week1_pairs"],
    )
    anon = anonymise_all(raw)
    for scenarios, jsonl, db in ((raw, s.synth_raw_path, s.store_synth_raw_path), (anon, s.synth_anon_path, s.store_synth_anon_path)):
        save_scenarios(scenarios, jsonl)
        Path(db).unlink(missing_ok=True)
        store = EvidenceStore(db, time_mode="relative")
        store.add_scenarios(scenarios)
        store.close()
    manifest.to_csv(s.manifest_synth_path, index=False)

    doc = {"parameters": params, "outcome": info}
    s.protocol_synth_path.write_text(json.dumps(doc, indent=2, default=str))
    print(json.dumps({k: v for k, v in info.items() if k != "week1_subset"}, indent=2))
    w = info["week1_subset"]
    print(f"\nweek-1 subset: {w['pairs']} pairs = {w['scenarios']} scenarios | by template {w['by_template']} | by factor {w['by_factor']}")
    print(f"manifest_sha256:  {info['manifest_sha256']}\nscenarios_sha256: {info['scenarios_sha256']}")


if __name__ == "__main__":
    main()
