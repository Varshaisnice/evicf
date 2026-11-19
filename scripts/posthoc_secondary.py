"""POST-HOC / EXPLORATORY secondary analyses A1-A3 (defined after the main results; no model calls; nothing frozen touched; never used for the headline verdict).

  python scripts/posthoc_secondary.py
writes results/posthoc/selective_prediction.json, abstention_audit.json, gate_sensitivity.json and merges them into results/site_data.json under
"posthoc_selective", "posthoc_abstention", "posthoc_gate". Definitions: src/evicf/eval/secondary.py. Run before scripts/make_final_report.py (export_final.py does).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.eval import secondary as sec


def main() -> int:
    man = pd.read_csv(ROOT / "data" / "processed" / "manifest.csv")
    attacker = set(man.loc[man["stratum"] == "benign_attacker_ip", "scenario_id"])
    rows = sec.load_rows(ROOT / "results" / "final" / "cases", attacker)
    out = ROOT / "results" / "posthoc"
    out.mkdir(parents=True, exist_ok=True)
    res = {"selective": sec.selective_prediction(rows), "abstention": sec.abstention_audit(rows), "gate": sec.gate_sensitivity(rows)}
    for k, name in (("selective", "selective_prediction"), ("abstention", "abstention_audit"), ("gate", "gate_sensitivity")):
        (out / f"{name}.json").write_text(json.dumps(res[k], indent=1), encoding="utf-8")
    sp = ROOT / "results" / "site_data.json"
    if sp.exists():
        site = json.loads(sp.read_text(encoding="utf-8"))
        for k in res:
            site[f"posthoc_{k}"] = res[k]
        sp.write_text(json.dumps(site), encoding="utf-8")
    chk = res["gate"]["replay_check"]
    print("gate replay check:", chk)
    print(f"{len(rows)} result files read; selective cells {len(res['selective']['cells'])}, abstention cells {len(res['abstention']['rates'])}, gate cells {len(res['gate']['cells'])}")
    return 0 if chk["cases_replayed"] == chk["frozen_gate_reproduces_saved_verdict"] == chk["variant_reproduces_saved_verdict"] else 1


if __name__ == "__main__":
    sys.exit(main())
