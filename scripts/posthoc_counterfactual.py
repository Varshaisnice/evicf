"""POST-HOC analysis (defined after the main results): does EviCF's counterfactual on one twin predict the other twin? No model calls, nothing frozen touched.

  python scripts/posthoc_counterfactual.py     # writes results/posthoc/twin_counterfactual.json and merges it into results/site_data.json under "posthoc_twin_cf"
Definitions: src/evicf/eval/twin_cf.py. Run it BEFORE scripts/make_final_report.py (scripts/export_final.py does that for you).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.eval.twin_cf import analyse


def main() -> None:
    res = analyse(ROOT / "results" / "final" / "cases")
    out = ROOT / "results" / "posthoc"
    out.mkdir(parents=True, exist_ok=True)
    (out / "twin_counterfactual.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    sp = ROOT / "results" / "site_data.json"
    if sp.exists():
        site = json.loads(sp.read_text(encoding="utf-8"))
        site["posthoc_twin_cf"] = res
        sp.write_text(json.dumps(site), encoding="utf-8")
    for key, lv in res["levels"].items():
        print(f"\n== {key}: {lv['n_cases']} cases from {lv['n_pairs']} pairs")
        for m in lv["metrics"]:
            v = "n/a" if m["value"] is None else f"{m['value']:.2f}"
            ci = "" if m["ci_low"] is None else f" [{m['ci_low']:.2f}, {m['ci_high']:.2f}]"
            print(f"  {m['name'][:100]:100s} {v}{ci} (n={m['n']})")
        ir = lv["irrelevant"]
        print(f"  {ir['name']}: {ir['flips']}/{ir['changes_tested']} = {ir['value']:.3f} (cases tested {ir['n']}; cases with any flip {ir['cases_with_any_flip']:.2f})" if ir["value"] is not None else "  irrelevant: n/a")


if __name__ == "__main__":
    main()
