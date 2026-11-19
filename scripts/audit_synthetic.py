"""Part 3, Step 6: shortcut audit on the synthetic set.

  python scripts/audit_synthetic.py

Runs every event-only baseline from the real-data audit (fitted on REAL dev and on SYNTHETIC dev), plus the
keyword rule, a context-length rule and the policy-lookup ladder j1..j5. Writes results/shortcut_audit_synthetic.json/.md.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.config import Settings
from evicf.data.loader import load_scenarios
from evicf.data.synth_audit import format_markdown, run_synthetic_audit


def main() -> None:
    s = Settings()
    real = {"raw": load_scenarios(s.scenarios_raw_path), "anon": load_scenarios(s.scenarios_anon_path)}
    syn = {"raw": load_scenarios(s.synth_raw_path), "anon": load_scenarios(s.synth_anon_path)}
    real_man, syn_man = pd.read_csv(s.manifest_path), pd.read_csv(s.manifest_synth_path)
    # the real audit's "dev" = the headline dev split (ambiguous scenarios have split == "ambiguous" and are excluded)
    res = run_synthetic_audit(real, real_man, syn, syn_man)
    (s.results_dir / "shortcut_audit_synthetic.json").write_text(json.dumps(res, indent=2))
    md = "\n\n".join(format_markdown(res, cond, subset) for cond in ("raw", "anon") for subset in ("test", "week1"))
    (s.results_dir / "shortcut_audit_synthetic.md").write_text(md, encoding="utf-8")
    print(md)

    from evicf.data.shortcuts import RULES

    # F1 on the malicious class is misleading here: "flag everything" already scores 0.667. Accuracy is the chance
    # measure (a coin flip = 0.5), so the headline check is on accuracy.
    accs = [m[sub]["accuracy"] for by_cond in res.values() for rules in by_cond.values()
            for name, m in rules.items() if name in RULES for sub in ("test", "week1")]
    print(f"\nEVENT-ONLY rules (all 12, both fits, both conditions, test and week-1): accuracy min={min(accs)} max={max(accs)}")
    for name in ("h. keyword approved/authorized present -> benign", "i. context text length (cut fitted on dev)"):
        for sub in ("test", "week1"):
            m = res["synth_dev"]["raw"][name][sub]
            print(f"  {name[:48]:48s} {sub:5s} accuracy={m['accuracy']}  F1={m['f1']}")
    best = []
    for fit, by_cond in res.items():
        for cond, rules in by_cond.items():
            for name, m in rules.items():
                if not name.startswith("j5") and m["test"]["f1"] > 0.6:
                    best.append((m["test"]["f1"], fit, cond, name, m["test"]["accuracy"]))
    print("\nrules (other than the j5 verifier) with test F1 > 0.6:")
    for f1, fit, cond, name, acc in sorted(set(best), reverse=True):
        print(f"  F1={f1:.3f} acc={acc:.3f}  fit={fit:10s} cond={cond:4s} {name}")


if __name__ == "__main__":
    main()
