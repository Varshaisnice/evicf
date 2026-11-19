"""No-API rule baselines on the SAME dev cases the LLM systems were run on (0 model calls), at corruption 0 and 0.3 (anonymised IPs; synthetic cases with the
decisive record withheld, as in the dev runs). Rules are fitted on the dev split (as in rule_eval); here they are scored on the 18 dev cases, so rule and LLM numbers are
on equal footing (and both are "dev", not test).

  python scripts/dev_rule_compare.py
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.agents.data_access import CaseData, build_case
from evicf.config import Settings
from evicf.eval.baselines import FittedRules, apply_all
from evicf.eval.metrics import request_summary, summarise
from evicf.eval.rule_eval import _row

spec = importlib.util.spec_from_file_location("rdc", Path(__file__).parent / "run_dev_check.py")
rdc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rdc)


def main() -> None:
    s = Settings()
    data = CaseData(s)
    real_ids, syn_ids = rdc.expanded20(s)
    rm = pd.read_csv(s.manifest_path)
    sm = pd.read_csv(s.manifest_synth_path)
    rdev = rm[(rm["split"] == "dev")]["scenario_id"].tolist()
    sdev = sm[sm["split"] == "dev"]["scenario_id"].tolist()
    fitted = FittedRules([data.scenario(x, "anon") for x in rdev], [data.scenario(x, "anon") for x in sdev])
    print(f"{len(real_ids)} real + {len(syn_ids)} synthetic dev cases, anonymised IPs. fBEN = BENIGN said on an attack; fALERT = ALERT said on a benign case.\n")
    for level in (0.0, 0.3):
        for set_, ids, synthetic in (("real", real_ids, False), ("synthetic", syn_ids, True)):
            rows: dict[str, list[dict]] = {}
            for sid in ids:
                setup = build_case(data, sid, "anon", level, synthetic, 42)
                for name, res in apply_all(setup.view, fitted, synthetic).items():
                    rows.setdefault(name, []).append(_row(setup, name, res, synthetic))
            print(f"=== {set_} cases, corruption {level}, n={len(ids)}" + (", decisive record withheld" if synthetic else ""))
            print(f"{'rule':30s} {'acc':>5s} {'abst':>5s} {'recall':>7s} {'fBEN':>6s} {'fALERT':>7s}  request recall")
            table = []
            for name, rs in rows.items():
                m = summarise(rs, with_ci=False)
                att = [r for r in rs if r["truth"] == "ALERT"]
                ben = [r for r in rs if r["truth"] == "BENIGN"]
                rec = sum(r["verdict"] == "ALERT" for r in att)
                fb = sum(r["verdict"] == "BENIGN" for r in att)
                fa = sum(r["verdict"] == "ALERT" for r in ben)
                req = request_summary(rs)
                table.append((m["accuracy"], f"{name:30s} {m['accuracy']:5.2f} {m['abstain_rate']:5.2f} {rec}/{len(att):<5d} {fb}/{len(att):<4d} {fa}/{len(ben):<5d}  "
                                              f"{req['recall'] if req else '-'}"))
            for _, line in sorted(table, key=lambda t: -t[0]):
                print(line)
            print()


if __name__ == "__main__":
    main()
