"""Dev metrics table from saved CaseResults (no model calls).

  python scripts/dev_report.py results/dev_runs/round_1                      # all systems found there
  python scripts/dev_report.py results/dev_runs/round_1 --override evicf=results/dev_runs/round_2   # EviCF taken from round_2, baselines from round_1

Per system and set (real / synthetic): n, accuracy, abstain rate, attack recall, false-BENIGN rate (BENIGN said on an attack / attacks), false-ALERT rate,
unsupported-claim rate, request correctness (recall of the needed record, only EviCF can ask). Small n: read as a first look, not as a result.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.agents.pipeline import load_case_result
from evicf.eval.metrics import row_from_case_result, summarise


def load(d: Path):
    return [load_case_result(p) for p in sorted(d.glob("*.json")) if p.name not in ("progress.json", "last_batch.json", "index.json")]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--override", nargs="*", default=[], help="system=dir")
    ap.add_argument("--level", type=float, default=0.0)
    ap.add_argument("--requests", action="store_true", help="print, per EviCF case, what was needed and what was asked for")
    ap.add_argument("--ids", default=None, help="only these case ids (comma separated)")
    args = ap.parse_args()
    results = load(Path(args.base))
    for o in args.override:
        sysname, d = o.split("=")
        results = [r for r in results if r.system != sysname] + [r for r in load(Path(d)) if r.system == sysname]
    ids = set(args.ids.split(",")) if args.ids else None
    rows = [dict(row_from_case_result(r), system=r.system, corr=r.condition.corruption_level) for r in results if r.condition.corruption_level == args.level and (not ids or r.scenario_id in ids)]
    print(f"{'system':16s} {'set':10s} {'n':>3s} {'acc':>5s} {'abst':>5s} {'recall':>6s} {'fBEN':>9s} {'fALERT':>9s} {'unsup':>9s} {'req.recall':>10s}")
    for sysname in ("evicf", "baseline_single", "baseline_conf"):
        for setname in ("real", "synthetic", "all"):
            sub = [r for r in rows if r["system"] == sysname and (setname == "all" or r["set"] == setname)]
            if not sub:
                continue
            s = summarise(sub, with_ci=False)
            att = [r for r in sub if r["truth"] == "ALERT"]
            ben = [r for r in sub if r["truth"] == "BENIGN"]
            fb = sum(r["verdict"] == "BENIGN" for r in att)
            fa = sum(r["verdict"] == "ALERT" for r in ben)
            rec = sum(r["verdict"] == "ALERT" for r in att)
            req = s.get("request_correctness")
            claims = f"{s['unsupported_claims']}/{s['claims_made']}"
            print(f"{sysname:16s} {setname:10s} {s['n']:3d} {s['accuracy']:5.2f} {s['abstain_rate']:5.2f} {rec}/{len(att):<4d} {fb}/{len(att):<7d} {fa}/{len(ben):<7d} {claims:>9s} "
                  f"{(str(req['recall']) + ' (n=' + str(req['cases_needing_a_request']) + ')') if req else '-':>10s}")
    if args.requests:
        print("\nREQUEST CORRECTNESS (EviCF). needed = decisive event fields that are corrupted + the withheld decisive record; asked = everything EviCF requested.")
        hit = want = asked_needed_cases = 0
        asked_all = 0
        for r in sorted((x for x in rows if x["system"] == "evicf"), key=lambda x: x["scenario_id"]):
            need = {(x["kind"], x["name"]) for x in r["needed"]}
            got = {(x["kind"], x["name"]) for x in r["requests"]}
            note = "" if need else "  (nothing needed: ground truth defines no decisive missing item for this case)"
            print(f"  {r['scenario_id']:9s} verdict={r['verdict']:8s} needed={sorted(need)} asked={sorted(got)} hit={len(need & got)}/{len(need)}{note}")
            if need:
                hit += len(need & got)
                want += len(need)
                asked_all += len(got)
                asked_needed_cases += 1
        if want:
            print(f"  => cases that needed a request: {asked_needed_cases}; items needed {want}; items found {hit}; recall {hit / want:.3f}; precision (found / asked, on those cases) {hit / max(1, asked_all):.3f}")


if __name__ == "__main__":
    main()
