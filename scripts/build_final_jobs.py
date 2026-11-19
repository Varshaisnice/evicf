"""Build and SAVE the full list of final-run jobs (no model calls): results/final/jobs.json.

The matrix follows docs/EVAL_PLAN.md section 4, with the owner's final directive (2026-11-02): nothing is trimmed.

  block A  main, anonymised IPs      60 real + 60 synthetic test scenarios (week-1 subset), corruption 0 / 0.3 / 0.5, systems baseline_single, baseline_conf, evicf
  block B  context withheld          the 60 synthetic scenarios with the decisive record withheld, corruption 0 / 0.3 / 0.5, the same three systems
  block D  ablation                  evicf_nocf (EviCF without the Counterfactual step): the block-A cases (120 x 3 levels)
  block C  raw IPs                   120 scenarios at corruption 0 only, systems baseline_single and evicf (shows the IP-shortcut effect; PLAN: not the headline)

Order of work (a job's `order` is its position): PHASE 1 = the headline, blocks A and B, corruption 0 for all systems first, then 0.3, then 0.5; PHASE 2 = the ablation (block D),
level 0, 0.3, 0.5; PHASE 3 = raw IPs (block C). The estimated cost of the whole matrix is above the USD 5.00 pause line, so the run will probably pause; ordering by importance means that
a pause leaves the headline comparison complete and only the extras pending (DECISIONS D36). Nothing is dropped.
The job id is "<scenario>|<system>|<ip>|c<level%>|w<0/1>"; it is unique across blocks. Re-running this script rewrites the same file (deterministic).

  python scripts/build_final_jobs.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.config import ROOT, Settings

LEVELS = (0, 0.3, 0.5)
MAIN_SYSTEMS = ("baseline_single", "baseline_conf", "evicf")
RAW_SYSTEMS = ("baseline_single", "evicf")
ABLATION = "evicf_nocf"


def job_id(scn: str, system: str, ip: str, level: float, withheld: bool) -> str:
    return f"{scn}|{system}|{ip}|c{int(round(level * 100))}|w{int(withheld)}"


def week1_ids(s: Settings) -> tuple[list[dict], list[dict]]:
    real = pd.read_csv(s.manifest_path)
    real = real[(real["split"] == "test") & (real["week1"].astype(bool))].sort_values("scenario_id")
    syn = pd.read_csv(s.manifest_synth_path)
    syn = syn[(syn["split"] == "test") & (syn["week1"].astype(bool))].sort_values("scenario_id")
    return real.to_dict("records"), syn.to_dict("records")


def build(s: Settings) -> list[dict]:
    real, syn = week1_ids(s)
    cases = [(r["scenario_id"], "real", r["stratum"]) for r in real] + [(r["scenario_id"], "synthetic", "synthetic") for r in syn]
    syn_cases = [c for c in cases if c[1] == "synthetic"]
    jobs: list[dict] = []

    def add(block: str, scn: str, set_: str, stratum: str, system: str, ip: str, level: float, withheld: bool) -> None:
        jobs.append({"job_id": job_id(scn, system, ip, level, withheld), "block": block, "scenario_id": scn, "set": set_, "stratum": stratum,
                     "system": system, "ip_mode": ip, "corruption": level, "withheld": withheld})

    for level in LEVELS:  # phase 1: the headline (blocks A and B)
        for scn, set_, stratum in cases:
            for sy in MAIN_SYSTEMS:
                add("A_main", scn, set_, stratum, sy, "anon", level, False)
        for scn, set_, stratum in syn_cases:
            for sy in MAIN_SYSTEMS:
                add("B_withheld", scn, set_, stratum, sy, "anon", level, True)
    for level in LEVELS:  # phase 2: the ablation
        for scn, set_, stratum in cases:
            add("D_ablation", scn, set_, stratum, ABLATION, "anon", level, False)
    for scn, set_, stratum in cases:  # phase 3: raw IPs, corruption 0 only
        for sy in RAW_SYSTEMS:
            add("C_raw_ips", scn, set_, stratum, sy, "raw", 0, False)
    for i, j in enumerate(jobs):
        j["order"] = i
    ids = [j["job_id"] for j in jobs]
    assert len(ids) == len(set(ids)), "job ids must be unique"
    return jobs


def main() -> None:
    s = Settings()
    jobs = build(s)
    out = ROOT / "results" / "final"
    out.mkdir(parents=True, exist_ok=True)
    (out / "jobs.json").write_text(json.dumps({"jobs": jobs}, indent=0), encoding="utf-8")
    df = pd.DataFrame(jobs)
    print(f"{len(df)} jobs saved to results/final/jobs.json")
    print(df.groupby(["block", "system"]).size().unstack(fill_value=0).to_string())
    print(df.groupby(["block", "corruption"]).size().unstack(fill_value=0).to_string())
    print("scenarios:", df.groupby("set")["scenario_id"].nunique().to_dict(), "| real strata:", df[df["set"] == "real"].drop_duplicates("scenario_id")["stratum"].value_counts().to_dict())


if __name__ == "__main__":
    main()
