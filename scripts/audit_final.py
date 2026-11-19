"""Completeness audit of the final run (no model calls): every planned job is accounted for, from the RESULT FILES themselves (not from the status file).

  python scripts/audit_final.py          # prints the table, writes results/final/audit.json, exit code 0 only if every planned job is done and valid

A job counts as DONE only if its result file exists, loads, was produced by backend gemini with the frozen model, carries the frozen prompt hashes for the agents of its system, and
names the same scenario / system / IP view / corruption / withheld flag as the planned job. Anything else is listed with the reason. Result files that match no planned job are listed too.
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.agents.pipeline import AGENTS_OF, case_filename, load_case_result


def main() -> int:
    jobs = json.loads((ROOT / "results" / "final" / "jobs.json").read_text(encoding="utf-8"))["jobs"]
    fz = json.loads((ROOT / "configs" / "frozen_week1.json").read_text(encoding="utf-8"))
    status = {}
    sp = ROOT / "results" / "final" / "status.json"
    if sp.exists():
        status = json.loads(sp.read_text(encoding="utf-8"))["jobs"]
    cases = ROOT / "results" / "final" / "cases"
    expected_files = set()
    cells: dict[tuple, Counter] = defaultdict(Counter)
    problems = []
    for j in jobs:
        fname = case_filename(j["scenario_id"], j["system"], j["ip_mode"], j["corruption"], j["withheld"])
        expected_files.add(fname)
        key = (j["block"], j["system"], j["set"], f"c{int(round(j['corruption'] * 100))}")
        cells[key]["planned"] += 1
        path = cases / fname
        if not path.exists():
            st = status.get(j["job_id"], {}).get("state", "pending")
            cells[key][st if st != "done" else "pending"] += 1
            if st != "pending":
                problems.append({"job_id": j["job_id"], "state": st, "why": status[j["job_id"]].get("error", "")})
            continue
        why = None
        try:
            r = load_case_result(path)
            want = {a: fz["prompt_hashes"][a] for a in AGENTS_OF[j["system"]]}
            if r.meta.backend != "gemini":
                why = f"backend {r.meta.backend}"
            elif r.meta.model != fz["model"]:
                why = f"model {r.meta.model}"
            elif r.condition.prompt_hashes != want:
                why = "prompt hashes differ from the frozen ones"
            elif (r.scenario_id, r.system, r.condition.ip_mode, r.condition.corruption_level, r.condition.context_withheld) != \
                    (j["scenario_id"], j["system"], j["ip_mode"], j["corruption"], j["withheld"]):
                why = "file does not match the planned job"
        except Exception as e:  # noqa: BLE001
            why = f"unreadable: {type(e).__name__}"
        if why:
            cells[key]["invalid"] += 1
            problems.append({"job_id": j["job_id"], "state": "invalid", "why": why})
        else:
            cells[key]["done"] += 1
    extra = sorted(p.name for p in cases.glob("*.json") if p.name not in expected_files and p.name not in ("progress.json",)) if cases.exists() else []
    tot = Counter()
    print(f"{'block':12s} {'system':16s} {'set':10s} {'corr':>5s} {'planned':>8s} {'done':>6s} {'failed':>7s} {'pending':>8s} {'invalid':>8s}")
    for key in sorted(cells, key=lambda k: (min(j["order"] for j in jobs if (j["block"], j["system"], j["set"], f"c{int(round(j['corruption'] * 100))}") == k), k)):
        c = cells[key]
        failed = c["failed_infra"] + c["failed_format"] + c["failed_safety"]
        print(f"{key[0]:12s} {key[1]:16s} {key[2]:10s} {key[3]:>5s} {c['planned']:8d} {c['done']:6d} {failed:7d} {c['pending']:8d} {c['invalid']:8d}" + ("   <-- PARTIAL" if c["done"] != c["planned"] else ""))
        for k, v in c.items():
            tot[k] += v
    failed = tot["failed_infra"] + tot["failed_format"] + tot["failed_safety"]
    print(f"\nTOTAL planned {tot['planned']} | done {tot['done']} | failed to run {failed} | pending {tot['pending']} | invalid {tot['invalid']} | result files matching no planned job: {len(extra)}")
    ok = tot["planned"] == tot["done"] and not extra
    (ROOT / "results" / "final" / "audit.json").write_text(json.dumps({"planned": tot["planned"], "done": tot["done"], "failed_to_run": failed, "pending": tot["pending"],
                                                                        "invalid": tot["invalid"], "unmatched_files": extra, "problems": problems, "complete": ok}, indent=1), encoding="utf-8")
    for p in problems[:40]:
        print("  -", p["job_id"], p["state"], p["why"][:150])
    print("COMPLETE: every planned job is done and valid" if ok else "NOT COMPLETE: see the cells marked PARTIAL; partial cells must not be presented as complete")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
