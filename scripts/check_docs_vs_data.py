"""Docs-vs-data consistency check (no model calls). Recomputes accuracy / abstain / n for every main LLM cell DIRECTLY from the raw result files in results/final/cases
(independent of the export code), compares with results/site_data.json, and checks that the numbers printed in docs/FINAL_REPORT.md come from site_data.json (stale-file check).
  python scripts/check_docs_vs_data.py     # exit 0 = every number matches"""
from __future__ import annotations

import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    site = json.loads((ROOT / "results" / "site_data.json").read_text(encoding="utf-8"))
    cells = defaultdict(lambda: [0, 0, 0])  # n, correct, abstain
    for f in (ROOT / "results" / "final" / "cases").glob("*.json"):
        if f.name == "progress.json":
            continue
        d = json.loads(f.read_text(encoding="utf-8"))
        c = d["condition"]
        if c["ip_mode"] != "anon":
            continue
        sid = d["scenario_id"]
        key = (d["system"], "synthetic" if sid.startswith("syn-") else "real", round(c["corruption_level"], 2), bool(c["context_withheld"]))
        r = cells[key]
        r[0] += 1
        r[1] += int(bool(d["correct"]))
        r[2] += int(d["final"]["verdict"] == "ABSTAIN")
    bad = checked = 0
    for m in site["llm"]:
        if m["subset"] != "week1" or m["ip_mode"] != "anon":
            continue
        key = (m["system"], m["set"], round(m["corruption"], 2), bool(m["context_withheld"]))
        if key not in cells:
            print("NO RAW CELL for", key); bad += 1; continue
        n, ok, ab = cells[key]
        checked += 1
        if n != m["n"] or abs(ok / n - m["accuracy"]) > 6e-5 or abs(ab / n - m["abstain_rate"]) > 6e-5:
            print("MISMATCH", key, (n, ok / n, ab / n), (m["n"], m["accuracy"], m["abstain_rate"])); bad += 1
    print(f"{checked} LLM cells recomputed from raw result files; mismatches: {bad}")
    for cmd in (["scripts/make_final_report.py", "--check"], ["scripts/make_fact_sheet.py", "--check"]):
        r = subprocess.run([sys.executable, *cmd], cwd=ROOT, capture_output=True, text=True)
        print(cmd[0], "up to date" if r.returncode == 0 else "STALE")
        bad += r.returncode != 0
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
