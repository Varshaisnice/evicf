"""Phase 3 export (no model calls): copy the REAL final results into a clean replay folder and rebuild results/site_data.json, the final report and the fact sheet.

  python scripts/export_final.py            # copies results/final/cases/*.json -> results/replay_final/ (copies, never moves or deletes), writes its index, then
                                            # runs scripts/export_results.py --replay-dir results/replay_final --reuse, scripts/make_final_report.py and scripts/make_fact_sheet.py

results/replay_final holds ONLY real results of the frozen final run (backend gemini). The older results/replay folder (scripted mock samples and dev traces) is left untouched
and is not used for site_data.json, so no mock row can be mixed in. Rows from a non-gemini backend are refused here.
"""
from __future__ import annotations

import runpy
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.agents.pipeline import load_case_result, write_replay_index


def main() -> None:
    src = ROOT / "results" / "final" / "cases"
    dst = ROOT / "results" / "replay_final"
    dst.mkdir(parents=True, exist_ok=True)
    n = bad = 0
    for f in sorted(src.glob("*.json")):
        if f.name == "progress.json":  # the runner's progress file, not a case result
            continue
        res = load_case_result(f)
        if res.meta.backend != "gemini":
            bad += 1
            print("REFUSED (backend is not gemini):", f.name)
            continue
        target = dst / f.name
        if not target.exists() or target.read_bytes() != f.read_bytes():
            shutil.copy2(f, target)
        n += 1
    write_replay_index(dst)
    print(f"{n} real result files in results/replay_final ({bad} refused)")
    py = sys.executable
    subprocess.run([py, "scripts/audit_final.py"], cwd=ROOT)  # prints planned/done/failed/pending per cell; a non-zero exit only means "not complete", the export still runs
    for cmd in ([py, "scripts/export_results.py", "--replay-dir", "results/replay_final", "--reuse"], [py, "scripts/posthoc_counterfactual.py"], [py, "scripts/posthoc_secondary.py"], [py, "scripts/make_final_report.py"], [py, "scripts/make_fact_sheet.py"]):
        r = subprocess.run(cmd, cwd=ROOT)
        if r.returncode:
            sys.exit(r.returncode)


if __name__ == "__main__":
    main()
