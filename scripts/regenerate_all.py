"""ONE COMMAND to rebuild every export, report and generated document from the saved raw results. No model calls, no key, no network.

  python scripts/regenerate_all.py            # everything below, in order; prints OK / FAILED per step; exit code 0 only if all steps pass
  python scripts/regenerate_all.py --no-tests # skip the (slow) full test run at the end

Steps: audit of the 2,220 jobs -> replay_final copy -> results/site_data.json -> post-hoc analyses -> FINAL_REPORT.md and FACT_SHEET.md (scripts/export_final.py),
CLAIMS.md, demo cases + checks + DEMO_SCRIPT.md, UI_SPEC_DELTA.md, COST_ESTIMATE.md and RUN_HEALTH.md, contract validation, docs-vs-data check, tests.
The environment is forced to the mock backend with GEMINI_API_KEY removed, so no step can reach the API even by accident.
Steps that need files that are not in a package (the demo cache check needs cache/llm_cache.sqlite and data/processed) are reported as SKIPPED, not hidden.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


def main() -> int:
    env = {k: v for k, v in os.environ.items() if k not in ("GEMINI_API_KEY", "GOOGLE_API_KEY")}
    env["EVICF_BACKEND"] = "mock"
    steps = [("export (audit, replay_final, site_data.json, post-hoc, report, fact sheet)", ["scripts/export_final.py"], None),
             ("claims register", ["scripts/make_claims.py"], None),
             ("demo cases and checks", ["scripts/select_demo_cases.py"], ROOT / "cache" / "llm_cache.sqlite"),
             ("demo script", ["scripts/make_demo_script.py"], ROOT / "results" / "demo" / "demo_cases.json"),
             ("UI specification delta", ["scripts/make_ui_delta.py"], None),
             ("cost and run-health documents", ["scripts/make_cost_and_health_docs.py"], ROOT / "results" / "call_log.jsonl"),
             ("fact sheet", ["scripts/make_fact_sheet.py"], None),
             ("contract validation", ["scripts/validate_contract.py"], None),
             ("docs-vs-data check", ["scripts/check_docs_vs_data.py"], None)]
    if "--no-tests" not in sys.argv:
        steps.append(("full test suite", ["-m", "pytest", "-q"], None))
    bad = 0
    for name, cmd, needs in steps:
        if needs is not None and not needs.exists():
            print(f"SKIPPED  {name}: {needs.relative_to(ROOT)} is not present in this copy of the repository")
            continue
        t0 = time.time()
        r = subprocess.run([PY, *cmd], cwd=ROOT, env=env, capture_output=True, text=True)
        ok = r.returncode == 0
        print(f"{'OK      ' if ok else 'FAILED  '} {name} ({time.time() - t0:.0f} s)")
        if not ok:
            bad += 1
            print("\n".join(("   " + x) for x in (r.stdout + r.stderr).splitlines()[-12:]))
    print("ALL STEPS PASSED" if bad == 0 else f"{bad} STEP(S) FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
