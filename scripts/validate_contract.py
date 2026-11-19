"""C3: validate saved replay files and results/site_data.json against docs/INTERFACE_SPEC.md (no model calls). Exit 0 = no violation.

  python scripts/validate_contract.py                       # results/replay_final (must be real only), results/site_data.json (must be real only), and results/replay (mock rows allowed, reported)
  python scripts/validate_contract.py --dir results/replay_final --real-only
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.contract_check import check_replay_dir, check_site, load_real_ips


def main() -> int:
    bad = 0
    real_ips = load_real_ips(ROOT / "data" / "processed" / "scenarios_raw.jsonl")
    print(f"{len(real_ips)} real addresses of the raw scenarios are checked for in anonymised views and traces")
    targets = [("results/replay_final", True)]
    if "--dir" in sys.argv:
        targets = [(sys.argv[sys.argv.index("--dir") + 1], "--real-only" in sys.argv)]
    else:
        targets.append(("results/replay", False))
    for rel, real_only in targets:
        v, counts = check_replay_dir(ROOT / rel, real_only, real_ips)
        print(f"{rel}: {counts}; real-only required: {real_only}; violations: {len(v)}")
        for x in v[:15]:
            print("   -", x)
        bad += len(v) if real_only else sum(1 for x in v if "mock row where real" not in x)
    if "--dir" not in sys.argv:
        site = json.loads((ROOT / "results" / "site_data.json").read_text(encoding="utf-8"))
        v = check_site(site, real_only=True)
        print(f"results/site_data.json: {len(site.get('llm', []))} llm rows, {len(site.get('replay_index', []))} replay_index entries; violations: {len(v)}")
        for x in v[:15]:
            print("   -", x)
        bad += len(v)
    print("CONTRACT OK" if bad == 0 else f"CONTRACT VIOLATIONS: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
