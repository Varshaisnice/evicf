"""Build scenarios from CIC-IDS2017 CSVs (or a synthetic stand-in) and load them into the store.

  python scripts/build_scenarios.py --synthetic            # try the pipeline right now
  python scripts/build_scenarios.py --csv data/raw/*.csv   # real data
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.config import Settings
from evicf.data.loader import (
    build_scenarios, count_windows, load_flows, normalise_flows, save_scenarios, synthetic_flows,
)
from evicf.data.store import EvidenceStore


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", nargs="*", default=[], help="CIC-IDS2017 labelled-flow CSVs")
    ap.add_argument("--synthetic", action="store_true", help="use a tiny synthetic dataset")
    ap.add_argument("--n", type=int, default=300, help="number of scenarios")
    ap.add_argument("--window", type=int, default=8, help="events per scenario")
    ap.add_argument("--nrows", type=int, default=None, help="read only first N rows per CSV")
    ap.add_argument("--count-only", action="store_true", help="just report how many windows can be built")
    args = ap.parse_args()
    s = Settings()

    if args.synthetic:
        flows = normalise_flows(synthetic_flows())
    elif args.csv:
        flows = load_flows(args.csv, nrows=args.nrows)
    else:
        ap.error("give --csv ... or --synthetic")

    print(f"timestamp parsing: {flows.attrs.get('timestamp_stats')}")
    counts = count_windows(flows, window=args.window)
    print(f"buildable windows of {args.window} flows: {counts}")
    if args.count_only:
        return

    scenarios = build_scenarios(flows, n_scenarios=args.n, window=args.window, seed=s.seed)
    save_scenarios(scenarios, s.scenarios_path)
    store = EvidenceStore(s.store_path)
    store.add_scenarios(scenarios)
    mal = sum(sc.label == "malicious" for sc in scenarios)
    print(f"{len(scenarios)} scenarios ({mal} malicious, {len(scenarios) - mal} benign)")
    print(f"  jsonl : {s.scenarios_path}\n  store : {s.store_path}")


if __name__ == "__main__":
    main()
