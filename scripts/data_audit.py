"""STEP 1 + 2 of Part 2: load every CIC-IDS2017 CSV, print per-file quality stats and a per-family audit.

  python scripts/data_audit.py                 # uses data/raw/*.csv and the cache data/processed/flows.pkl
  python scripts/data_audit.py --refresh       # ignore the cache and re-read the CSVs

Writes results/data_audit.json so the numbers in docs/DATA_REPORT.md are traceable.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.data.audit import family_audit
from evicf.data.loader import count_windows, load_all_flows, make_windows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw-dir", default="data/raw")
    ap.add_argument("--cache", default="data/processed/flows.pkl")
    ap.add_argument("--window", type=int, default=8)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()

    csvs = sorted(Path(args.raw_dir).glob("*.csv"))
    if not csvs:
        ap.error(f"no CSVs in {args.raw_dir}")
    t0 = time.time()
    flows, reports = load_all_flows(csvs, cache_path=args.cache, refresh=args.refresh)
    print(f"loaded {len(flows):,} flows from {len(csvs)} files in {time.time() - t0:.0f}s\n")

    print("=== STEP 1: per-file report ===")
    for r in reports:
        print(f"\n{r['file']}")
        for k in ("rows_raw", "blank_rows", "parse_failures", "dropped_other", "rows_kept", "first", "last", "dates",
                  "hour_min", "hour_max", "dayfirst_rows", "monthfirst_rows", "pm_inferred_rows",
                  "negative_durations", "duplicate_rows", "protocol_0_rows"):
            print(f"  {k:20s} {r[k]}")
        print(f"  {'labels':20s} {r['labels']}")

    print("\nall labels after standardising:", sorted(flows["label"].astype(str).unique()))

    t0 = time.time()
    wins = make_windows(flows, args.window)
    counts = count_windows(flows, windows=wins)
    print(f"\n=== STEP 2: windows of {args.window} flows (built in {time.time() - t0:.0f}s) ===")
    print({k: v for k, v in counts.items() if k != "families"})
    fam = family_audit(flows, wins)
    for f in fam:
        flags = [n for n, on in (("SINGLE SOURCE IP", f["single_source"]), ("SINGLE VICTIM", f["single_victim"]),
                                 ("TOO FEW WINDOWS", f["too_few_windows"])) if on]
        print(f"\n{f['family']}: {f['attack_flows']:,} attack flows | {f['windows']:,} windows "
              f"({f['mixed_windows']} mixed)  {'<< ' + ', '.join(flags) if flags else ''}")
        print(f"   src IP (share of windows)      {f['top_src_ip_share_of_windows']}")
        print(f"   dst IP (share of attack flows) {f['top_dst_ip_share_of_attack_flows']}")
        print(f"   dst port (share of attack flows) {f['top_dst_port_share_of_attack_flows']}")

    out = Path("results/data_audit.json")
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"files": reports, "windows": counts, "families": fam}, indent=2, default=str))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
