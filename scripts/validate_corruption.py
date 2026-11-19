"""Part 3, Step 7: validate the corruption injector on ALL sets (real headline 500 + synthetic 200).

  python scripts/validate_corruption.py

For each set and level (0, 10, 30, 50 %) it counts the corrupted cells by mode, checks that corruption is NESTED
(everything hit at a lower level is hit identically at the higher ones) and DETERMINISTIC, SAVES the per-cell records
(data/processed/corruption/*.jsonl, so we can later score whether an agent requested the right field), checks that every
record's `original` equals what the EvidenceStore returns, and tests context withholding together with corruption.
Writes results/corruption_validation.json.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.config import Settings
from evicf.data.corruption import check_nested, corrupt_dataset, count_cells, mode_counts, save_records
from evicf.data.loader import load_scenarios
from evicf.data.store import EvidenceStore
from evicf.data.synth import withhold_decisive_context

LEVELS = (0.0, 0.1, 0.3, 0.5)
SEED = 42


def sha(records: list[dict]) -> str:
    return hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()[:16]


def run_set(name: str, raw, anon, store: EvidenceStore, out_dir: Path, decisive: dict[str, str] | None = None) -> dict:
    cells = count_cells(raw)
    by_level, rows, hashes = {}, [], {}
    for lv in LEVELS:
        corrupted, recs = corrupt_dataset(raw, lv, SEED)
        by_level[lv] = recs
        modes = mode_counts(recs)
        _, again = corrupt_dataset(raw, lv, SEED)
        hashes[lv] = sha(recs)
        row = {"set": name, "level": f"{int(lv * 100)}%", "cells": cells, "corrupted": len(recs),
               "share": round(len(recs) / cells, 4), **modes, "deterministic": recs == again,
               "context_untouched": all(c.context == r.context for c, r in zip(corrupted, raw))}
        if decisive:  # synthetic: in how many scenarios was the cell the verdict depends on hit?
            hit = {sid for r in recs if decisive.get(r["scenario_id"]) == r["field"] for sid in [r["scenario_id"]]}
            row["decisive_event_field_hit"] = len(hit)
        rows.append(row)
        save_records(recs, out_dir / f"{name}_L{int(lv * 100):02d}_records.jsonl")

    # records agree with the store (what a requested value would be)
    sample = by_level[0.5][:: max(1, len(by_level[0.5]) // 400)]
    store_ok = all(store.request_field(r["scenario_id"], r["event_id"], r["field"]) == r["original"] for r in sample)

    # the anonymised copy gets exactly the same cells and modes (only the blurred text of an IP differs)
    _, recs_anon = corrupt_dataset(anon, 0.3, SEED)
    key = lambda r: (r["scenario_id"], r["event_id"], r["field"], r["mode"])  # noqa: E731
    anon_same = [key(r) for r in by_level[0.3]] == [key(r) for r in recs_anon]
    return {"rows": rows, "nested_problems": check_nested(by_level), "records_match_store": store_ok,
            "sample_checked": len(sample), "anon_has_same_cells": anon_same, "hashes": {f"{int(k*100)}%": v for k, v in hashes.items()}}


def main() -> None:
    s = Settings()
    out_dir = s.corruption_dir
    real_man = pd.read_csv(s.manifest_path)
    head = set(real_man.loc[real_man["split"] != "ambiguous", "scenario_id"])
    real_raw = [x for x in load_scenarios(s.scenarios_raw_path) if x.scenario_id in head]
    real_anon = [x for x in load_scenarios(s.scenarios_anon_path) if x.scenario_id in head]
    syn_raw, syn_anon = load_scenarios(s.synth_raw_path), load_scenarios(s.synth_anon_path)
    syn_man = pd.read_csv(s.manifest_synth_path).fillna("")
    decisive = {r.scenario_id: r.decisive_event_fields for r in syn_man.itertuples() if r.decisive_event_fields}

    results = {}
    store = EvidenceStore(s.store_raw_path, time_mode="relative")
    results["real_headline"] = run_set("real_headline", real_raw, real_anon, store, out_dir)
    store.close()
    store = EvidenceStore(s.store_synth_raw_path, time_mode="relative")
    results["synthetic"] = run_set("synthetic", syn_raw, syn_anon, store, out_dir, decisive)

    # ---- context withholding, alone and together with 30% event corruption
    withheld = [withhold_decisive_context(x) for x in syn_raw]
    _, corrupted30 = None, None
    corrupted, _ = corrupt_dataset(withheld, 0.3, SEED)
    checks = Counter()
    for orig, w, c in zip(syn_raw, withheld, corrupted):
        key = orig.decisive_context_keys[0]
        checks["decisive key hidden in the withheld view"] += key not in w.agent_view()["context"]
        checks["catalogue record_types_available still visible"] += "record_types_available" in w.agent_view()["context"]
        checks["still hidden after 30% event corruption"] += key not in c.agent_view()["context"]
        checks["store.request_context returns the key"] += store.request_context(orig.scenario_id, key) == orig.context[key]
        checks["empty list stays visible when NOT withheld"] += (
            orig.differs_in != "authorization_missing" or orig.expected_decision != "ALERT" or orig.agent_view()["context"][key] == []
        )
        checks["other context keys unchanged by withholding"] += all(
            w.context[k] == orig.context[k] for k in orig.context if k != key
        )
    results["context_withholding"] = {"scenarios": len(syn_raw), **{k: int(v) for k, v in checks.items()}}
    # requests were logged
    results["context_withholding"]["requests_logged"] = int(sum(store.requests_used(x.scenario_id) >= 1 for x in syn_raw))
    store.close()

    pd.set_option("display.width", 200)
    for name in ("real_headline", "synthetic"):
        print(f"\n=== {name} ===")
        print(pd.DataFrame(results[name]["rows"]).drop(columns=["set"]).to_string(index=False))
        print(f"nesting problems: {results[name]['nested_problems'] or 'none'} | records match store "
              f"({results[name]['sample_checked']} checked): {results[name]['records_match_store']} | "
              f"anonymised copy corrupts the same cells: {results[name]['anon_has_same_cells']}")
    print("\n=== context withholding (synthetic, all scenarios) ===")
    for k, v in results["context_withholding"].items():
        print(f"  {k:55s} {v}")
    print(f"\nrecords saved under {out_dir}")
    (s.results_dir / "corruption_validation.json").write_text(json.dumps(results, indent=2, default=str))


if __name__ == "__main__":
    main()
