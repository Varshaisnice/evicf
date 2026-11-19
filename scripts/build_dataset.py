"""Part 2 build: apply the sampling protocol and write the raw + anonymised scenario sets.

  python scripts/build_dataset.py            # reads configs/protocol.json (parameters), writes everything below

Writes
  data/processed/scenarios_raw.jsonl   + evidence_store_raw.sqlite    (real IPs)
  data/processed/scenarios_anon.jsonl  + evidence_store_anon.sqlite   (IPs -> host-A, host-B, ...)
  data/processed/manifest.csv          (ground truth + split + stratum per scenario; NEVER shown to agents)
  configs/protocol.json                (parameters stay; the "outcome" section is refreshed with the counts)
  results/shortcut_audit.json / .md    (trivial-rule baselines, raw vs anonymised)
Re-running with the same CSVs and parameters must reproduce the same manifest_sha256.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.config import Settings
from evicf.data.anonymise import anonymise_all
from evicf.data.loader import load_all_flows, make_windows, save_scenarios
from evicf.data.protocol import Protocol, build_dataset, week1_real_subset
from evicf.data.shortcuts import format_markdown, run_audit
from evicf.data.store import EvidenceStore
from evicf.schemas import to_relative_time


def main() -> None:
    s = Settings()
    csvs = sorted(Path("data/raw").glob("*.csv"))
    protocol = Protocol.load(s.protocol_path)
    flows, _ = load_all_flows(csvs, cache_path=s.flows_cache_path)
    wins = make_windows(flows, protocol.window)

    raw_abs, manifest, info = build_dataset(flows, wins, protocol)  # absolute timestamps = ground truth
    raw = [to_relative_time(sc) for sc in raw_abs]  # what agents see: offsets only, no date or clock time
    anon = anonymise_all(raw)

    for scenarios, jsonl, db in ((raw, s.scenarios_raw_path, s.store_raw_path), (anon, s.scenarios_anon_path, s.store_anon_path)):
        save_scenarios(scenarios, jsonl)
        Path(db).unlink(missing_ok=True)  # rebuild from scratch so the store matches the jsonl exactly
        store = EvidenceStore(db, time_mode="relative")
        store.add_scenarios(scenarios)
        store.close()
    # Week-1 final run: seeded 60-scenario subset of the real TEST split (never dev). Flagged in the manifest.
    week1_ids, week1_info = week1_real_subset(manifest, protocol)
    manifest["week1"] = manifest["scenario_id"].isin(week1_ids)
    info["week1_subset"] = week1_info
    manifest.to_csv(s.manifest_path, index=False)

    # The headline audit uses the relative frame. The absolute-time audit (the Part 2 setting) is kept for the
    # before/after comparison: the calendar-date shortcut should disappear.
    audit = run_audit(raw, anon, manifest)
    audit_abs = run_audit(raw_abs, anonymise_all(raw_abs), manifest)
    s.results_dir.mkdir(exist_ok=True)
    (s.results_dir / "shortcut_audit.json").write_text(json.dumps(audit, indent=2))
    (s.results_dir / "shortcut_audit_absolute_time.json").write_text(json.dumps(audit_abs, indent=2))
    md = format_markdown(audit)
    (s.results_dir / "shortcut_audit.md").write_text(md)

    doc = {
        "parameters": protocol.to_dict(),
        "outcome": info,
        "inputs": [[c.name, c.stat().st_size] for c in csvs],
    }
    s.protocol_path.write_text(json.dumps(doc, indent=2, default=str))

    print(json.dumps(info, indent=2, default=str))
    print("\n" + md)


if __name__ == "__main__":
    main()
