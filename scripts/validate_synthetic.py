"""Part 3, Step 5: validate the SAVED synthetic set and print 6 random scenarios exactly as agents would see them.

  python scripts/validate_synthetic.py

Runs every check in evicf.data.synth_validate on the saved raw + anonymised files and stores, confirms the saved
files match the hash recorded in configs/protocol_synth.json, and writes results/synth_samples.txt (the 6 scenarios are
drawn at random with a fixed seed, never hand-picked; the conditions are assigned in a fixed order).
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.config import Settings
from evicf.data.loader import load_scenarios
from evicf.data.store import EvidenceStore
from evicf.data.synth import render_view
from evicf.data.synth_validate import validate_synthetic

CONDITIONS = ("raw", "anon", "raw", "anon", "raw+withheld", "anon+withheld")


def main() -> None:
    s = Settings()
    raw, anon = load_scenarios(s.synth_raw_path), load_scenarios(s.synth_anon_path)
    manifest = pd.read_csv(s.manifest_synth_path)
    raw_store = EvidenceStore(s.store_synth_raw_path, time_mode="relative")
    anon_store = EvidenceStore(s.store_synth_anon_path, time_mode="relative")

    problems = validate_synthetic(raw, anon, manifest, raw_store, anon_store)
    print(f"{len(raw)} scenarios ({len(raw) // 2} twin pairs) checked in raw and anonymised form, plus both stores\n")
    for name, found in problems.items():
        print(f"  [{'PASS' if not found else 'FAIL'}] {name:18s} {len(found)} violation(s)")
        for line in found[:5]:
            print(f"        {line}")

    recorded = json.loads(s.protocol_synth_path.read_text())["outcome"]["scenarios_sha256"]
    actual = hashlib.sha256(json.dumps([sc.to_dict() for sc in raw], sort_keys=True).encode()).hexdigest()
    print(f"\n  [{'PASS' if recorded == actual else 'FAIL'}] saved files match the recorded hash ({actual[:16]}...)")

    rng = random.Random("42:samples")
    picks = rng.sample(range(len(raw)), 6)
    chunks = []
    for i, cond in zip(picks, CONDITIONS):
        base, withhold = cond.split("+")[0], cond.endswith("withheld")
        sc = (anon if base == "anon" else raw)[i]
        gt = manifest.set_index("scenario_id").loc[sc.scenario_id]
        chunks.append(
            f"{'=' * 100}\nCONDITION {cond}   (hidden: template={gt['template']}, differs_in={gt['differs_in']}, "
            f"expected={gt['expected_decision']}, decisive={gt['decisive_context_keys']}, split={gt['split']})\n{'=' * 100}\n"
            + render_view(sc, base, withhold=withhold)
        )
        print(f"  sample: {sc.scenario_id:9s} {cond:14s} template={gt['template']:26s} factor={gt['differs_in']:26s} expected={gt['expected_decision']}")
    (s.results_dir / "synth_samples.txt").write_text("\n\n".join(chunks), encoding="utf-8")
    print(f"\nwrote {s.results_dir / 'synth_samples.txt'}")
    raw_store.close()
    anon_store.close()
    if any(problems.values()) or recorded != actual:
        sys.exit(1)


if __name__ == "__main__":
    main()
