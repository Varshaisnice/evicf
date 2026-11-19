"""Step 3 preview: print the design table and a few twin pairs exactly as an agent would see them.

  python scripts/preview_synthetic.py

Builds the synthetic set IN MEMORY only (nothing is saved) and writes the full renders to
results/synth_design_preview.txt. The saved set is produced later by scripts/build_synthetic.py.
"""
from __future__ import annotations

import difflib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.data.loader import load_all_flows, make_windows
from evicf.data.synth import FACTORS, TEMPLATE_ORDER, TEMPLATES, build_synthetic, render_view

SHOW = (("authorized_scan", "authorization_window"), ("scheduled_backup", "role_mismatch"), ("config_polling_jump_host", "authorization_missing"))


def main() -> None:
    flows, _ = load_all_flows(sorted(Path("data/raw").glob("*.csv")), cache_path="data/processed/flows.pkl")
    wins = make_windows(flows, 8)
    used = set(pd.read_csv("data/processed/manifest.csv")["window_id"])  # real headline windows are not reused
    scenarios, manifest, info = build_synthetic(flows, wins, used)

    print("TEMPLATES x FACTORS  (5 pairs per cell; x = used, - = not used for that template)\n")
    short = {"authorization_missing": "missing", "authorization_other_host": "other host", "authorization_window": "wrong window",
             "authorization_scope": "wrong scope", "role_mismatch": "role mismatch"}
    print(f"{'template (benign twin / alert twin)':64s}" + "".join(f"{short[f]:>14s}" for f in FACTORS) + "   key")
    for t in TEMPLATE_ORDER:
        s = TEMPLATES[t]
        name = f"{s.name} / {s.malicious_kind}"
        print(f"{name:64s}" + "".join(f"{('x' if f in s.factors else '-'):>14s}" for f in FACTORS) + f"   {s.auth_key}")
    print("\nusable real windows per template:", info["pool_sizes"])
    print("pairs:", info["counts"]["pairs"], "| split by pair:", info["counts"]["by_split"])

    by_cell = {}
    for sc in scenarios:
        by_cell.setdefault((sc.template, sc.differs_in), {})[sc.expected_decision] = sc
    full = []
    for cell in SHOW:
        pair = by_cell[cell]
        ben, alert = pair["BENIGN"], pair["ALERT"]
        # find the first pair of that cell (twin ids are unique per pair)
        first = next(tw for tw in sorted({s.twin_id for s in scenarios if (s.template, s.differs_in) == cell}))
        ben = next(s for s in scenarios if s.twin_id == first and s.expected_decision == "BENIGN")
        alert = next(s for s in scenarios if s.twin_id == first and s.expected_decision == "ALERT")
        head = f"\n{'=' * 100}\nPAIR {first}: template={cell[0]}, differs_in={cell[1]}  (this header is NOT shown to agents)\n{'=' * 100}"
        full.append(head)
        for cond in ("raw", "anon"):
            for tag, s in (("BENIGN twin", ben), ("ALERT twin", alert)):
                full.append(f"\n--- {tag} | condition={cond} | expected={s.expected_decision} (not shown to agents) ---\n" + render_view(s, cond))
        print(head)
        print(f"\n--- BENIGN twin | condition=raw | expected=BENIGN (not shown to agents) ---\n" + render_view(ben, "raw"))
        print("\n--- same twin, condition=anon (only the event table differs) ---")
        print(render_view(ben, "anon").split("EVENTS")[1].join(["EVENTS", ""]) if False else "EVENTS" + render_view(ben, "anon").split("EVENTS", 1)[1])
        print("\n--- ALERT twin: what differs from the BENIGN twin (raw view, diff) ---")
        for line in difflib.unified_diff(render_view(ben, "raw").splitlines(), render_view(alert, "raw").splitlines(), lineterm="", n=1):
            if not line.startswith(("---", "+++")):
                print(line)
    Path("results").mkdir(exist_ok=True)
    Path("results/synth_design_preview.txt").write_text("\n".join(full), encoding="utf-8")
    print("\nfull renders (both twins, raw and anon) written to results/synth_design_preview.txt")


if __name__ == "__main__":
    main()
