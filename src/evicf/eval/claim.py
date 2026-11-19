"""The headline claim, tested as a claim (docs/EVAL_PLAN.md): does EviCF degrade MORE GRACEFULLY than the single-prompt baseline as logs degrade, with FEWER unsupported claims
at COMPARABLE recall?

Everything is computed from saved CaseResults (rows from `metrics.row_from_case_result`), per slice (real, synthetic, synthetic with the record withheld):

  drop(system)  = accuracy at corruption 0 - accuracy at corruption 0.5 (smaller = more graceful), on the scenarios present at BOTH levels for that system
  gap           = drop(single-prompt) - drop(EviCF): positive means EviCF degrades less. A paired percentile bootstrap (1,000 resamples, seed 42, resampling WHOLE PAIRS for
                  synthetic cases and single scenarios for real ones) gives a 95% interval for the gap.
  claims        = unsupported-claim rate per claim (verifier-flagged / claims made), pooled over the levels, EviCF vs the baseline
  recall        = attack recall at each level; "comparable" means EviCF's recall is not lower than the baseline's by more than 0.05 at any level

Verdict rule (fixed here, before the final numbers exist):
  YES      gap > 0 with an interval that excludes 0, AND EviCF's unsupported-claim rate is lower, AND recall is comparable at every level
  NO       gap < 0 with an interval that excludes 0, OR (gap >= 0 but EviCF's unsupported-claim rate is not lower AND its recall is not comparable)
  UNCLEAR  everything else (including any slice that is incomplete or too small)
Accuracy counts ABSTAIN as wrong, so a system that abstains more is not rewarded; the abstain rate is reported next to the drop.
"""
from __future__ import annotations

import random
from collections import defaultdict
from typing import Any

N_BOOT = 1000
SEED = 42
LEVELS = (0.0, 0.3, 0.5)


def _acc(rows: list[dict]) -> float:
    return sum(r["verdict"] == r["truth"] for r in rows) / len(rows) if rows else float("nan")


def _recall(rows: list[dict]) -> float | None:
    att = [r for r in rows if r["truth"] == "ALERT"]
    return sum(r["verdict"] == "ALERT" for r in att) / len(att) if att else None


def _unsup(rows: list[dict]) -> tuple[int, int]:
    return sum(r.get("unsupported", 0) for r in rows), sum(r.get("claims_made", 0) for r in rows)


def paired_gap(base: dict[float, dict[str, dict]], ours: dict[float, dict[str, dict]], groups: dict[str, str], lo: float = 0.0, hi: float = 0.5,
               n_boot: int = N_BOOT, seed: int = SEED) -> dict[str, Any]:
    """base/ours: level -> scenario_id -> row. Uses only scenarios that have a row at BOTH levels in BOTH systems."""
    ids = sorted(set(base.get(lo, {})) & set(base.get(hi, {})) & set(ours.get(lo, {})) & set(ours.get(hi, {})))
    if not ids:
        return {"n": 0}

    def drops(sel: list[str]) -> tuple[float, float]:
        bd = _acc([base[lo][i] for i in sel]) - _acc([base[hi][i] for i in sel])
        od = _acc([ours[lo][i] for i in sel]) - _acc([ours[hi][i] for i in sel])
        return bd, od

    bd, od = drops(ids)
    by_group: dict[str, list[str]] = defaultdict(list)
    for i in ids:
        by_group[groups.get(i, i)].append(i)
    keys = sorted(by_group)
    rng = random.Random(seed)
    gaps = []
    for _ in range(n_boot):
        sel = [i for k in (rng.choice(keys) for _ in keys) for i in by_group[k]]
        b, o = drops(sel)
        gaps.append(b - o)
    gaps.sort()
    return {"n": len(ids), "groups": len(keys), "baseline_drop": round(bd, 4), "evicf_drop": round(od, 4), "gap": round(bd - od, 4),
            "ci_low": round(gaps[int(0.025 * (n_boot - 1))], 4), "ci_high": round(gaps[int(0.975 * (n_boot - 1))], 4)}


def verdict_for(slice_: dict[str, Any]) -> str:
    g = slice_.get("gap_vs_single", {})
    if not g or g.get("n", 0) == 0 or slice_.get("incomplete"):
        return "UNCLEAR"
    ev, bs = slice_["claims"]["evicf"], slice_["claims"]["baseline_single"]
    ev_rate = ev[0] / ev[1] if ev[1] else 0.0
    bs_rate = bs[0] / bs[1] if bs[1] else 0.0
    comparable = all((slice_["recall"]["evicf"].get(str(lv)) is None or slice_["recall"]["baseline_single"].get(str(lv)) is None
                      or slice_["recall"]["evicf"][str(lv)] >= slice_["recall"]["baseline_single"][str(lv)] - 0.05) for lv in LEVELS)
    fewer = ev_rate < bs_rate
    if g["gap"] > 0 and g["ci_low"] > 0 and fewer and comparable:
        return "YES"
    if (g["gap"] < 0 and g["ci_high"] < 0) or (g["gap"] >= 0 and not fewer and not comparable):
        return "NO"
    return "UNCLEAR"


def claim_test(rows: list[dict], expected_per_cell: dict[str, int] | None = None) -> dict[str, Any]:
    """rows: row_from_case_result(...) dicts plus system, corr (level), withheld, ip_mode. Slices: real, synthetic (full context), synthetic_withheld.
    expected_per_cell: slice -> number of scenarios planned per (system, level); a slice with fewer done is marked incomplete."""
    out: dict[str, Any] = {}
    slices = {"real": lambda r: r["set"] == "real" and not r["withheld"], "synthetic": lambda r: r["set"] == "synthetic" and not r["withheld"],
              "synthetic_withheld": lambda r: r["set"] == "synthetic" and r["withheld"]}
    systems = ("evicf", "baseline_single", "baseline_conf")
    for name, pick in slices.items():
        sel = [r for r in rows if pick(r) and r["ip_mode"] == "anon" and r["system"] in systems]
        by: dict[str, dict[float, dict[str, dict]]] = {s: defaultdict(dict) for s in systems}
        for r in sel:
            by[r["system"]][r["corr"]][r["scenario_id"]] = r
        groups = {r["scenario_id"]: r.get("group") or r["scenario_id"] for r in sel}
        n = {s: {str(lv): len(by[s].get(lv, {})) for lv in LEVELS} for s in systems}
        incomplete = bool(expected_per_cell) and any(n[s][str(lv)] < expected_per_cell[name] for s in ("evicf", "baseline_single") for lv in LEVELS)
        entry: dict[str, Any] = {"incomplete": incomplete, "n": n, "accuracy": {}, "abstain_rate": {}, "recall": {}, "claims": {}}
        for s in systems:
            cells = {lv: list(by[s].get(lv, {}).values()) for lv in LEVELS}
            entry["accuracy"][s] = {str(lv): (round(_acc(c), 4) if c else None) for lv, c in cells.items()}
            entry["abstain_rate"][s] = {str(lv): (round(sum(r["verdict"] == "ABSTAIN" for r in c) / len(c), 4) if c else None) for lv, c in cells.items()}
            entry["recall"][s] = {str(lv): (round(_recall(c), 4) if c and _recall(c) is not None else None) for lv, c in cells.items()}
            entry["claims"][s] = list(_unsup([r for c in cells.values() for r in c]))
        entry["gap_vs_single"] = paired_gap(by["baseline_single"], by["evicf"], groups)
        entry["gap_vs_conf"] = paired_gap(by["baseline_conf"], by["evicf"], groups)
        entry["verdict"] = verdict_for(entry)
        out[name] = entry
    return out
