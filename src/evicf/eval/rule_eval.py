"""Evaluate every rule baseline on every condition, on the real and the synthetic TEST splits and on the week-1 subsets.

For each (set, IP view, corruption level, context withheld) the agent's view is built exactly as `run_case` builds it (same corruption
seed, same withholding), then all rules are applied to it. Rules cost nothing, so the whole grid is run; the LLM systems are run
only on the week-1 subsets (docs/EVAL_PLAN.md). Output rows have the same shape as the LLM rows in site_data.json.
"""
from __future__ import annotations

from typing import Any

import pandas as pd

from ..agents.data_access import CaseData, build_case
from .baselines import FittedRules, apply_all
from .metrics import breakdown, summarise

LEVELS = (0.0, 0.3, 0.5)


def _row(setup, name: str, res, withheld: bool) -> dict[str, Any]:
    gt = setup.ground_truth()
    corrupted = {c["field"] for c in gt.corrupted_cells}
    needed = [{"kind": "field", "name": f} for f in gt.decisive_event_fields if f in corrupted]
    if withheld:  # the decisive context key was hidden, so asking for it is needed
        needed += [{"kind": "context", "name": k} for k in gt.decisive_context_keys]
    return {
        "scenario_id": setup.full.scenario_id, "truth": gt.expected_decision, "verdict": res.verdict,
        "group": gt.twin_id or setup.full.scenario_id, "template": gt.template, "differs_in": gt.differs_in,
        "claims_made": 0, "unsupported": 0, "calls": 0, "requests": res.requests, "needed": needed,
        "can_request": name in ("j5_abstain", "j5_abstain_strict"),
    }


def evaluate_rules(
    data: CaseData, real_manifest: pd.DataFrame, synth_manifest: pd.DataFrame, levels: tuple[float, ...] = LEVELS, seed: int = 42
) -> dict[str, list[dict[str, Any]]]:
    metrics: list[dict[str, Any]] = []
    per_factor: list[dict[str, Any]] = []
    per_template: list[dict[str, Any]] = []
    sets = {
        "real": (real_manifest[real_manifest["split"] != "ambiguous"], False),
        "synthetic": (synth_manifest, True),
    }
    for ip in ("raw", "anon"):
        fitted = FittedRules(
            [data.scenario(s, ip) for s in sets["real"][0].loc[sets["real"][0]["split"] == "dev", "scenario_id"]],
            [data.scenario(s, ip) for s in sets["synthetic"][0].loc[sets["synthetic"][0]["split"] == "dev", "scenario_id"]],
        )
        for set_, (man, synthetic) in sets.items():
            test = man[man["split"] == "test"]
            week1 = set(test.loc[test["week1"].astype(bool), "scenario_id"])
            attacker = set(real_manifest.loc[real_manifest["stratum"] == "benign_attacker_ip", "scenario_id"]) if set_ == "real" else set()
            for level in levels:
                for withheld in ([False, True] if synthetic else [False]):
                    rows: dict[str, list[dict]] = {}
                    for sid in test["scenario_id"]:
                        setup = build_case(data, sid, ip, level, withheld, seed)
                        for name, res in apply_all(setup.view, fitted, synthetic).items():
                            rows.setdefault(name, []).append(_row(setup, name, res, withheld))
                    for name, rs in rows.items():
                        subsets = [("test", rs), ("week1", [r for r in rs if r["scenario_id"] in week1])]
                        if set_ == "real":  # reported with AND without the 10 benign windows from the attacker's address
                            subsets.append(("week1_no_attacker_stratum", [r for r in rs if r["scenario_id"] in week1 and r["scenario_id"] not in attacker]))
                        for subset, sub in subsets:
                            cond = {"system": f"rule:{name}", "kind": "rule", "source": "measured", "set": set_, "subset": subset,
                                    "ip_mode": ip, "corruption": level, "context_withheld": withheld}
                            metrics.append({**cond, **summarise(sub)})
                            if synthetic and ip == "anon":
                                per_factor += [{**cond, **b} for b in breakdown(sub, "differs_in")]
                                per_template += [{**cond, **b} for b in breakdown(sub, "template")]
    return {"rules": metrics, "per_factor": per_factor, "per_template": per_template}
