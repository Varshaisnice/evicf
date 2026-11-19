"""Mechanical model selection. The rule lives in configs/model_selection_rule.json and was written BEFORE any bake-off call (DECISIONS D24).

Nothing here decides anything by judgement: `choose` applies the frozen numbers to the measured summaries and returns the chosen model (or
None, in which case the owner is told and nothing is changed).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .config import ROOT, Settings

RULE_PATH = ROOT / "configs" / "model_selection_rule.json"


def load_rule(path: Path = RULE_PATH) -> tuple[dict[str, Any], str]:
    text = Path(path).read_text(encoding="utf-8")
    return json.loads(text), hashlib.sha256(text.encode("utf-8")).hexdigest()


def project_matrix(rule: dict, model: str, evicf_calls_per_case: float, tokens_per_call: float, median_latency_s: float, workers: int | None = None) -> dict:
    """Projected wall-clock and call count of the week-1 matrix for `model`, given the limits stored for it (85% / 90% fractions)."""
    s = Settings(model=model)
    a = rule["matrix_projection_assumptions"]
    workers = workers or a["workers"]
    cases = a["scenarios"] * a["levels"]
    calls = cases * (evicf_calls_per_case + a["baseline_single_calls_per_case"] + a["baseline_conf_calls_per_case"])
    tokens = calls * tokens_per_call
    minutes = {
        "requests_per_minute_limit": calls / s.rpm_cap(model),
        "tokens_per_minute_limit": tokens / s.tpm_cap(model),
        "latency_with_workers": calls * median_latency_s / 60.0 / workers,
    }
    binding = max(minutes, key=minutes.get)
    return {
        "cases": cases, "calls": round(calls), "tokens": round(tokens), "hours": round(minutes[binding] / 60.0, 2), "binding_limit": binding,
        "minutes_by_constraint": {k: round(v, 1) for k, v in minutes.items()},
        "daily_allowance_calls": s.daily_cap(model), "days_of_allowance_needed": round(calls / s.daily_cap(model), 2),
    }


def evaluate(rule: dict, model: str, m: dict) -> dict:
    """Criteria 1-3 for one model. `m` holds: available, json_validity, median_latency_s, evicf_calls_per_case, tokens_per_call."""
    c = rule["criteria"]
    if not m.get("available"):
        return {"model": model, "qualifies": False, "failed": ["model unavailable: " + str(m.get("error", ""))[:120]], "projection": None}
    proj = project_matrix(rule, model, m["evicf_calls_per_case"], m["tokens_per_call"], m["median_latency_s"])
    fit = rule["criteria"]["3_fits_without_billing"]
    limit_hours = 10.0
    max_days = 2
    failed = []
    if m["json_validity"] < 0.90:
        failed.append(f"JSON validity {m['json_validity']:.0%} < 90%")
    if m["median_latency_s"] > 20:
        failed.append(f"median latency {m['median_latency_s']:.1f} s > 20 s")
    if proj["hours"] > limit_hours:
        failed.append(f"matrix needs {proj['hours']} h (> {limit_hours} h; binding: {proj['binding_limit']})")
    if proj["days_of_allowance_needed"] > max_days:
        failed.append(f"matrix needs {proj['days_of_allowance_needed']} days of daily allowance (> {max_days})")
    return {"model": model, "qualifies": not failed, "failed": failed, "projection": proj, "rule_text_3": fit}


def choose(rule: dict, summaries: dict[str, dict]) -> dict:
    evals = {m: evaluate(rule, m, s) for m, s in summaries.items()}
    qualified = [m for m, e in evals.items() if e["qualifies"]]
    if not qualified:
        return {"chosen": None, "evaluations": evals, "reason": "no model meets criteria 1-3: stop and tell the owner (criterion 5)"}
    order = rule["larger_first_for_ties"]
    best_acc = max(summaries[m]["evicf_accuracy"] for m in qualified)
    tied = [m for m in qualified if summaries[m]["evicf_accuracy"] == best_acc]
    chosen = sorted(tied, key=order.index)[0]
    why = f"best EviCF accuracy on the bake-off cases ({best_acc:.0%})" + (f"; tie between {tied} broken toward the larger model" if len(tied) > 1 else "")
    return {"chosen": chosen, "evaluations": evals, "reason": why}
