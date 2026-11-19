"""Metrics over a list of per-case rows (definitions in docs/EVAL_PLAN.md section 2).

A row is a plain dict, one per case: {scenario_id, set, truth ("ALERT"|"BENIGN"), verdict ("ALERT"|"BENIGN"|"ABSTAIN"), group, template,
differs_in, claims_made, unsupported, calls, in_tokens, out_tokens, cost_usd, cost_usd_total, requests, needed}. Rules and LLM systems
produce the same rows, so one function summarises both. ABSTAIN is never correct and never an alarm.
"""
from __future__ import annotations

from typing import Any, Iterable

import numpy as np

N_BOOT = 1000
SEED = 42


def bootstrap_ci(correct: list[int], groups: list[str] | None = None, n_boot: int = N_BOOT, seed: int = SEED) -> tuple[float, float]:
    """95% percentile bootstrap interval of the mean of `correct`, resampling whole GROUPS (a twin pair is one group)."""
    if not correct:
        return (float("nan"), float("nan"))
    groups = groups or [str(i) for i in range(len(correct))]
    uniq = sorted(set(groups))
    pos = {g: i for i, g in enumerate(uniq)}
    s, c = np.zeros(len(uniq)), np.zeros(len(uniq))
    for v, g in zip(correct, groups):
        s[pos[g]] += v
        c[pos[g]] += 1
    draws = np.random.default_rng(seed).integers(0, len(uniq), size=(n_boot, len(uniq)))
    acc = s[draws].sum(1) / c[draws].sum(1)
    return float(np.percentile(acc, 2.5)), float(np.percentile(acc, 97.5))


def _ratio(num: float, den: float) -> float | None:
    return round(num / den, 4) if den else None


def summarise(rows: list[dict[str, Any]], with_ci: bool = True) -> dict[str, Any]:
    n = len(rows)
    if n == 0:
        return {"n": 0}
    correct = [int(r["verdict"] == r["truth"]) for r in rows]
    answered = [r for r in rows if r["verdict"] != "ABSTAIN"]
    tp = sum(r["verdict"] == "ALERT" and r["truth"] == "ALERT" for r in rows)
    fp = sum(r["verdict"] == "ALERT" and r["truth"] == "BENIGN" for r in rows)
    pos = sum(r["truth"] == "ALERT" for r in rows)
    neg = n - pos
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, pos)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else (0.0 if (precision is not None and recall is not None) else None)
    claims, bad = sum(r.get("claims_made", 0) for r in rows), sum(r.get("unsupported", 0) for r in rows)
    out: dict[str, Any] = {
        "n": n,
        "accuracy": round(sum(correct) / n, 4),
        "accuracy_answered": _ratio(sum(r["verdict"] == r["truth"] for r in answered), len(answered)),
        "coverage": round(len(answered) / n, 4),
        "abstain_rate": round(1 - len(answered) / n, 4),
        "precision": precision, "recall": recall, "f1": f1, "fpr": _ratio(fp, neg),
        "attacks": pos, "benign_cases": neg,
        "false_benign_rate": _ratio(sum(r["verdict"] == "BENIGN" and r["truth"] == "ALERT" for r in rows), pos),  # BENIGN said on an attack / attacks
        "false_alert_rate": _ratio(fp, neg),  # ALERT said on a benign case / benign cases (same as fpr)
        "claims_made": claims, "unsupported_claims": bad,
        "unsupported_claim_rate": _ratio(bad, claims),
        "unsupported_case_rate": _ratio(sum(r.get("unsupported", 0) > 0 for r in rows), n),
        "mean_calls": round(sum(r.get("calls", 0) for r in rows) / n, 3),
        "mean_in_tokens": round(sum(r.get("in_tokens", 0) for r in rows) / n, 1),
        "mean_out_tokens": round(sum(r.get("out_tokens", 0) for r in rows) / n, 1),
        "mean_cost_usd": round(sum(r.get("cost_usd", 0.0) for r in rows) / n, 6),
        "mean_cost_usd_total": round(sum(r.get("cost_usd_total", 0.0) for r in rows) / n, 6),
    }
    if with_ci:
        lo, hi = bootstrap_ci(correct, [r.get("group") or r["scenario_id"] for r in rows])
        out["ci_low"], out["ci_high"] = round(lo, 4), round(hi, 4)
    req = request_summary(rows)
    if req:
        out["request_correctness"] = req
    return out


def request_summary(rows: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Aggregate request correctness over the cases where something was needed. None when no row can request or none needed it."""
    rows = [r for r in rows if r.get("can_request")]
    needed = [r for r in rows if r.get("needed")]
    if not needed:
        return None
    want = lambda r: {(x["kind"], x["name"]) for x in r["needed"]}  # noqa: E731
    got = lambda r: {(x["kind"], x["name"]) for x in r.get("requests", [])}  # noqa: E731
    hit = sum(len(want(r) & got(r)) for r in needed)
    asked = sum(len(got(r)) for r in needed)
    return {
        "cases_needing_a_request": len(needed),
        "recall": round(hit / sum(len(want(r)) for r in needed), 4),
        "precision": _ratio(hit, asked),
        "mean_requests": round(asked / len(needed), 3),
    }


def breakdown(rows: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    """Accuracy per value of `key` (for example differs_in or template), with n and a bootstrap interval (resampling by pair)."""
    out = []
    for value in sorted({r[key] for r in rows if r.get(key)}):
        sub = [r for r in rows if r.get(key) == value]
        correct = [int(r["verdict"] == r["truth"]) for r in sub]
        lo, hi = bootstrap_ci(correct, [r.get("group") or r["scenario_id"] for r in sub])
        out.append({key: value, "n": len(sub), "accuracy": round(sum(correct) / len(sub), 4), "ci_low": round(lo, 4), "ci_high": round(hi, 4),
                    "abstain_rate": round(sum(r["verdict"] == "ABSTAIN" for r in sub) / len(sub), 4)})
    return out


def row_from_case_result(res: Any) -> dict[str, Any]:
    """Turn a CaseResult into the row shape above (includes what the case needed, for request correctness)."""
    gt, c = res.ground_truth, res.condition
    corrupted_fields = {x["field"] for x in gt.corrupted_cells}
    needed = [{"kind": "field", "name": f} for f in gt.decisive_event_fields if f in corrupted_fields]
    if c.context_withheld:
        needed += [{"kind": "context", "name": k} for k in gt.decisive_context_keys]
    return {
        "scenario_id": res.scenario_id, "set": "synthetic" if res.scenario_id.startswith("syn-") else "real",
        "truth": gt.expected_decision, "verdict": res.final.verdict, "group": gt.twin_id or res.scenario_id,
        "template": gt.template, "differs_in": gt.differs_in,
        "claims_made": res.final.claims_made, "unsupported": len(res.final.unsupported_claims),
        "calls": res.usage.calls, "in_tokens": res.usage.in_tokens, "out_tokens": res.usage.out_tokens,
        "cost_usd": res.usage.cost_usd, "cost_usd_total": res.usage.cost_usd_total,
        "requests": [{"kind": r.kind, "name": r.name} for r in res.final.requested_evidence],
        "needed": needed, "can_request": res.system in ("evicf", "evicf_nocf"),
    }
