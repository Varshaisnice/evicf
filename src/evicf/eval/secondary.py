"""POST-HOC / EXPLORATORY secondary analyses, defined after the main results (DECISIONS D41). No model calls; they read only the saved final results
(results/final/cases, anonymised IPs) and change nothing frozen. They are NEVER used to change the headline verdict (UNCLEAR) or the frozen design.

  A1 selective_prediction : coverage, accuracy on answered cases, risk-coverage points, and the unchanged main metric (accuracy with abstentions counted wrong).
  A2 abstention_audit     : for synthetic cases, was abstaining justified (decisive context withheld, or a decisive event field corrupted)? Plus the top reasons for abstaining.
  A3 gate_sensitivity     : the frozen Decision Gate (agents/gate.py) replayed offline over the SAVED final-round Analyst / Counterfactual / Verifier outputs with one rule
                            switched off at a time. DIAGNOSTIC: test-set peeking by design; do not cite as performance. The replay is first checked against the saved verdicts.
Intervals: percentile bootstrap, 1,000 resamples, seed 42, resampling whole twin pairs (synthetic) or single scenarios (real).
"""
from __future__ import annotations

import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable, Optional

from ..agents import gate as gate_mod
from ..agents.models import AnalystOutput, CounterfactualOutput
from ..agents.verifier import VerifierReport
from ..llm.client import _loads_lenient
from .metrics import bootstrap_ci

LABEL = "post-hoc / exploratory, defined after the main results"
GATE_LABEL = "diagnostic; test-set peeking by design; do not cite as performance"
SLICES = (("real_all", "real", False), ("real_no_stratum", "real", False), ("synthetic_full", "synthetic", False), ("synthetic_withheld", "synthetic", True))
LEVELS = (0.0, 0.3, 0.5)
SYSTEMS = ("baseline_single", "baseline_conf", "evicf", "evicf_nocf")
CONF_THRESHOLDS = (0.0, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 1.0)
RULES = ("R1", "R2", "R3", "R4", "R5")


# ------------------------------------------------------------------------------------------------------------------ loading
def load_rows(cases_dir: Path, attacker_ids: set[str]) -> list[dict[str, Any]]:
    """One row per anonymised-IP final-run result (EviCF, ablation and baselines)."""
    rows = []
    for f in sorted(cases_dir.glob("*.json")):
        if f.name == "progress.json":
            continue
        d = json.loads(f.read_text(encoding="utf-8"))
        cond = d["condition"]
        if cond["ip_mode"] != "anon":
            continue
        gt, fin = d["ground_truth"], d["final"]
        set_ = "synthetic" if d["scenario_id"].startswith("syn-") else "real"
        corrupted = {c["field"] for c in gt.get("corrupted_cells", [])}
        decisive_fields = set(gt.get("decisive_event_fields") or [])
        rows.append({
            "scenario_id": d["scenario_id"], "system": d["system"], "set": set_, "corruption": round(cond["corruption_level"], 2), "withheld": bool(cond["context_withheld"]),
            "truth": gt["expected_decision"], "verdict": fin["verdict"], "group": gt.get("twin_id") or d["scenario_id"], "attacker_stratum": d["scenario_id"] in attacker_ids,
            "confidence": fin.get("confidence"), "analyst_verdict": fin.get("analyst_verdict"), "gate_reasons": fin.get("gate_reasons") or [],
            "decisive_context_withheld": bool(cond["context_withheld"]) and bool(gt.get("decisive_context_keys")),
            "decisive_field_corrupted": bool(decisive_fields & corrupted), "differs_in": gt.get("differs_in"), "trace": d.get("trace") or []})
    return rows


def slice_rows(rows: list[dict], system: str, key: str, level: float) -> list[dict]:
    _, set_, wh = next(s for s in SLICES if s[0] == key)
    out = [r for r in rows if r["system"] == system and r["set"] == set_ and r["withheld"] == wh and r["corruption"] == level]
    return [r for r in out if not r["attacker_stratum"]] if key == "real_no_stratum" else out


# ------------------------------------------------------------------------------------------------------------------ statistics
def boot(rows: list[dict], stat: Callable[[list[dict]], Optional[float]], n_boot: int = 1000, seed: int = 42) -> tuple[Optional[float], Optional[float]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        groups[r["group"]].append(r)
    keys = sorted(groups)
    if not keys:
        return None, None
    rng = random.Random(seed)
    vals = []
    for _ in range(n_boot):
        v = stat([r for k in (rng.choice(keys) for _ in keys) for r in groups[k]])
        if v is not None:
            vals.append(v)
    if not vals:
        return None, None
    vals.sort()
    return round(vals[int(0.025 * (len(vals) - 1))], 4), round(vals[int(round(0.975 * (len(vals) - 1)))], 4)


def _cov(rs: list[dict], decide: Callable[[dict], str] = lambda r: r["verdict"]) -> Optional[float]:
    return sum(decide(r) != "ABSTAIN" for r in rs) / len(rs) if rs else None


def _acc_answered(rs: list[dict], decide: Callable[[dict], str] = lambda r: r["verdict"]) -> Optional[float]:
    a = [r for r in rs if decide(r) != "ABSTAIN"]
    return sum(decide(r) == r["truth"] for r in a) / len(a) if a else None


def _acc_all(rs: list[dict], decide: Callable[[dict], str] = lambda r: r["verdict"]) -> Optional[float]:
    return sum(decide(r) == r["truth"] for r in rs) / len(rs) if rs else None


def _stat(name: str, rs: list[dict], fn: Callable[[list[dict]], Optional[float]]) -> dict[str, Any]:
    lo, hi = boot(rs, fn)
    v = fn(rs)
    return {"name": name, "value": None if v is None else round(v, 4), "ci_low": lo, "ci_high": hi}


# ------------------------------------------------------------------------------------------------------------------ A1
def _main_acc(rs: list[dict]) -> dict[str, Any]:
    """The MAIN metric with exactly the interval of sections 3-7 (eval.metrics.bootstrap_ci), so the two sections show identical numbers."""
    correct = [int(r["verdict"] == r["truth"]) for r in rs]
    lo, hi = bootstrap_ci(correct, [r["group"] for r in rs])
    return {"name": "accuracy, abstentions counted wrong (MAIN metric, unchanged)", "value": round(sum(correct) / len(rs), 4), "ci_low": round(lo, 4), "ci_high": round(hi, 4)}


def selective_prediction(rows: list[dict]) -> dict[str, Any]:
    cells = []
    for key, set_, wh in SLICES:
        for sy in SYSTEMS:
            for lv in LEVELS:
                rs = slice_rows(rows, sy, key, lv)
                if not rs:
                    continue
                answered = [r for r in rs if r["verdict"] != "ABSTAIN"]
                cell = {"slice": key, "system": sy, "corruption": lv, "n": len(rs), "n_answered": len(answered),
                        "coverage": _stat("coverage (share answered)", rs, _cov),
                        "accuracy_answered": _stat("accuracy on answered cases", rs, _acc_answered),
                        "accuracy_main": _main_acc(rs),
                        "risk_on_answered": None if not answered else round(1 - _acc_answered(rs), 4)}
                if sy == "baseline_conf":  # the only system with a continuous score: a real risk-coverage curve (threshold sweep, exploratory)
                    pts = []
                    for t in CONF_THRESHOLDS:
                        dec = lambda r, t=t: r["analyst_verdict"] if (r["confidence"] is not None and r["confidence"] >= t and r["analyst_verdict"] in ("ALERT", "BENIGN")) else "ABSTAIN"  # noqa: E731
                        c = _cov(rs, dec)
                        a = _acc_answered(rs, dec)
                        pts.append({"threshold": t, "coverage": None if c is None else round(c, 4), "accuracy_answered": None if a is None else round(a, 4), "frozen": t == 0.7})
                    cell["risk_coverage_points"] = pts
                cells.append(cell)
    return {"label": LABEL, "note": "Secondary view only: the main metric (accuracy with abstentions counted wrong) is unchanged. A system that answers few cases can have a high accuracy on "
            "answered cases; read it together with coverage. The confidence-only threshold sweep is exploratory (frozen threshold 0.7 marked).", "cells": cells}


# ------------------------------------------------------------------------------------------------------------------ A2
def _final_gaps(trace: list[dict]) -> list[str]:
    """Names of the blocking gaps in the LAST Analyst reply of the trace."""
    last = None
    for ev in trace:
        if ev.get("type") == "call_finished" and ev.get("agent") == "analyst":
            last = ev
    if last is None:
        return []
    try:
        out = AnalystOutput.model_validate(_loads_lenient(last["response"]))
    except Exception:  # noqa: BLE001
        return []
    return sorted({g.name for g in out.gaps if g.blocking})


def _reasons_of(r: dict) -> list[str]:
    if r["system"] in ("evicf", "evicf_nocf"):
        return sorted({x.split(" ")[0] for x in r["gate_reasons"] if x[:1] == "R" and x[1:2].isdigit()})
    if r["system"] == "baseline_conf":
        return ["confidence below the 0.7 threshold" if r["analyst_verdict"] in ("ALERT", "BENIGN") else "the model itself answered ABSTAIN"]
    return ["the model itself answered ABSTAIN"]


def abstention_audit(rows: list[dict]) -> dict[str, Any]:
    just_cells, rate_cells = [], []
    for key, set_, wh in SLICES:
        for sy in SYSTEMS:
            for lv in LEVELS:
                rs = slice_rows(rows, sy, key, lv)
                if not rs:
                    continue
                ab = [r for r in rs if r["verdict"] == "ABSTAIN"]
                att = [r for r in rs if r["truth"] == "ALERT"]
                ben = [r for r in rs if r["truth"] == "BENIGN"]
                rate_cells.append({"slice": key, "system": sy, "corruption": lv, "n": len(rs), "abstentions": len(ab), "abstain_rate": round(len(ab) / len(rs), 4),
                                   "abstain_rate_on_attacks": round(sum(r["verdict"] == "ABSTAIN" for r in att) / len(att), 4) if att else None,
                                   "abstain_rate_on_benign": round(sum(r["verdict"] == "ABSTAIN" for r in ben) / len(ben), 4) if ben else None})
                if set_ == "synthetic":
                    j = [r for r in ab if r["decisive_context_withheld"] or r["decisive_field_corrupted"]]
                    pair_just = [r for r in rs if r["decisive_context_withheld"] or r["decisive_field_corrupted"]]
                    just_cells.append({"slice": key, "system": sy, "corruption": lv, "n": len(rs), "abstentions": len(ab), "justified": len(j), "unjustified": len(ab) - len(j),
                                       "cases_where_abstaining_was_justified": len(pair_just),
                                       "justified_abstentions_taken": len(j),
                                       "justified_share_of_abstentions": round(len(j) / len(ab), 4) if ab else None,
                                       "justified_cases_that_abstained": round(len(j) / len(pair_just), 4) if pair_just else None})
    top = []
    for sy in SYSTEMS:
        for set_ in ("real", "synthetic"):
            ab = [r for r in rows if r["system"] == sy and r["set"] == set_ and r["verdict"] == "ABSTAIN"]
            if not ab:
                continue
            reasons = Counter(x for r in ab for x in _reasons_of(r))
            gaps = Counter(g for r in ab if r["system"] in ("evicf", "evicf_nocf") for g in _final_gaps(r["trace"]))
            top.append({"system": sy, "set": set_, "abstentions": len(ab), "top_reasons": reasons.most_common(5), "top_blocking_gaps": gaps.most_common(5) if gaps else []})
    return {"label": LABEL, "justification_rule": "Synthetic only. Abstaining is JUSTIFIED when the decisive context record is withheld (condition 'withheld') or when a corrupted cell lies in the case's "
            "decisive event field(s) (decisive_event_fields, e.g. the timestamp for the authorization-window pairs). Everything else is UNJUSTIFIED: the information needed was visible. "
            "Only the FINAL verdict is judged: EviCF may abstain in round 1, request the missing record and then answer, which is NOT a final abstention (so a low count of justified final abstentions in the withheld slice is the intended behaviour, not a failure). "
            "For REAL traffic justification is undefined (the ground truth names no decisive field), so only rates are reported.",
            "justification": just_cells, "rates": rate_cells, "top_reasons": top}


# ------------------------------------------------------------------------------------------------------------------ A3
def decide_variant(analyst: AnalystOutput, cf: Optional[CounterfactualOutput], report: VerifierReport, disabled: frozenset[str] = frozenset()) -> tuple[str, list[str]]:
    """A line-for-line copy of agents.gate.decide (GATE_VERSION 2) with the rules in `disabled` switched off. Returns (verdict, rules that fired).
    With nothing disabled it must give the saved verdict: replay_check() verifies that on every saved case."""
    cand = analyst.verdict
    fired: list[str] = []
    if cf is not None and any(p.verdict != cand for p in cf.perturbations) and "R1" not in disabled:
        fired.append("R1")
    if not report.ok and "R2" not in disabled:
        fired.append("R2")
    blocking = [g for g in analyst.gaps if g.blocking]
    if (cand == "ABSTAIN" or blocking) and "R3" not in disabled:
        fired.append("R3")
    supported = gate_mod.GATE_VERSION >= 2 and report.ok and bool(analyst.citations) and not blocking
    if cf is not None and cand != "ABSTAIN":
        plausible = [c for c in cf.counterfactuals if c.plausible and c.verdict != cand]
        if plausible and not supported and "R4" not in disabled:
            fired.append("R4")
    if cand in ("ALERT", "BENIGN") and not analyst.citations and "R5" not in disabled:
        fired.append("R5")
    return ("ABSTAIN" if fired else cand), fired


def final_round_inputs(trace: list[dict]) -> Optional[tuple[AnalystOutput, Optional[CounterfactualOutput], VerifierReport]]:
    analyst = cf = None
    report = None
    for ev in trace:
        t = ev.get("type")
        if t == "call_finished" and ev.get("agent") == "analyst":
            analyst, cf, report = AnalystOutput.model_validate(_loads_lenient(ev["response"])), None, None
        elif t == "call_finished" and ev.get("agent") == "counterfactual" and analyst is not None:
            cf = CounterfactualOutput.model_validate(_loads_lenient(ev["response"]))
        elif t == "verifier_result" and analyst is not None:
            report = VerifierReport(ok=bool(ev["ok"]), claims_checked=int(ev.get("claims_checked", 0) or 0), unsupported_claims=list(ev.get("unsupported_claims") or []),
                                    details=list(ev.get("details") or []))
    if analyst is None or report is None:
        return None
    return analyst, cf, report


def replay_check(rows: list[dict]) -> dict[str, Any]:
    """Does gate.decide / decide_variant(no rule disabled) reproduce the SAVED verdict of every EviCF and ablation case?"""
    n = ok_gate = ok_var = skipped = 0
    bad = []
    for r in rows:
        if r["system"] not in ("evicf", "evicf_nocf"):
            continue
        inp = final_round_inputs(r["trace"])
        if inp is None:
            skipped += 1
            continue
        an, cf, rep = inp
        n += 1
        g = gate_mod.decide(an, cf, rep).verdict
        v = decide_variant(an, cf, rep)[0]
        ok_gate += g == r["verdict"]
        ok_var += v == r["verdict"]
        if g != r["verdict"] or v != r["verdict"]:
            bad.append(r["scenario_id"] + "|" + r["system"] + f"|c{int(r['corruption'] * 100)}")
    return {"cases_replayed": n, "skipped_no_inputs": skipped, "frozen_gate_reproduces_saved_verdict": ok_gate, "variant_reproduces_saved_verdict": ok_var, "mismatches": bad[:20]}


def _verdict_stats(rs: list[dict], verdict: Callable[[dict], str]) -> dict[str, Any]:
    n = len(rs)
    ab = sum(verdict(r) == "ABSTAIN" for r in rs)
    att = [r for r in rs if r["truth"] == "ALERT"]
    ben = [r for r in rs if r["truth"] == "BENIGN"]
    return {"n": n, "abstain": ab, "abstain_rate": round(ab / n, 4) if n else None,
            "accuracy_main": round(sum(verdict(r) == r["truth"] for r in rs) / n, 4) if n else None,
            "accuracy_answered": None if n == ab else round(sum(verdict(r) == r["truth"] for r in rs if verdict(r) != "ABSTAIN") / (n - ab), 4),
            "attack_recall": round(sum(verdict(r) == "ALERT" for r in att) / len(att), 4) if att else None,
            "false_benign": sum(verdict(r) == "BENIGN" for r in att), "false_alert": sum(verdict(r) == "ALERT" for r in ben), "attacks": len(att), "benign": len(ben)}


def gate_sensitivity(rows: list[dict]) -> dict[str, Any]:
    cells = []
    for r in rows:
        if r["system"] in ("evicf", "evicf_nocf"):
            inp = final_round_inputs(r["trace"])
            r["_inputs"] = inp
    for key, set_, wh in SLICES:
        for sy in ("evicf", "evicf_nocf"):
            for lv in LEVELS:
                rs = [r for r in slice_rows(rows, sy, key, lv) if r.get("_inputs")]
                if not rs:
                    continue
                variants = {"frozen gate (all rules on)": frozenset()}
                variants.update({f"{x} switched off": frozenset([x]) for x in RULES})
                variants["R1+R3 switched off"] = frozenset(["R1", "R3"])
                variants["all five rules switched off (= the Analyst's own final-round verdict)"] = frozenset(RULES)
                out = []
                for name, dis in variants.items():
                    res = {r["scenario_id"]: decide_variant(*r["_inputs"], disabled=dis)[0] for r in rs}
                    st = _verdict_stats(rs, lambda r, res=res: res[r["scenario_id"]])
                    flipped = [r for r in rs if res[r["scenario_id"]] != r["verdict"]]
                    st.update({"variant": name, "changed_verdicts": len(flipped),
                               "abstentions_turned_into_correct": sum(r["verdict"] == "ABSTAIN" and res[r["scenario_id"]] == r["truth"] for r in rs),
                               "abstentions_turned_into_wrong": sum(r["verdict"] == "ABSTAIN" and res[r["scenario_id"]] not in ("ABSTAIN", r["truth"]) for r in rs)})
                    out.append(st)
                fired = Counter(x for r in rs for x in decide_variant(*r["_inputs"])[1])
                sole = Counter()
                for r in rs:
                    f = decide_variant(*r["_inputs"])[1]
                    if len(f) == 1:
                        sole[f[0]] += 1
                by_analyst = sum(r["verdict"] == "ABSTAIN" and r["analyst_verdict"] == "ABSTAIN" for r in rs)
                by_gate = sum(r["verdict"] == "ABSTAIN" and r["analyst_verdict"] in ("ALERT", "BENIGN") for r in rs)
                cells.append({"slice": key, "system": sy, "corruption": lv, "n": len(rs), "abstentions_where_the_analyst_itself_said_abstain": by_analyst,
                              "abstentions_added_by_the_gate": by_gate, "variants": out, "rule_fired_in_cases": dict(fired), "rule_is_sole_cause_in_cases": dict(sole)})
    for r in rows:
        r.pop("_inputs", None)
    return {"label": LABEL, "diagnostic": GATE_LABEL, "limits": "The replay changes only the final decision of the SAVED final round. It does not re-run the Analyst, so it cannot show what extra evidence "
            "rounds or different agent replies a different gate would have triggered. A switched-off rule is a what-if on fixed inputs, not a proposal and not a result.",
            "replay_check": replay_check(rows), "cells": cells}
