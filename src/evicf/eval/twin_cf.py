"""POST-HOC analysis, defined after the main results were known: does EviCF's counterfactual output on one twin predict what happens on the other twin?

No model calls; reads only saved EviCF result files (anonymised IPs). Nothing frozen is touched. Every definition below was fixed from the schema and the `differs_in` names
BEFORE the counterfactual texts were tallied.

Terms. A pair has two twins that differ in exactly one decisive factor (`differs_in`) and have opposite ground truth. For each ordered pair (A -> B) at one corruption level:
  * "named the decisive record": some counterfactual item of A has a `factor` text containing A's decisive context key (underscores read as spaces, trailing 's' dropped,
    e.g. approved_changes -> "approved change", device_roles -> "device role").
  * "named the decisive factor (differs_in)": as above AND the factor or changed_to text contains one of the keywords in KEYWORDS for that differs_in value.
  * "predicted twin verdict": the MAJORITY verdict among the items that name the decisive record (a tie counts as no prediction match). ABSTAIN never matches.
  * "matches the twin's real answer": predicted verdict == B's ground-truth decision. "matches EviCF on B": predicted verdict == B's actual EviCF verdict.
  * trivial reference: "the opposite of A's own EviCF verdict" (only defined when A's verdict is ALERT or BENIGN) against B's ground truth. Because the twins always have opposite
    truth, this trivial rule is right exactly when A itself is right, so a counterfactual prediction has to be read against it.
  * irrelevant-change flip rate: the Sensitivity step's own count (`stability.flips` / `stability.perturbations_tested`), pooled over cases that tested at least one change.
Intervals: percentile bootstrap (1,000 resamples, seed 42) over whole twin PAIRS (both directions of a pair move together).
"""
from __future__ import annotations

import json
import random
from collections import defaultdict
from pathlib import Path
from typing import Any, Optional

LABEL = "post-hoc, defined after the main results"

KEYWORDS = {
    "authorization_missing": ("status", "exist", "missing", "absent", "approved", "rejected", "revoked", "cancel", "present", "valid", "ticket"),
    "authorization_other_host": ("host", "target", "dst", "destination", "asset", "different", "other"),
    "authorization_scope": ("port", "scope", "range", "subnet", "protocol", "service"),
    "authorization_window": ("window", "time", "hour", "schedule", "expire", "expiry", "date", "duration", "start", "end", "before", "after", "outside"),
    "role_mismatch": ("role", "scanner", "workstation", "server", "jump", "bastion", "admin", "type"),
}


def _norm(s: str) -> str:
    return " ".join(str(s).lower().replace("_", " ").split())


def _key_stem(key: str) -> str:
    k = _norm(key)
    return k[:-1] if k.endswith("s") else k


def names_record(items: list[dict], keys: list[str]) -> list[dict]:
    stems = [_key_stem(k) for k in keys]
    return [it for it in items if any(s in _norm(it["factor"]) for s in stems)]


def names_factor(items: list[dict], keys: list[str], differs_in: str) -> list[dict]:
    kws = KEYWORDS.get(differs_in, ())
    return [it for it in names_record(items, keys) if any(w in _norm(it["factor"] + " " + it["changed_to"]) for w in kws)]


def majority(items: list[dict]) -> Optional[str]:
    votes: dict[str, int] = defaultdict(int)
    for it in items:
        votes[it["verdict"]] += 1
    if not votes:
        return None
    top = sorted(votes.items(), key=lambda kv: -kv[1])
    if len(top) > 1 and top[0][1] == top[1][1]:
        return None
    return top[0][0]


def load_cases(cases_dir: Path) -> dict[tuple, dict]:
    """(scenario_id, corruption, withheld) -> the fields this analysis needs, for EviCF anon results of the synthetic set."""
    out = {}
    for f in sorted(cases_dir.glob("syn-*__evicf__anon__*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        gt, fin, cond = d["ground_truth"], d["final"], d["condition"]
        out[(d["scenario_id"], round(cond["corruption_level"], 2), bool(cond["context_withheld"]))] = {
            "scenario_id": d["scenario_id"], "twin_id": gt["twin_id"], "differs_in": gt["differs_in"], "truth": gt["expected_decision"],
            "keys": gt.get("decisive_context_keys") or [], "verdict": fin["verdict"], "items": fin.get("counterfactuals") or [],
            "tested": (fin.get("stability") or {}).get("perturbations_tested", 0), "flips": (fin.get("stability") or {}).get("flips", 0)}
    return out


def ordered_pairs(cases: dict[tuple, dict], level: float, withheld: bool) -> list[dict]:
    by_twin: dict[str, list[dict]] = defaultdict(list)
    for (sid, lv, wh), c in cases.items():
        if lv == level and wh == withheld:
            by_twin[c["twin_id"]].append(c)
    rows = []
    for tw, pair in sorted(by_twin.items()):
        if len(pair) != 2:
            continue
        for a, b in ((pair[0], pair[1]), (pair[1], pair[0])):
            rec = names_record(a["items"], a["keys"])
            fac = names_factor(a["items"], a["keys"], a["differs_in"])
            pred = majority(rec)
            predf = majority(fac)
            rows.append({
                "pair": tw, "differs_in": a["differs_in"], "a_verdict": a["verdict"], "n_items": len(a["items"]),
                "named_record": bool(rec), "named_factor": bool(fac),
                "pred_matches_truth": pred is not None and pred == b["truth"], "pred_matches_b_evicf": pred is not None and pred == b["verdict"],
                "predf_matches_truth": predf is not None and predf == b["truth"],
                "trivial_matches_truth": a["verdict"] in ("ALERT", "BENIGN") and (("ALERT" if a["verdict"] == "BENIGN" else "BENIGN") == b["truth"]),
                "pred_flips_a": pred is not None and a["verdict"] in ("ALERT", "BENIGN") and pred != a["verdict"],
                "b_correct": b["verdict"] == b["truth"], "tested": a["tested"], "flips": a["flips"]})
    return rows


def _rate(rows: list[dict], num, den=lambda r: True) -> tuple[Optional[float], int]:
    d = [r for r in rows if den(r)]
    return (sum(1 for r in d if num(r)) / len(d), len(d)) if d else (None, 0)


def _boot(rows: list[dict], stat, n_boot: int = 1000, seed: int = 42) -> tuple[Optional[float], Optional[float]]:
    pairs: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        pairs[r["pair"]].append(r)
    keys = sorted(pairs)
    if not keys:
        return None, None
    rng = random.Random(seed)
    vals = []
    for _ in range(n_boot):
        samp = [r for k in (rng.choice(keys) for _ in keys) for r in pairs[k]]
        v = stat(samp)
        if v is not None:
            vals.append(v)
    if not vals:
        return None, None
    vals.sort()
    return vals[int(0.025 * (len(vals) - 1))], vals[int(round(0.975 * (len(vals) - 1)))]


def metric(rows: list[dict], name: str, num, den=lambda r: True) -> dict[str, Any]:
    v, n = _rate(rows, num, den)
    lo, hi = _boot(rows, lambda s: _rate(s, num, den)[0])
    return {"name": name, "value": v, "n": n, "ci_low": lo, "ci_high": hi}


def flip_rate_irrelevant(rows: list[dict]) -> dict[str, Any]:
    use = [r for r in rows if r["tested"] > 0]
    stat = lambda s: (sum(r["flips"] for r in s if r["tested"] > 0) / sum(r["tested"] for r in s if r["tested"] > 0)) if any(r["tested"] > 0 for r in s) else None  # noqa: E731
    v = stat(rows)
    lo, hi = _boot(rows, stat)
    anyflip, n2 = _rate(use, lambda r: r["flips"] > 0)
    return {"name": "flip rate on irrelevant changes (flips / changes tested)", "value": v, "n": len(use), "changes_tested": sum(r["tested"] for r in use),
            "flips": sum(r["flips"] for r in use), "ci_low": lo, "ci_high": hi, "cases_with_any_flip": anyflip}


def analyse(cases_dir: Path) -> dict[str, Any]:
    cases = load_cases(cases_dir)
    out: dict[str, Any] = {"label": LABEL, "levels": {}, "keywords": {k: list(v) for k, v in KEYWORDS.items()}}
    for wh in (False, True):
        for lv in (0.0, 0.3, 0.5):
            rows = ordered_pairs(cases, lv, wh)
            if not rows:
                continue
            key = f"{'withheld' if wh else 'full'}|{lv}"
            out["levels"][key] = {
                "context_withheld": wh, "corruption": lv, "n_cases": len(rows), "n_pairs": len({r["pair"] for r in rows}),
                "metrics": [
                    metric(rows, "had at least one counterfactual", lambda r: r["n_items"] > 0),
                    metric(rows, "named the decisive record (any counterfactual)", lambda r: r["named_record"]),
                    metric(rows, "named the decisive factor (differs_in keyword)", lambda r: r["named_factor"]),
                    metric(rows, "predicted twin verdict = twin's real answer (all cases)", lambda r: r["pred_matches_truth"]),
                    metric(rows, "predicted twin verdict = twin's real answer (only cases that named the record)", lambda r: r["pred_matches_truth"], lambda r: r["named_record"]),
                    metric(rows, "predicted twin verdict = EviCF's actual verdict on the twin (all cases)", lambda r: r["pred_matches_b_evicf"]),
                    metric(rows, "predicted twin verdict = EviCF's actual verdict on the twin (only cases that named the record)", lambda r: r["pred_matches_b_evicf"], lambda r: r["named_record"]),
                    metric(rows, "differs_in-named items: predicted verdict = twin's real answer (all cases)", lambda r: r["predf_matches_truth"]),
                    metric(rows, "trivial reference: 'opposite of A's own verdict' = twin's real answer", lambda r: r["trivial_matches_truth"]),
                    metric(rows, "trivial reference on the same subset (only cases that named the record)", lambda r: r["trivial_matches_truth"], lambda r: r["named_record"]),
                    metric(rows, "EviCF's actual verdict on the twin is correct (context)", lambda r: r["b_correct"]),
                ],
                "irrelevant": flip_rate_irrelevant(rows),
            }
    return out
