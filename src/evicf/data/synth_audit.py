"""Shortcut audit for the SYNTHETIC set.

Two kinds of rule, deliberately kept apart:

  EVENT-ONLY rules (the same twelve as the real-data audit: IPs, ports, time span, packet counts ...). Twins have
  identical events, so an event-only rule makes the SAME prediction for both twins of a pair and is therefore right
  for exactly one of them: accuracy is exactly 0.5 by construction. Fitting on real dev or on synthetic dev makes no
  difference to that.

  CONTEXT rules, which read the context but not "like an agent":
    keyword        "approved"/"authorized" appears in the context text -> benign
    context length a cut-off on the length of the context text (fit on dev)
    lookup j1..j5  a ladder of increasingly careful plain-code checks (see synth.authorization_level):
                   j1 any authorisation entry exists | j2 it names src_host and dst_host | j3 + the required role
                   matches | j4 + every destination port is in scope | j5 + the time window covers every event
                   (j5 is the verifier itself: it is 100% by construction, it shows the cases are solvable from the
                   context; it is NOT a baseline an LLM should be compared to as if it were learned).
  The j-ladder is not "leakage": each rung needs the context. It measures how much a SHALLOW reader gets, i.e. how
  much of the benchmark can be solved without counterfactual reasoning about the remaining factors.
"""
from __future__ import annotations

import json
import re

import pandas as pd

from ..schemas import Scenario
from .shortcuts import RULES, ThresholdRule, prf, scenario_features
from .synth import authorization_level

KEYWORD = re.compile(r"\b(approved|authori[sz]ed)\b", re.I)


def context_features(scenarios: list[Scenario]) -> pd.DataFrame:
    rows = []
    for s in scenarios:
        values_text = json.dumps(list(s.context.values()))  # values only: key names like "approved_changes" are not counted
        rows.append({
            "scenario_id": s.scenario_id,
            "kw": int(bool(KEYWORD.search(values_text))),
            "ctx_len": len(json.dumps(s.context)),
            "level": authorization_level(s),
        })
    return pd.DataFrame(rows)


class KeywordRule:
    def fit(self, dev):  # noqa: D102
        return self

    def predict(self, df):  # noqa: D102
        return (df["kw"].to_numpy() == 0).astype(int)  # keyword absent -> malicious


class LevelRule:
    def __init__(self, level: int):
        self.level = level

    def fit(self, dev):  # noqa: D102
        return self

    def predict(self, df):  # noqa: D102
        return (df["level"].to_numpy() < self.level).astype(int)  # not authorised up to this rung -> malicious


CONTEXT_RULES = {
    "h. keyword approved/authorized present -> benign": KeywordRule,
    "i. context text length (cut fitted on dev)": lambda: ThresholdRule("ctx_len"),
    "j1. lookup: any authorisation entry": lambda: LevelRule(1),
    "j2. lookup: + names src_host and dst_host": lambda: LevelRule(2),
    "j3. lookup: + required role matches": lambda: LevelRule(3),
    "j4. lookup: + every port in scope": lambda: LevelRule(4),
    "j5. lookup: + time window = the verifier": lambda: LevelRule(5),
}


def run_synthetic_audit(
    real: dict[str, list[Scenario]], real_manifest: pd.DataFrame,
    syn: dict[str, list[Scenario]], syn_manifest: pd.DataFrame,
) -> dict:
    """results[fit_on][condition][rule] = {"test": prf, "week1": prf, "fitted": str|None}.

    fit_on "real_dev": event-only rules fitted on the REAL headline dev split, scored on synthetic test.
    fit_on "synth_dev": every rule fitted on SYNTHETIC dev, scored on synthetic test.
    "week1" = the 30-pair (60-scenario) subset of test used for the first final run.
    """
    res: dict = {"real_dev": {}, "synth_dev": {}}
    meta = syn_manifest.set_index("scenario_id")[["split", "week1"]]
    rmeta = real_manifest.set_index("scenario_id")[["split"]]
    for cond in ("raw", "anon"):
        sf = scenario_features(syn[cond]).merge(context_features(syn[cond]), on="scenario_id").join(meta, on="scenario_id")
        dev, test = sf[sf["split"] == "dev"], sf[sf["split"] == "test"]
        week1 = test[test["week1"]]
        rdev = scenario_features(real[cond]).join(rmeta, on="scenario_id")
        rdev = rdev[rdev["split"] == "dev"]

        def score(rule) -> dict:
            entry = {"test": prf(test["y"].to_numpy(), rule.predict(test)),
                     "week1": prf(week1["y"].to_numpy(), rule.predict(week1)), "fitted": None}
            if hasattr(rule, "cut"):
                entry["fitted"] = f"{rule.column} {rule.direction} {rule.cut:g}"
            return entry

        res["real_dev"][cond] = {name: score(make().fit(rdev)) for name, make in RULES.items()}
        res["synth_dev"][cond] = {name: score(make().fit(dev)) for name, make in {**RULES, **CONTEXT_RULES}.items()}
    return res


def format_markdown(res: dict, cond: str = "raw", subset: str = "test") -> str:
    lines = [f"Condition **{cond}**, scored on the synthetic **{subset}** split ({'140' if subset == 'test' else '60'} scenarios).",
             "", "| rule | fit on real dev: P / R / F1 / acc | fit on synthetic dev: P / R / F1 / acc |", "|---|---|---|"]
    fmt = lambda m: f"{m['precision']} / {m['recall']} / {m['f1']} / {m['accuracy']}"  # noqa: E731
    for name in res["synth_dev"][cond]:
        real = res["real_dev"][cond].get(name)
        lines.append(f"| {name} | {fmt(real[subset]) if real else 'n/a (needs context)'} | {fmt(res['synth_dev'][cond][name][subset])} |")
    return "\n".join(lines)
