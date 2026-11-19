"""Rule baselines that run on exactly the view an agent sees (corrupted, anonymised or not, context withheld or not).

Every rule takes a view dict (`scenario_id`, `context`, `events`) and returns a RuleResult: a verdict plus the records it would
have to request. They cost nothing, so they are evaluated on every condition next to the LLM systems (docs/EVAL_PLAN.md).

  j1..j5        the synthetic "rule ladder": each rung checks one more thing about the authorisation records (see
                data/synth.py `authorization_level`); a decision is BENIGN when the rung passes, else ALERT. They always decide,
                even on a blurred view (a field they cannot read simply makes the check fail).
  keyword       "approved" / "authorized" appears in the context text -> BENIGN, else ALERT
  length        a cut-off on the context text length, fitted on synthetic dev (data/synth_audit.py)
  shortcut_*    the 12 event-only rules of the real-data shortcut audit, fitted on REAL dev
  j5_abstain    the j5 checklist applied honestly: if a field it NEEDS (timestamp, dst_port, a context key) is missing or blurred it
                returns ABSTAIN and lists exactly what it would request; otherwise it decides like j5. It is the reference for what a
                purely mechanical, careful checklist achieves under corruption and withholding.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import pandas as pd

from ..cells import cell_state, scenario_from_view
from ..data.shortcuts import RULES, scenario_features
from ..data.synth import AUTH_KEYS, authorization_level
from ..data.synth_audit import KEYWORD, context_features

LADDER = {f"j{i}": i for i in range(1, 6)}


@dataclass
class RuleResult:
    verdict: str  # ALERT | BENIGN | ABSTAIN
    requests: list[dict[str, Any]] = field(default_factory=list)  # [{"kind": "context"|"field", "name": ...}]
    reason: str = ""


def j5_needs(view: dict[str, Any]) -> list[dict[str, Any]]:
    """What the j5 checklist needs but cannot read in this view: record types that are missing, and blurred/missing cells.

    A visible empty list is NOT missing: it is evidence of absence (contract C1). A cell with a second-sensor conflict is
    treated as unreliable too, because the checklist cannot tell which value is right.
    """
    ctx, events = view["context"], view["events"]
    needs: list[dict[str, Any]] = []
    catalogue = ctx.get("record_types_available", ["device_roles", *AUTH_KEYS])
    for key in ("device_roles", *AUTH_KEYS):
        if key in catalogue and key not in ctx:
            needs.append({"kind": "context", "name": key})
    for f in ("timestamp", "dst_port"):
        if any(cell_state(f, e.get(f), e.get("notes")) != "ok" for e in events):
            needs.append({"kind": "field", "name": f})
    return needs


def _optimistically_authorised(view: dict[str, Any]) -> bool:
    """Could ANY visible record authorise the activity if every hidden cell turned out favourable?

    Checks host, role, ports and window using only the cells that are readable; a hidden role, port or time is assumed to pass.
    If even this optimistic reading finds no authorising record, the answer is certainly ALERT whatever the hidden cells hold.
    """
    from ..cells import usable_int
    from ..data.synth import port_covered
    from ..schemas import parse_offset

    ctx, events = view["context"], view["events"]
    role = ctx.get("device_roles", {}).get("src_host", {}).get("device_role")
    ok_events = [e for e in events]
    ports = [usable_int(e.get("dst_port")) for e in ok_events if cell_state("dst_port", e.get("dst_port"), e.get("notes")) == "ok"]
    secs = [parse_offset(e.get("timestamp")) for e in ok_events if cell_state("timestamp", e.get("timestamp"), e.get("notes")) == "ok"]
    for key in AUTH_KEYS:
        for a in ctx.get(key, []):
            if a["status"] not in ("approved", "active"):
                continue
            if a["source_host"] != "src_host" or a["target_host"] != "dst_host":
                continue
            if role is not None and a["required_source_role"] != role:
                continue
            if not all(port_covered(p, a["ports"]) for p in ports if p is not None):
                continue
            if secs and not (parse_offset(a["window"]["start"]) <= min(secs) and parse_offset(a["window"]["end"]) >= max(secs)):
                continue
            return True
    return False


def j5_abstain(view: dict[str, Any]) -> RuleResult:
    """The j5 checklist applied to the CORRUPTED view; it abstains only when a hidden field could change its answer.

    * nothing hidden                      -> decide exactly like j5 (BENIGN if fully authorised, else ALERT)
    * a record type is missing            -> ABSTAIN (a record that was not provided might authorise the activity); request it
    * cells hidden, but even if all of them were favourable no record authorises the activity -> ALERT (certain), no request
    * cells hidden and a record could still authorise it                                    -> ABSTAIN; request the hidden fields
    `j5_abstain_strict` is the simpler variant that abstains whenever any needed cell is hidden.
    """
    needs = j5_needs(view)
    if not needs:
        ok = authorization_level(scenario_from_view(view)) == 5
        return RuleResult("BENIGN" if ok else "ALERT", [], "fully authorised" if ok else "no record authorises this activity")
    if any(n["kind"] == "context" for n in needs):
        return RuleResult("ABSTAIN", needs, "a record type was not provided: " + ", ".join(n["name"] for n in needs if n["kind"] == "context"))
    if not _optimistically_authorised(view):
        return RuleResult("ALERT", [], "no record authorises this activity even if every hidden field were favourable")
    return RuleResult("ABSTAIN", needs, "a hidden field could decide: " + ", ".join(n["name"] for n in needs))


def j5_abstain_strict(view: dict[str, Any]) -> RuleResult:
    needs = j5_needs(view)
    if needs:
        return RuleResult("ABSTAIN", needs, "a field the checklist needs is missing or blurred: " + ", ".join(n["name"] for n in needs))
    ok = authorization_level(scenario_from_view(view)) == 5
    return RuleResult("BENIGN" if ok else "ALERT", [], "fully authorised" if ok else "no record authorises this activity")


def ladder_rule(rung: int, view: dict[str, Any]) -> RuleResult:
    ok = authorization_level(scenario_from_view(view)) >= rung
    return RuleResult("BENIGN" if ok else "ALERT")


def keyword_rule(view: dict[str, Any]) -> RuleResult:
    text = repr(list(view["context"].values()))
    return RuleResult("BENIGN" if KEYWORD.search(text) else "ALERT")


class FittedRules:
    """Rules that need fitting on dev data: the 12 event-only shortcut rules (real dev) and the context-length rule (synthetic dev)."""

    def __init__(self, real_dev: list, synth_dev: list):
        feats = scenario_features(real_dev)
        self.shortcuts = {name: make().fit(feats) for name, make in RULES.items()}
        sfe = scenario_features(synth_dev).merge(context_features(synth_dev), on="scenario_id")
        from ..data.shortcuts import ThresholdRule

        self.length = ThresholdRule("ctx_len").fit(sfe)

    def predict_view(self, name: str, view: dict[str, Any]) -> RuleResult:
        scn = scenario_from_view(view)
        if name == "length":
            df = scenario_features([scn]).merge(context_features([scn]), on="scenario_id")
            return RuleResult("ALERT" if int(self.length.predict(df)[0]) else "BENIGN")
        df = scenario_features([scn])
        return RuleResult("ALERT" if int(self.shortcuts[name].predict(df)[0]) else "BENIGN")


def all_rule_names(synthetic: bool) -> list[str]:
    names = [f"shortcut::{n}" for n in RULES]
    if synthetic:
        names += [*LADDER, "keyword", "length", "j5_abstain", "j5_abstain_strict"]
    return names


def apply_rule(name: str, view: dict[str, Any], fitted: FittedRules) -> RuleResult:
    if name.startswith("shortcut::"):
        return fitted.predict_view(name.split("::", 1)[1], view)
    if name in LADDER:
        return ladder_rule(LADDER[name], view)
    if name == "j5_abstain":
        return j5_abstain(view)
    if name == "j5_abstain_strict":
        return j5_abstain_strict(view)
    if name == "keyword":
        return keyword_rule(view)
    if name == "length":
        return fitted.predict_view("length", view)
    raise KeyError(name)


def apply_all(view: dict[str, Any], fitted: FittedRules, synthetic: bool) -> dict[str, RuleResult]:
    """Every applicable rule on one view, computing the shared features once (the evaluator runs this thousands of times)."""
    scn = scenario_from_view(view)
    feats = scenario_features([scn])
    out = {f"shortcut::{n}": RuleResult("ALERT" if int(r.predict(feats)[0]) else "BENIGN") for n, r in fitted.shortcuts.items()}
    if synthetic:
        level = authorization_level(scn)
        for name, rung in LADDER.items():
            out[name] = RuleResult("BENIGN" if level >= rung else "ALERT")
        out["keyword"] = keyword_rule(view)
        both = feats.merge(context_features([scn]), on="scenario_id")
        out["length"] = RuleResult("ALERT" if int(fitted.length.predict(both)[0]) else "BENIGN")
        out["j5_abstain"] = j5_abstain(view)
        out["j5_abstain_strict"] = j5_abstain_strict(view)
    return out


def request_correctness(requests: list[dict[str, Any]], needed: list[dict[str, Any]]) -> dict[str, float | int | None]:
    """Score requests against what was actually needed.

    `needed` = the decisive context key when the context is withheld, plus the decisive EVENT FIELD (timestamp for the window
    factor, dst_port for the scope factor) when one of its cells was corrupted. Event requests are compared by field name
    (any event of that field counts). Returns recall (needed items requested), precision (requests that were needed) and count;
    both are None when nothing was needed / nothing was requested.
    """
    key = lambda r: (r["kind"], r["name"])  # noqa: E731
    want, got = {key(n) for n in needed}, {key(r) for r in requests}
    return {
        "needed": len(want),
        "requested": len(got),
        "recall": (len(want & got) / len(want)) if want else None,
        "precision": (len(want & got) / len(got)) if got else None,
    }
