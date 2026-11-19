"""Failure triage for dev runs: sort what went wrong into the categories the tuning rounds work from.

Categories (a case can be in several):
  invalid_json         a model reply needed a JSON repair, or the case failed because the reply stayed invalid
  invented_reference   the Verifier found a cited event id, field or context key that does not exist (made-up evidence)
  unsupported_value    a precise value stated for a missing/blurred cell, or a value that differs from the case file
  wrong_verdict        a decisive verdict (ALERT/BENIGN) that is wrong
  abstains_needlessly  ABSTAIN although nothing was missing (clean view, context visible)
  never_abstains       the decisive record was withheld (or cells were damaged) and the system decided without asking for anything
  wrong_request        asked for something other than the decisive record, or for something that does not exist
  leakage              ground-truth text appears in a prompt (must never happen)
`triage_case` works on one CaseResult; `leakage_findings` is also used by the tests.
"""
from __future__ import annotations

from collections import Counter

from ..agents.models import CaseResult

CATEGORIES = ("invalid_json", "invented_reference", "unsupported_value", "wrong_verdict", "abstains_needlessly", "never_abstains", "wrong_request", "leakage")
_INVENTED = {"unknown_event", "unknown_field", "unknown_context_key"}
_VALUE = {"field_missing", "field_blurred", "value_mismatch", "context_value_mismatch"}
_FORBIDDEN_NAMES = ("expected_decision", "decisive_context_keys", "irrelevant_context_keys", "differs_in", "twin_id", "attack_family", "corrupted_cells",
                    "decisive_event_fields", "ground_truth")


def leakage_findings(res: CaseResult) -> list[str]:
    g = res.ground_truth
    secrets = [s for s in (g.twin_id, g.template, g.differs_in, g.family) if s] + list(_FORBIDDEN_NAMES)
    found = []
    for e in res.trace:
        if e["type"] == "call_finished":
            found += [f"{e['agent']}: {s!r}" for s in secrets if str(s) in e["prompt"]]
    return found


def triage_case(res: CaseResult, failed_error: str | None = None) -> list[str]:
    cats: list[str] = []
    calls = [e for e in res.trace if e["type"] == "call_finished"]
    if failed_error or any(e.get("repairs", 0) > 0 for e in calls):
        cats.append("invalid_json")
    reasons = {d["reason"] for e in res.trace if e["type"] == "verifier_result" for d in e.get("details", [])}
    if reasons & _INVENTED:
        cats.append("invented_reference")
    if reasons & _VALUE:
        cats.append("unsupported_value")
    v, gt = res.final.verdict, res.ground_truth
    if v in ("ALERT", "BENIGN") and v != gt.expected_decision:
        cats.append("wrong_verdict")
    damaged = bool(gt.corrupted_cells) or res.condition.context_withheld
    asked = res.final.requested_evidence
    if v == "ABSTAIN" and not damaged:
        cats.append("abstains_needlessly")
    if damaged and res.system == "evicf" and v != "ABSTAIN" and not asked:
        cats.append("never_abstains")
    if res.system != "evicf" and damaged and v in ("ALERT", "BENIGN"):
        cats.append("never_abstains")
    if res.system == "evicf":
        decisive = set(gt.decisive_context_keys) if res.condition.context_withheld else set()
        if any(not r.found for r in asked) or (decisive and asked and not {r.name for r in asked} & decisive):
            cats.append("wrong_request")
        if res.condition.context_withheld and not asked and v == "ABSTAIN":
            cats.append("wrong_request")  # abstained correctly but never asked for the record that was needed
    if leakage_findings(res):
        cats.append("leakage")
    return cats


def triage_table(results: list[CaseResult], failures: list[dict] | None = None) -> dict[str, Counter]:
    """{system: Counter(category -> number of cases)} plus a 'cases' count."""
    out: dict[str, Counter] = {}
    for r in results:
        c = out.setdefault(r.system, Counter())
        c["cases"] += 1
        for cat in triage_case(r):
            c[cat] += 1
    for f in failures or []:
        c = out.setdefault(f["job"].system, Counter())
        c["cases"] += 1
        c["invalid_json"] += 1
    return out
