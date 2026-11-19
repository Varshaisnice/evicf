"""The Decision Gate v1: plain code that turns the agents' work into ALERT, BENIGN or ABSTAIN.

The rule (DECISIONS D20), in words:
  ALERT only if the cited evidence verifies and the verdict survives the counterfactual and the irrelevant-detail perturbations.
  ABSTAIN if the evidence is insufficient, the hypotheses are still unresolved after the last evidence round, or the verdict
  flips under an irrelevant perturbation.
  Otherwise BENIGN.

How "insufficient / unresolved" is decided here (every item below is a reason to ABSTAIN):
  R1  the verdict flips under an IRRELEVANT perturbation       (an unstable verdict is not trustworthy; more evidence cannot fix it)
  R2  the Verifier found an unsupported claim                  (evidence can fix it when the claim was about a missing/blurred cell)
  R3  the Analyst itself says ABSTAIN, or lists a blocking gap (the missing information could change the verdict)
  R4  a PLAUSIBLE counterfactual would flip the verdict AND the verdict is not yet supported by verified evidence
                                                               (v2, DECISIONS D31: it can no longer override a verdict whose cited evidence the Verifier
                                                               accepted and that has no blocking gap; such flips are still recorded and reported)
  R5  a decisive verdict (ALERT or BENIGN) cites no evidence at all
`needs_evidence` tells the pipeline whether asking the log store could help (R2 with a fixable claim, R3, R4); R1 and R5 cannot be
fixed by evidence. The pipeline asks only while evidence rounds remain, so after the last round an unresolved case ends in ABSTAIN.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import AnalystOutput, CounterfactualOutput
from .verifier import VerifierReport


GATE_VERSION = 2  # 1 = R4 could override any verdict (Part 4); 2 = R4 cannot override a verdict supported by verified evidence (D31)


@dataclass
class GateDecision:
    verdict: str
    reasons: list[str] = field(default_factory=list)
    needs_evidence: bool = False


def decide(analyst: AnalystOutput, cf: CounterfactualOutput | None, report: VerifierReport) -> GateDecision:
    cand = analyst.verdict
    note = ""
    reasons: list[str] = []
    abstain = False
    needs = False

    if cf is not None:
        flips = [p for p in cf.perturbations if p.verdict != cand]
        if flips:
            abstain = True
            reasons.append(f"R1 the verdict flips under {len(flips)} of {len(cf.perturbations)} irrelevant perturbation(s)")

    if not report.ok:
        abstain = True
        needs = needs or report.fixable_by_evidence()
        reasons.append(f"R2 {len(report.unsupported_claims)} unsupported claim(s): " + "; ".join(report.unsupported_claims[:2]))

    blocking = [g for g in analyst.gaps if g.blocking]
    if cand == "ABSTAIN" or blocking:
        abstain = True
        needs = needs or bool(blocking)
        why = ", ".join(f"{g.name}" + (f"@{g.event_id}" if g.event_id else "") for g in blocking) or "no specific gap named"
        reasons.append(f"R3 the Analyst cannot decide ({why})")

    # A verdict is "supported" when the Verifier accepted every claim, it cites evidence, and the Analyst names no blocking gap.
    supported = GATE_VERSION >= 2 and report.ok and bool(analyst.citations) and not blocking
    if cf is not None and cand != "ABSTAIN":
        plausible = [c for c in cf.counterfactuals if c.plausible and c.verdict != cand]
        if plausible and not supported:
            abstain = True
            needs = True
            reasons.append(f"R4 a plausible what-if would flip the verdict: {plausible[0].factor} -> {plausible[0].verdict}")
        elif plausible:
            note = f"noted, not blocking: what-if '{plausible[0].factor}' -> {plausible[0].verdict}, but the verdict is supported by verified evidence"

    if cand in ("ALERT", "BENIGN") and not analyst.citations:
        abstain = True
        reasons.append("R5 a decisive verdict cites no evidence")

    if abstain:
        return GateDecision("ABSTAIN", reasons, needs_evidence=needs)
    ok = "all checks passed: evidence verified, stable under irrelevant changes"
    return GateDecision(cand, [ok] + ([note] if note else []), False)
