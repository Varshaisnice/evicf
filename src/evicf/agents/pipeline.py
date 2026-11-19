"""run_case(): one case, one system, one condition -> CaseResult, with live `on_event` callbacks.

Three systems share one skeleton (build the view, call the model(s), verify, decide, package the result):
  baseline_single  one call: verdict (ALERT/BENIGN/ABSTAIN) + citations
  baseline_conf    one call: verdict (ALERT/BENIGN) + confidence; abstains below CONF_ABSTAIN_BELOW
  evicf            Analyst -> Counterfactual -> Verifier -> Decision Gate, and when the gate needs evidence an Evidence
                   Requester call whose request is answered by the EvidenceStore; at most `max_rounds` evidence rounds

Ground truth never reaches a prompt: the prompts are rendered from `view` only (tests scan them). Contract: docs/INTERFACE_SPEC.md.
"""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from pydantic import ValidationError

from ..cells import cell_state
from ..config import ROOT, Settings
from ..llm.client import LLMClient, LLMOutputError
from ..llm.health import CircuitBreakerOpen, InfraError, SafetyBlocked
from ..llm.ledger import BillingError, CallLimitReached, SpendCapReached
from ..llm.limits import DailyQuotaExhausted
from ..schemas import EVENT_FIELDS
from . import gate as gate_mod
from .data_access import CaseData, CaseSetup, build_case
from .models import (
    AnalystOutput, BaselineConfOutput, BaselineSingleOutput, CallFinished, CallStarted, CaseResult, CaseStarted,
    Condition, CounterfactualOutput, CounterfactualRow, EvidenceRequested, Final, FinalEvent, Meta, RequestedEvidence,
    RequesterOutput, Revision, RevisionRow, Stability, Usage, VerifierResult,
)
from .promptlib import all_prompts
from .verifier import VerifierReport, verify

CONF_ABSTAIN_BELOW = 0.7  # confidence baseline: abstain under this (DECISIONS D22; set before any test run)
DEFAULT_REPLAY_DIR = ROOT / "results" / "replay"
SYSTEMS = ("evicf", "baseline_single", "baseline_conf", "evicf_nocf")
LEVELS = (0, 0.1, 0.3, 0.5)
AGENTS_OF = {
    "evicf": ("analyst", "counterfactual", "requester"),
    "evicf_nocf": ("analyst", "requester"),  # ablation: same Analyst, Verifier, Gate and Requester, but no Counterfactual call (no what-ifs, no perturbations)
    "baseline_single": ("baseline_single",),
    "baseline_conf": ("baseline_conf",),
}


class CaseRunError(RuntimeError):
    """A live run failed and no saved result could stand in. The message is plain language (the UI shows it as a banner).

    `kind` says why (DECISIONS D29): failed_infra (server error / timeout / empty reply after the retries), failed_format (the model's reply stayed
    invalid JSON after the repair), failed_safety (the model blocked the request). A failed case is never counted as right or wrong.
    """

    def __init__(self, message: str, kind: str = "failed_infra") -> None:
        super().__init__(message)
        self.kind = kind


class ReplayNotFound(FileNotFoundError):
    pass


def case_filename(scenario_id: str, system: str, ip_mode: str, level: float, withheld: bool) -> str:
    return f"{scenario_id}__{system}__{ip_mode}__c{int(round(level * 100)):02d}__w{int(withheld)}.json"


def save_case_result(result: CaseResult, directory: Path) -> Path:
    c = result.condition
    path = Path(directory) / case_filename(result.scenario_id, result.system, c.ip_mode, c.corruption_level, c.context_withheld)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    return path


def load_case_result(path: Path) -> CaseResult:
    return CaseResult.model_validate_json(Path(path).read_text(encoding="utf-8"))


def write_replay_index(directory: Path) -> list[dict]:
    """(Re)build `<directory>/index.json` from every saved CaseResult there, so mock and real (gemini) results can sit side by side.

    `source` is the backend that produced the file ("mock", "gemini", ...): the UI uses it to label real traces.
    """
    directory = Path(directory)
    entries = []
    for f in sorted(directory.glob("*.json")):
        if f.name == "index.json":
            continue
        r = load_case_result(f)
        n = int(r.scenario_id.split("-")[1])
        syn = r.scenario_id.startswith("syn-")
        entries.append({
            "file": f.name, "scenario_id": r.scenario_id, "case_label": f"Case {n}, {'synthetic' if syn else 'real'} traffic",
            "set": "synthetic" if syn else "real", "system": r.system, "ip_mode": r.condition.ip_mode,
            "corruption_level": r.condition.corruption_level, "context_withheld": r.condition.context_withheld,
            "verdict": r.final.verdict, "correct": r.correct, "backend": r.meta.backend, "source": r.meta.backend,
        })
    (directory / "index.json").write_text(json.dumps(entries, indent=2), encoding="utf-8")
    return entries


# ---------------------------------------------------------------------------------------------------------------------
class _Run:
    """Bookkeeping for one run: the trace, the usage totals and the model calls."""

    def __init__(self, client: LLMClient, settings: Settings, scenario_id: str, on_event: Optional[Callable[[dict], None]], system: str = ""):
        self.client, self.settings, self.sid, self.on_event, self.system = client, settings, scenario_id, on_event, system
        self.prompts = all_prompts()
        self.trace: list[dict] = []
        self.usage = Usage()

    def emit(self, event: Any) -> None:
        d = event.model_dump(mode="json")
        self.trace.append(d)
        if self.on_event:
            self.on_event(d)

    def _price(self, in_t: int, out_t: int) -> float:
        if self.client.backend.name == "mock":
            return 0.0
        return (in_t * self.settings.price_in_per_m + out_t * self.settings.price_out_per_m) / 1_000_000

    def call(self, agent: str, parse: Callable[[Any], Any], **values: Any) -> Any:
        system, user = self.prompts[agent].render(**values)
        self.emit(CallStarted(agent=agent))
        self.client.context = {"scenario_id": self.sid, "system": self.system, "agent": agent}  # labels for the run-health log
        mark = len(self.client.calls)
        parsed = self.client.complete_json(user, parse, system=system, tag=self.sid)
        infos = self.client.calls[mark:]
        in_t, out_t = sum(i.in_tokens for i in infos), sum(i.out_tokens for i in infos)
        think = sum(i.reasoning_tokens for i in infos)
        latency = sum(i.latency_s for i in infos)
        billed = sum(self._price(i.in_tokens, i.out_tokens) for i in infos if not i.cache_hit)
        total = self._price(in_t, out_t)
        hit = all(i.cache_hit for i in infos)
        self.emit(CallFinished(agent=agent, prompt=f"{system}\n\n----\n\n{user}", response=self.client.last_text, in_tokens=in_t,
                               out_tokens=out_t, latency_s=round(latency, 4), cache_hit=hit, cost_usd=round(billed, 6),
                               cost_usd_total=round(total, 6), repairs=len(infos) - 1, reasoning_tokens=think))
        u = self.usage
        u.calls += 1
        u.in_tokens += in_t
        u.out_tokens += out_t
        u.reasoning_tokens += think
        u.cost_usd += billed
        u.cost_usd_total += total
        u.cache_hits += int(hit)
        u.latency_s += latency
        return parsed


def _evidence_text(evidence: list[dict]) -> str:
    if not evidence:
        return "(none yet)"
    return json.dumps([{k: e[k] for k in ("kind", "name", "event_id", "returned_value")} for e in evidence], indent=1, default=str)


def _apply_evidence(view: dict, kind: str, name: str, event_id: Optional[str], value: Any) -> None:
    """Merge a returned record into the working view (what the agent sees from now on)."""
    if kind == "context":
        view["context"][name] = value
        return
    for ev in view["events"]:
        if ev["event_id"] == event_id:
            ev[name] = value
            ev["notes"] = [n for n in ev.get("notes", []) if f"sensor-B reports {name}=" not in n]


def _execute_request(run: _Run, setup: CaseSetup, view: dict, req: RequesterOutput, round_no: int) -> Optional[dict]:
    """Run the first VALID request against the store; skip requests for things that are already visible."""
    events = {e["event_id"]: e for e in view["events"]}
    first_invalid: Optional[EvidenceRequested] = None
    for r in req.requests:
        if r.kind == "field":
            ev = events.get(r.event_id or "")
            valid = ev is not None and r.name in EVENT_FIELDS and cell_state(r.name, ev.get(r.name), ev.get("notes")) != "ok"
            value = setup.store.request_field(view["scenario_id"], r.event_id, r.name, round_no, log=False) if valid else None
        else:
            valid = r.name not in view["context"]
            value = setup.store.request_context(view["scenario_id"], r.name, round_no, log=False) if valid else None
            valid = valid and value is not None
        ev_out = EvidenceRequested(kind=r.kind, name=r.name, event_id=r.event_id if r.kind == "field" else None,
                                   round=round_no, returned_value=value, found=bool(valid))
        if valid:
            run.emit(ev_out)
            _apply_evidence(view, r.kind, r.name, ev_out.event_id, value)
            return ev_out.model_dump(mode="json")
        first_invalid = first_invalid or ev_out
    if first_invalid is not None:
        run.emit(first_invalid)  # the trace shows what was attempted even when nothing could be fetched
    return None


def _report_event(run: _Run, report: VerifierReport) -> None:
    run.emit(VerifierResult(ok=report.ok, unsupported_claims=report.unsupported_claims, details=report.details))


def _counterfactual_rows(analyst_verdict: str, cf: Optional[CounterfactualOutput]) -> tuple[list[CounterfactualRow], Stability]:
    if cf is None:
        return [], Stability()
    rows = [CounterfactualRow(factor=c.factor, changed_to=c.changed_to, verdict=c.verdict, flipped=c.verdict != analyst_verdict)
            for c in cf.counterfactuals]
    flips = sum(p.verdict != analyst_verdict for p in cf.perturbations)
    return rows, Stability(perturbations_tested=len(cf.perturbations), flips=flips)


def _run_evicf(run: _Run, setup: CaseSetup, max_rounds: int, use_counterfactuals: bool = True) -> Final:
    view = copy.deepcopy(setup.view)
    evidence: list[dict] = []
    revisions: list[RevisionRow] = []
    prev = None
    analyst = cf = report = decision = None
    passes = 0
    for r in range(max_rounds + 1):
        passes += 1
        analyst = run.call("analyst", AnalystOutput.model_validate, view=view, evidence=_evidence_text(evidence))
        waiting = analyst.verdict == "ABSTAIN" and any(g.blocking for g in analyst.gaps) and r < max_rounds
        cf = None if (waiting or not use_counterfactuals) else run.call("counterfactual", CounterfactualOutput.model_validate, view=view, analyst=analyst.model_dump())
        report = verify(view, analyst.citations, cf.minimal_evidence_event_ids if cf else [])
        _report_event(run, report)
        decision = gate_mod.decide(analyst, cf, report)
        if prev is not None:
            rev = Revision(round=r, verdict_before=prev, verdict_after=decision.verdict, reason="; ".join(decision.reasons)[:300])
            run.emit(rev)
            revisions.append(RevisionRow(**rev.model_dump(exclude={"type"})))
        prev = decision.verdict
        if not (decision.needs_evidence and r < max_rounds):
            break
        req = run.call("requester", RequesterOutput.model_validate, view=view, analyst=analyst.model_dump(),
                       whatif=cf.model_dump() if cf else ("(not run yet: the Analyst is waiting for evidence)" if use_counterfactuals else "(this variant has no counterfactual step)"))
        done = _execute_request(run, setup, view, req, r + 1)
        if done is None:
            break
        evidence.append(done)

    cited = list(dict.fromkeys(c.event_id for c in analyst.citations if c.kind == "event" and c.event_id))
    minimal = [e for e in (cf.minimal_evidence_event_ids if cf else cited) if e in {x["event_id"] for x in view["events"]}]
    rows, stability = _counterfactual_rows(analyst.verdict, cf)
    rationale = analyst.rationale
    if decision.verdict != analyst.verdict:
        rationale = f"{rationale} [Decision gate: {decision.verdict}. {decision.reasons[0] if decision.reasons else ''}]".strip()
    return Final(
        verdict=decision.verdict, rationale=rationale, minimal_evidence_event_ids=minimal, counterfactuals=rows, stability=stability,
        requested_evidence=[RequestedEvidence(**{k: e[k] for k in ("kind", "name", "event_id", "round", "returned_value", "found")}) for e in evidence],
        rounds=passes, revision_history=revisions, unsupported_claims=report.unsupported_claims, analyst_verdict=analyst.verdict,
        gate_reasons=decision.reasons, claims_made=report.claims_checked,
    )


def _run_baseline(run: _Run, setup: CaseSetup, system: str) -> Final:
    if system == "baseline_single":
        out = run.call("baseline_single", BaselineSingleOutput.model_validate, view=setup.view)
        verdict, conf, extra = out.verdict, None, ""
    else:
        out = run.call("baseline_conf", BaselineConfOutput.model_validate, view=setup.view)
        conf = out.confidence
        verdict = out.verdict if conf >= CONF_ABSTAIN_BELOW else "ABSTAIN"
        extra = "" if verdict == out.verdict else f" [confidence {conf:.2f} < {CONF_ABSTAIN_BELOW}: abstain]"
    report = verify(setup.view, out.citations)
    _report_event(run, report)
    cited = list(dict.fromkeys(c.event_id for c in out.citations if c.kind == "event" and c.event_id))
    return Final(verdict=verdict, rationale=out.rationale + extra, minimal_evidence_event_ids=[e for e in cited if e in {x["event_id"] for x in setup.view["events"]}],
                 rounds=1, unsupported_claims=report.unsupported_claims, analyst_verdict=out.verdict, confidence=conf,
                 claims_made=report.claims_checked)


# ---------------------------------------------------------------------------------------------------------------------
def run_case(
    scenario_id: str,
    system: str,
    ip_mode: str,
    corruption_level: float,
    context_withheld: bool = False,
    on_event: Optional[Callable[[dict], None]] = None,
    mode: str = "live",
    *,
    client: Optional[LLMClient] = None,
    data: Optional[CaseData] = None,
    replay_dir: Optional[Path] = None,
    seed: int = 42,
    max_rounds: int = 2,
    settings: Optional[Settings] = None,
    allow_fallback: bool = True,
) -> CaseResult:
    if system not in SYSTEMS:
        raise ValueError(f"system must be one of {SYSTEMS}")
    if ip_mode not in ("raw", "anon"):
        raise ValueError("ip_mode must be 'raw' or 'anon'")
    if corruption_level not in LEVELS:
        raise ValueError(f"corruption_level must be one of {LEVELS}")
    if mode not in ("live", "replay"):
        raise ValueError("mode must be 'live' or 'replay'")
    rdir = Path(replay_dir or DEFAULT_REPLAY_DIR)
    saved = rdir / case_filename(scenario_id, system, ip_mode, corruption_level, context_withheld)

    def replay(note: Optional[str] = None) -> CaseResult:
        res = load_case_result(saved)
        res.meta.mode = "replay"
        res.meta.fallback = note
        for ev in res.trace:
            if on_event:
                on_event(ev)
        return res

    if mode == "replay":
        if not saved.exists():
            raise ReplayNotFound(f"no saved result for this condition ({saved.name}); try Live mode")
        return replay()

    settings = settings or Settings()
    if client is None:
        from ..llm.client import make_client

        client = make_client(settings)
    data = data or CaseData(settings)
    setup = build_case(data, scenario_id, ip_mode, corruption_level, context_withheld, seed)  # ValueError for bad args propagates
    run = _Run(client, settings, scenario_id, on_event, system)
    hashes = {a: run.prompts[a].sha256 for a in AGENTS_OF[system]}
    condition = Condition(ip_mode=ip_mode, corruption_level=corruption_level, context_withheld=context_withheld, prompt_hashes=hashes)
    try:
        run.emit(CaseStarted(scenario_id=scenario_id, system=system, condition=condition.model_dump(mode="json")))
        final = _run_evicf(run, setup, max_rounds, use_counterfactuals=(system == "evicf")) if system in ("evicf", "evicf_nocf") else _run_baseline(run, setup, system)
        run.emit(FinalEvent(verdict=final.verdict))
    except (DailyQuotaExhausted, CircuitBreakerOpen, CallLimitReached, SpendCapReached, BillingError):
        raise  # never swallowed, never replaced by a saved result: the owner must see that the daily quota is gone / the service is down
    except (InfraError, SafetyBlocked, LLMOutputError, ValidationError, ConnectionError, TimeoutError, OSError, RuntimeError) as e:  # model/API trouble
        kind = "failed_safety" if isinstance(e, SafetyBlocked) else "failed_format" if isinstance(e, (LLMOutputError, ValidationError)) else "failed_infra"
        # A saved result may stand in ONLY if it came from the same backend: a scripted mock result must never replace a failed real run.
        if allow_fallback and saved.exists() and load_case_result(saved).meta.backend == client.backend.name:
            return replay(f"Live run failed ({type(e).__name__}); showing the saved result instead.")
        raise CaseRunError(f"The live run could not finish ({type(e).__name__}: {str(e)[:160]}) and no saved result exists for this condition.", kind) from e

    gt = setup.ground_truth()
    return CaseResult(
        scenario_id=scenario_id, system=system, condition=condition, view={"events": setup.view["events"], "context": setup.view["context"]},
        final=final, trace=run.trace, usage=Usage(**{**run.usage.model_dump(), "cost_usd": round(run.usage.cost_usd, 6),
                                                      "cost_usd_total": round(run.usage.cost_usd_total, 6), "latency_s": round(run.usage.latency_s, 4)}),
        ground_truth=gt, correct=final.verdict == gt.expected_decision,
        meta=Meta(mode="live", backend=client.backend.name, model=client.backend.model,
                  run_date=datetime.now(timezone.utc).strftime("%Y-%m-%d"), seed=seed),
    )
