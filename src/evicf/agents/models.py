"""Typed data for the agents and for the CaseResult contract (docs/INTERFACE_SPEC.md is the human-readable twin of this file).

Three groups:
  1. what each LLM agent must reply with (AnalystOutput, CounterfactualOutput, RequesterOutput, Baseline*Output). They are
     LENIENT on purpose (unknown keys ignored, verdicts upper-cased) because models are sloppy; the pipeline still validates the
     parts it relies on.
  2. the trace events delivered to `on_event` and saved inside every CaseResult.
  3. the CaseResult itself. `schema_version` must be bumped when a field is removed or changes meaning; adding a field is allowed.
"""
from __future__ import annotations

from typing import Annotated, Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator

SCHEMA_VERSION = 1
Verdict = Literal["ALERT", "BENIGN", "ABSTAIN"]
System = Literal["evicf", "baseline_single", "baseline_conf", "evicf_nocf"]  # evicf_nocf = ablation: EviCF without the Counterfactual step (EVAL_PLAN section 4)
IpMode = Literal["raw", "anon"]
AGENTS = ("analyst", "counterfactual", "requester", "baseline_single", "baseline_conf")


class _Lenient(BaseModel):
    model_config = ConfigDict(extra="ignore")


def _upper(v: Any) -> Any:
    return v.strip().upper() if isinstance(v, str) else v


# ---------------------------------------------------------------------------------------------------------------------
# 1. agent outputs
# ---------------------------------------------------------------------------------------------------------------------
class Citation(_Lenient):
    """One claim the model makes about the data it was shown."""

    kind: Literal["event", "context"]
    event_id: Optional[str] = None
    field: Optional[str] = None  # event field name (for kind == "event")
    key: Optional[str] = None  # top-level context key (for kind == "context")
    value: Any = None

    @model_validator(mode="after")
    def _complete(self) -> "Citation":
        if self.kind == "event" and not (self.event_id and self.field):
            raise ValueError("an event citation needs event_id and field")
        if self.kind == "context" and not self.key:
            raise ValueError("a context citation needs key")
        return self


class Hypothesis(_Lenient):
    kind: Literal["benign", "malicious"]
    explanation: str = ""

    @field_validator("kind", mode="before")
    @classmethod
    def _lower(cls, v: Any) -> Any:
        return v.strip().lower() if isinstance(v, str) else v


class Gap(_Lenient):
    """Something the agent cannot see but needs. `kind` field = an event field, context = a context record type."""

    kind: Literal["field", "context"]
    name: str
    event_id: Optional[str] = None
    why: str = ""
    blocking: bool = True


class AnalystOutput(_Lenient):
    narrative: str = ""
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    verdict: Verdict
    rationale: str = ""
    citations: list[Citation] = Field(default_factory=list)
    gaps: list[Gap] = Field(default_factory=list)

    _v = field_validator("verdict", mode="before")(_upper)


class CounterfactualItem(_Lenient):
    factor: str
    changed_to: str
    verdict: Verdict  # what the verdict would be if the change were true
    plausible: bool = True  # could this change be true given what is visible (and unknown)?

    _v = field_validator("verdict", mode="before")(_upper)


class Perturbation(_Lenient):
    detail: str  # an IRRELEVANT detail that was changed
    verdict: Verdict

    _v = field_validator("verdict", mode="before")(_upper)


class CounterfactualOutput(_Lenient):
    counterfactuals: list[CounterfactualItem] = Field(default_factory=list)
    minimal_evidence_event_ids: list[str] = Field(default_factory=list)
    perturbations: list[Perturbation] = Field(default_factory=list)


class RequestItem(_Lenient):
    kind: Literal["field", "context"]
    name: str
    event_id: Optional[str] = None
    reason: str = ""


class RequesterOutput(_Lenient):
    requests: list[RequestItem] = Field(default_factory=list)  # most useful first


class BaselineSingleOutput(_Lenient):
    verdict: Verdict
    rationale: str = ""
    citations: list[Citation] = Field(default_factory=list)

    _v = field_validator("verdict", mode="before")(_upper)


class BaselineConfOutput(_Lenient):
    verdict: Literal["ALERT", "BENIGN"]
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = ""
    citations: list[Citation] = Field(default_factory=list)

    _v = field_validator("verdict", mode="before")(_upper)


# ---------------------------------------------------------------------------------------------------------------------
# 2. trace events (what on_event receives; also stored in CaseResult.trace)
# ---------------------------------------------------------------------------------------------------------------------
class CaseStarted(BaseModel):
    type: Literal["case_started"] = "case_started"
    scenario_id: str
    system: str
    condition: dict[str, Any]


class CallStarted(BaseModel):
    type: Literal["call_started"] = "call_started"
    agent: str


class CallFinished(BaseModel):
    type: Literal["call_finished"] = "call_finished"
    agent: str
    prompt: str
    response: str
    in_tokens: int
    out_tokens: int
    latency_s: float
    cache_hit: bool
    cost_usd: float  # what this run paid (0 for a cache hit or the mock backend)
    cost_usd_total: float = 0.0  # what the call costs at list price, cache hit or not (additive)
    repairs: int = 0  # JSON repair retries (additive)
    reasoning_tokens: int = 0  # hidden-reasoning part of out_tokens (additive; 0 for the mock backend)


class EvidenceRequested(BaseModel):
    type: Literal["evidence_requested"] = "evidence_requested"
    kind: Literal["field", "context"]
    name: str
    event_id: Optional[str] = None
    round: int
    returned_value: Any = None
    found: bool = True  # additive: False when the request named something that does not exist


class VerifierResult(BaseModel):
    type: Literal["verifier_result"] = "verifier_result"
    ok: bool
    unsupported_claims: list[str] = Field(default_factory=list)
    details: list[dict[str, Any]] = Field(default_factory=list)  # additive: [{claim, reason}]


class Revision(BaseModel):
    type: Literal["revision"] = "revision"
    round: int
    verdict_before: Verdict
    verdict_after: Verdict
    reason: str


class FinalEvent(BaseModel):
    type: Literal["final"] = "final"
    verdict: Verdict


TraceEvent = Annotated[
    Union[CaseStarted, CallStarted, CallFinished, EvidenceRequested, VerifierResult, Revision, FinalEvent],
    Field(discriminator="type"),
]
trace_adapter: TypeAdapter = TypeAdapter(TraceEvent)

EVENT_TYPES = ("case_started", "call_started", "call_finished", "evidence_requested", "verifier_result", "revision", "final")


# ---------------------------------------------------------------------------------------------------------------------
# 3. CaseResult
# ---------------------------------------------------------------------------------------------------------------------
class Condition(BaseModel):
    ip_mode: IpMode
    corruption_level: float
    time_mode: Literal["relative"] = "relative"
    context_withheld: bool = False
    prompt_hashes: dict[str, str] = Field(default_factory=dict)


class View(BaseModel):
    events: list[dict[str, Any]]
    context: dict[str, Any]


class CounterfactualRow(BaseModel):
    factor: str
    changed_to: str
    verdict: Verdict
    flipped: bool


class Stability(BaseModel):
    perturbations_tested: int = 0
    flips: int = 0


class RequestedEvidence(BaseModel):
    kind: Literal["field", "context"]
    name: str
    event_id: Optional[str] = None
    round: int
    returned_value: Any = None
    found: bool = True


class RevisionRow(BaseModel):
    round: int
    verdict_before: Verdict
    verdict_after: Verdict
    reason: str


class Final(BaseModel):
    verdict: Verdict
    rationale: str = ""
    minimal_evidence_event_ids: list[str] = Field(default_factory=list)
    counterfactuals: list[CounterfactualRow] = Field(default_factory=list)
    stability: Stability = Field(default_factory=Stability)
    requested_evidence: list[RequestedEvidence] = Field(default_factory=list)
    rounds: int = 1  # analysis passes = 1 + evidence rounds used
    revision_history: list[RevisionRow] = Field(default_factory=list)
    unsupported_claims: list[str] = Field(default_factory=list)
    # additive
    analyst_verdict: Optional[Verdict] = None
    gate_reasons: list[str] = Field(default_factory=list)
    confidence: Optional[float] = None
    claims_made: int = 0


class Usage(BaseModel):
    calls: int = 0
    in_tokens: int = 0
    out_tokens: int = 0
    reasoning_tokens: int = 0  # part of out_tokens that was hidden reasoning (additive)
    cost_usd: float = 0.0
    cost_usd_total: float = 0.0
    cache_hits: int = 0
    latency_s: float = 0.0


class GroundTruth(BaseModel):
    label: str
    family: Optional[str] = None
    expected_decision: Verdict
    decisive_context_keys: list[str] = Field(default_factory=list)
    twin_id: Optional[str] = None
    differs_in: Optional[str] = None
    # additive
    source: str = "cic"
    template: Optional[str] = None
    decisive_event_fields: list[str] = Field(default_factory=list)
    corrupted_cells: list[dict[str, Any]] = Field(default_factory=list)


class Meta(BaseModel):
    mode: Literal["live", "replay"] = "live"
    backend: str = "mock"
    model: str = ""
    run_date: str = ""
    seed: int = 42
    fallback: Optional[str] = None


class CaseResult(BaseModel):
    schema_version: int = SCHEMA_VERSION
    scenario_id: str
    system: System
    condition: Condition
    view: View
    final: Final
    trace: list[dict[str, Any]] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)
    ground_truth: GroundTruth
    correct: bool
    meta: Meta = Field(default_factory=Meta)
