"""Core data types. Plain dataclasses (no heavy deps) so the data layer is easy to test.

Ground truth (label, attack_family) lives ONLY on Scenario and is never exposed through
`Scenario.agent_view()`, so it cannot leak into an LLM prompt by accident.
"""
from __future__ import annotations

import copy
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Optional

TIME_MODES = ("relative", "absolute")
_ABSOLUTE_TS = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$")
_OFFSET = re.compile(r"^([+-])(\d{2,}):(\d{2}):(\d{2})$")


def is_absolute_timestamp(value: Any) -> bool:
    return isinstance(value, str) and bool(_ABSOLUTE_TS.match(value))


def format_offset(seconds: int) -> str:
    """200 -> '+00:03:20'; -90 -> '-00:01:30'."""
    sign = "-" if seconds < 0 else "+"
    s = abs(int(seconds))
    return f"{sign}{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def parse_offset(value: Any) -> Optional[int]:
    """'+00:03:20' -> 200 seconds. Returns None for anything that is not an exact offset string."""
    m = _OFFSET.match(value) if isinstance(value, str) else None
    if not m:
        return None
    secs = int(m[2]) * 3600 + int(m[3]) * 60 + int(m[4])
    return -secs if m[1] == "-" else secs

EVENT_FIELDS = (
    "timestamp",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "duration_us",
    "fwd_pkts",
    "bwd_pkts",
    "fwd_bytes",
    "bwd_bytes",
)


@dataclass
class Event:
    event_id: str
    timestamp: Any = None
    src_ip: Any = None
    src_port: Any = None
    dst_ip: Any = None
    dst_port: Any = None
    protocol: Any = None
    duration_us: Any = None
    fwd_pkts: Any = None
    bwd_pkts: Any = None
    fwd_bytes: Any = None
    bwd_bytes: Any = None
    notes: list[str] = field(default_factory=list)  # e.g. conflicting second-sensor reports

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Event":
        return cls(**d)

    def missing_fields(self) -> list[str]:
        return [f for f in EVENT_FIELDS if getattr(self, f) is None]


@dataclass
class Scenario:
    scenario_id: str
    events: list[Event]
    label: str  # "malicious" | "benign"  (ground truth)
    attack_family: Optional[str] = None  # ground truth, for held-out-family analysis
    context: dict[str, Any] = field(default_factory=dict)  # roles, policies, approved changes

    # --- ground truth for the synthetic "twin" scenarios (all hidden from agents; see agent_view) ---
    source: str = "cic"  # "cic" (real flows) | "synthetic" (real flows + generated context)
    template: Optional[str] = None  # which of the 5 designs produced it
    twin_id: Optional[str] = None  # shared by the two scenarios of a pair (identical events, opposite truth)
    expected_decision: Optional[str] = None  # "ALERT" | "BENIGN": the correct verdict GIVEN the context
    decisive_context_keys: list[str] = field(default_factory=list)  # context keys the verdict depends on
    irrelevant_context_keys: list[str] = field(default_factory=list)  # distractors that must not change it
    differs_in: Optional[str] = None  # the ONE contextual factor that differs between the twins

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "label": self.label,
            "attack_family": self.attack_family,
            "context": self.context,
            "events": [e.to_dict() for e in self.events],
            "source": self.source,
            "template": self.template,
            "twin_id": self.twin_id,
            "expected_decision": self.expected_decision,
            "decisive_context_keys": list(self.decisive_context_keys),
            "irrelevant_context_keys": list(self.irrelevant_context_keys),
            "differs_in": self.differs_in,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Scenario":
        # .get() with defaults: JSONL written before these fields existed still loads
        return cls(
            scenario_id=d["scenario_id"],
            label=d["label"],
            attack_family=d.get("attack_family"),
            context=d.get("context", {}),
            events=[Event.from_dict(e) for e in d["events"]],
            source=d.get("source", "cic"),
            template=d.get("template"),
            twin_id=d.get("twin_id"),
            expected_decision=d.get("expected_decision"),
            decisive_context_keys=list(d.get("decisive_context_keys", [])),
            irrelevant_context_keys=list(d.get("irrelevant_context_keys", [])),
            differs_in=d.get("differs_in"),
        )

    def agent_view(self, time_mode: str = "relative") -> dict[str, Any]:
        """What an agent is allowed to see: events + context, never the label.

        time_mode "relative" (default): each timestamp becomes its offset from the scenario's first
        event ('+00:03:20'), so the date, weekday and clock time are not visible (the calendar date was
        a shortcut). "absolute" shows the raw timestamps and is for DEBUGGING only.
        """
        if time_mode not in TIME_MODES:
            raise ValueError(f"time_mode must be one of {TIME_MODES}")
        scn = to_relative_time(self) if time_mode == "relative" else self
        return {
            "scenario_id": scn.scenario_id,
            "context": scn.context,
            "events": [e.to_dict() for e in scn.events],
        }


def to_relative_time(scn: Scenario) -> Scenario:
    """Copy of `scn` whose absolute timestamps are replaced by offsets from the FIRST event.

    Idempotent: timestamps that are already offsets (or blurred, or missing) are left alone, so it is safe
    to call on a scenario that is already in the relative frame. It must run BEFORE corruption: once the first
    event's timestamp is dropped or blurred there is no reference left, so we refuse instead of guessing.
    """
    out = copy.deepcopy(scn)
    absolute = [e for e in out.events if is_absolute_timestamp(e.timestamp)]
    if not absolute:
        return out
    first = out.events[0]
    if not is_absolute_timestamp(first.timestamp):
        raise ValueError("first event has no absolute timestamp; convert to relative time before corrupting")
    fmt = lambda s: datetime.strptime(s.replace("T", " "), "%Y-%m-%d %H:%M:%S")  # noqa: E731
    t0 = fmt(first.timestamp)
    for e in absolute:
        e.timestamp = format_offset(round((fmt(e.timestamp) - t0).total_seconds()))
    return out


@dataclass
class CorruptionRecord:
    """One corrupted cell. Used to score whether the Evidence Requester asked for the right field."""

    event_id: str
    field: str
    mode: str  # drop | blur | conflict
    original: Any
    observed: Any
