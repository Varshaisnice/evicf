"""What state is one event cell in, as the AGENT sees it? (ok | missing | blurred | conflict)

The corruption injector (data/corruption.py) produces three kinds of damage, and every part of the pipeline needs to tell them
apart: the Verifier (a claim about a blurred field is unsupported), the j5_abstain rule (it needs exact values), the mock agents,
and the metrics. Keeping the one definition here avoids four slightly different copies.

  missing   the value is null                                  (corruption mode "drop")
  blurred   a rounded / masked stand-in, e.g. "~+5 min", "well-known (<1024)", "a.b.c.x", "~10^3", "unknown-host"
  conflict  the value is shown but a note says a second sensor disagrees  (event.notes: "sensor-B reports dst_port=51234")
"""
from __future__ import annotations

import re
from typing import Any

from .schemas import Event, Scenario, parse_offset

NUMERIC_FIELDS = ("src_port", "dst_port", "duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes")
_BLUR_MARKERS = ("well-known", "ephemeral", "unknown-host", "unknown-time")
_MASKED_IP = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.x$")
_NOTE = re.compile(r"sensor-B reports (\w+)=")


def conflicting_fields(notes: list[str] | None) -> set[str]:
    return {m.group(1) for n in (notes or []) for m in [_NOTE.search(n)] if m}


def cell_state(field: str, value: Any, notes: list[str] | None = None) -> str:
    """State of one cell. `notes` are the event's notes (to detect a second-sensor conflict)."""
    if value is None:
        return "missing"
    if field == "timestamp":
        return "ok" if parse_offset(value) is not None or _is_absolute(value) else "blurred"
    if isinstance(value, str):
        if field in NUMERIC_FIELDS:
            return "blurred"  # a number field that holds text can only be a blurred stand-in
        if value.startswith("~") or any(m in value for m in _BLUR_MARKERS) or _MASKED_IP.match(value):
            return "blurred"
    if field in conflicting_fields(notes):
        return "conflict"
    return "ok"


def _is_absolute(value: Any) -> bool:
    return isinstance(value, str) and bool(re.match(r"^\d{4}-\d{2}-\d{2}", value))


def usable_int(value: Any) -> int | None:
    """The value as an int if it is an exact number, else None (missing or blurred)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value.strip()):
        return int(value)
    return None


def scenario_from_view(view: dict) -> Scenario:
    """Rebuild a (label-less) Scenario from an agent view dict, so rules written for Scenarios can run on what the agent saw."""
    events = [Event.from_dict({**e, "notes": list(e.get("notes", []))}) for e in view["events"]]
    return Scenario(scenario_id=view["scenario_id"], events=events, label="unknown", context=dict(view["context"]))
