"""The Verifier: plain code that checks what an agent CLAIMED against what it was SHOWN. No AI, no ground truth.

A claim (Citation) is "unsupported" when
  * it names an event or a field that does not exist, or a context key that is not visible (for example a record that was
    withheld, which the agent could only have guessed),
  * the value it states does not match what the case file shows, or
  * it states a precise value for a cell that is MISSING or BLURRED (the agent cannot know it; stating it is a made-up fact).
Quoting the blurred text itself ("well-known (<1024)") is fine: that is what the case file shows.

This is the machinery behind the "unsupported-claim rate" metric, and it runs on every system, baselines included.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ..cells import cell_state
from ..schemas import EVENT_FIELDS
from .models import Citation

_NO_VALUE = {"", "null", "none", "missing", "unknown", "n/a"}


@dataclass
class VerifierReport:
    ok: bool
    claims_checked: int
    unsupported_claims: list[str] = field(default_factory=list)
    details: list[dict[str, Any]] = field(default_factory=list)  # [{claim, reason}]

    def fixable_by_evidence(self) -> bool:
        """True if at least one problem is about a missing/blurred cell (requesting it could fix it)."""
        return any(d["reason"] in ("field_missing", "field_blurred") for d in self.details)


def _same(a: Any, b: Any) -> bool:
    if a == b:
        return True
    try:
        return float(a) == float(b)
    except (TypeError, ValueError):
        return str(a).strip() == str(b).strip()


def _is_part_of(claim: Any, actual: Any) -> bool:
    """Is `claim` a faithful quotation of (a part of) `actual`?

    Dicts: every quoted key must exist and be a faithful quotation of the real value (so quoting 2 of the 4 entries of a record is fine, but a
    changed or invented entry is not). Lists: every quoted element must be part of some real element. Scalars: equal (numbers compare as numbers).
    """
    if isinstance(claim, dict):
        return isinstance(actual, dict) and all(k in actual and _is_part_of(v, actual[k]) for k, v in claim.items())
    if isinstance(claim, list):
        return isinstance(actual, list) and all(any(_is_part_of(c, a) for a in actual) for c in claim)
    return _same(claim, actual)


LEGACY_TEXT_MATCH = False  # True reproduces the v1 behaviour (a quote must be a literal substring); kept only to measure the effect of the D30 fix


def _context_value_ok(claim: Any, actual: Any) -> bool:
    if claim is None:
        return True
    if LEGACY_TEXT_MATCH:
        text = json.dumps(actual, separators=(",", ":"), ensure_ascii=False)
        return _same(claim, actual) or json.dumps(claim, separators=(",", ":"), ensure_ascii=False) in text or (isinstance(claim, str) and claim in text)
    if _is_part_of(claim, actual):
        return True
    if isinstance(claim, (dict, list)):
        return False  # a structured quotation must match structurally; a text search would let altered values through
    # a short text (an id such as "CHG-123", a phrase) may be quoted from anywhere inside the record
    return str(claim) in json.dumps(actual, separators=(",", ":"), ensure_ascii=False)


def verify(view: dict[str, Any], citations: list[Citation], minimal_evidence_ids: list[str] | tuple[str, ...] = ()) -> VerifierReport:
    events = {e["event_id"]: e for e in view["events"]}
    context = view["context"]
    problems: list[tuple[str, str]] = []  # (claim text, reason code)

    for c in citations:
        if c.kind == "event":
            ev = events.get(c.event_id)
            if ev is None:
                problems.append((f"event {c.event_id} does not exist", "unknown_event"))
                continue
            if c.field not in EVENT_FIELDS:
                problems.append((f"{c.event_id}.{c.field}: no such field", "unknown_field"))
                continue
            shown, state = ev.get(c.field), cell_state(c.field, ev.get(c.field), ev.get("notes"))
            claimed_none = c.value is None or str(c.value).strip().lower() in _NO_VALUE
            if state == "missing":
                if not claimed_none:
                    problems.append((f"{c.event_id}.{c.field}: states {c.value!r} but the cell is missing", "field_missing"))
            elif state == "blurred":
                if not claimed_none and not _same(c.value, shown):
                    problems.append((f"{c.event_id}.{c.field}: states {c.value!r} but the cell is blurred ({shown!r})", "field_blurred"))
            elif not claimed_none and not _same(c.value, shown):
                problems.append((f"{c.event_id}.{c.field}: states {c.value!r} but the case file shows {shown!r}", "value_mismatch"))
        else:
            if c.key not in context:
                problems.append((f"context record {c.key!r} is not in the case file", "unknown_context_key"))
            elif not _context_value_ok(c.value, context[c.key]):
                problems.append((f"context record {c.key!r}: the stated value does not match the case file", "context_value_mismatch"))

    for eid in minimal_evidence_ids:
        if eid not in events:
            problems.append((f"minimal evidence names unknown event {eid}", "unknown_event"))

    n = len(citations) + len(list(minimal_evidence_ids))
    return VerifierReport(
        ok=not problems,
        claims_checked=n,
        unsupported_claims=[p[0] for p in problems],
        details=[{"claim": p[0], "reason": p[1]} for p in problems],
    )
