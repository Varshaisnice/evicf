"""The case file: the events table and the context card, exactly as the agent sees them.

Damaged cells carry text or an icon as well as a style, so nothing depends on colour alone (NFR-05). Evidence returned by the log store is
laid over the view, because the saved `view` holds what the agent saw before any request.
"""
from __future__ import annotations

import json
from collections import Counter
from typing import Any, Iterable, Optional

from components.ui import esc, short_event, text
from services import pipeline_adapter as pa

FIELDS = ("timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes")


def overlays(evidence_events: Iterable[dict]) -> dict:
    """{(event_id, field) or ("context", name): (value, round)} from the evidence_requested events that found something."""
    out: dict = {}
    for e in evidence_events:
        if e.get("found"):
            key = (e.get("event_id"), e["name"]) if e.get("kind") == "field" else ("context", e["name"])
            out[key] = (e.get("returned_value"), e.get("round"))
    return out


def _cell(event: dict, field: str, over: dict, t: dict) -> str:
    if (event["event_id"], field) in over:
        value, round_no = over[(event["event_id"], field)]
        return f'<span class="c-ret" title="{esc(t["returned_title"].format(round=round_no))}">✓ {esc(value)}</span>'
    value, notes = event.get(field), event.get("notes")
    state = pa.cell_state(field, value, notes)
    if state == "missing":
        return f'<span class="c-miss">{esc(t["legend_missing"])}</span>'
    if state == "blurred":
        return f'<span class="c-blur" title="{esc(t["legend_blurred"])}">{esc(value)}</span>'
    if state == "conflict":
        second = pa.conflict_values(notes).get(field, "")
        label = esc(t["conflict_second"].format(value=second))
        return f'<span class="c-conf" title="{label}">⚠ {esc(value)}<small>{label}</small></span>'
    return esc(value)


def cell_counts(view: dict) -> Counter:
    counts: Counter = Counter()
    for event in view.get("events", []):
        for field in FIELDS:
            counts[pa.cell_state(field, event.get(field), event.get("notes"))] += 1
    return counts


def events_html(view: dict, minimal_ids: Iterable[str] = (), evidence: Iterable[dict] = ()) -> str:
    t = text()["case_explorer"]
    h = t["headers"]
    over, minimal = overlays(evidence), set(minimal_ids)
    head = "".join(f"<th>{esc(h[k])}</th>" for k in ("event", "src", "dst", "proto", "packets", "bytes"))
    rows = []
    for e in view.get("events", []):
        def c(field: str) -> str:
            return _cell(e, field, over, t)

        other_notes = [n for n in (e.get("notes") or []) if not pa.conflict_values([n])]
        extra = "".join(f'<span class="sub evnote">{esc(n)}</span>' for n in other_notes)
        rows.append(
            f'<tr class="{"min" if e["event_id"] in minimal else ""}">'
            f'<td><span class="id">{esc(short_event(e["event_id"]))}</span><span class="sub">{c("timestamp")}</span>{extra}</td>'
            f'<td>{c("src_ip")}<span class="sub">{c("src_port")}</span></td>'
            f'<td>{c("dst_ip")}<span class="sub">{c("dst_port")}</span></td>'
            f'<td>{c("protocol")}<span class="sub">{c("duration_us")}</span></td>'
            f'<td>{c("fwd_pkts")}<span class="sub">{c("bwd_pkts")}</span></td>'
            f'<td>{c("fwd_bytes")}<span class="sub">{c("bwd_bytes")}</span></td></tr>'
        )
    return f'<div class="ev-wrap"><table class="ev cells"><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


def legend_html(view: dict) -> str:
    t = text()["case_explorer"]
    n = cell_counts(view)
    items = [
        f'<span class="c-miss">{esc(t["legend_missing"])}</span>',
        f'<span class="c-blur">{esc(t["legend_blurred"])}</span>',
        f'<span class="c-conf">⚠ {esc(t["legend_conflict"])}</span>',
        f'<span class="c-ret">✓ {esc(t["legend_returned"])}</span>',
    ]
    line = t["sufficiency"].format(ok=n["ok"], blurred=n["blurred"], conflict=n["conflict"], missing=n["missing"])
    return f'<div class="legend">{"".join(items)}</div><p class="note">{esc(line)}</p>'


def _pretty(value: Any) -> str:
    return json.dumps(value, indent=1, ensure_ascii=False, default=str)


def context_html(context: dict, evidence: Iterable[dict] = (), changed_key: Optional[str] = None) -> str:
    """The paperwork. An empty list and a missing key read differently on purpose (spec 8.2): checked and empty, versus unknown."""
    t = text()["case_explorer"]
    over = overlays(evidence)
    types = context.get("record_types_available") or []
    rows = []
    for key, value in context.items():
        if key == "record_types_available":
            continue
        css = " changed" if key == changed_key else ""
        if isinstance(value, list) and not value:
            rows.append(f'<div class="row{css}"><b>{esc(key)}</b>: []  {esc(t["empty_list"])}</div>')
        elif isinstance(value, (dict, list)):
            rows.append(f'<details class="{css.strip()}"><summary>{esc(key)}</summary><pre>{esc(_pretty(value))}</pre></details>')
        else:
            rows.append(f'<div class="row{css}"><b>{esc(key)}</b>: {esc(value)}</div>')
    for key in types:
        if key in context:
            continue
        if ("context", key) in over:
            value, round_no = over[("context", key)]
            rows.append(f'<details open><summary><span class="c-ret">✓ {esc(key)}</span>: {esc(t["returned_key"].format(round=round_no))}</summary><pre>{esc(_pretty(value))}</pre></details>')
        else:
            rows.append(f'<div class="row"><b>{esc(key)}</b>: {esc(t["unknown_key"])}</div>')
    if not types and len(rows) <= 1:
        rows.append(f'<div class="row">{esc(t["no_records"])}</div>')
    return f'<div class="ctx">{"".join(rows)}</div>'
