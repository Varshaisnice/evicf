"""The agent trace. The same code draws a run as it happens and a finished result, so a replay looks like the live run it came from."""
from __future__ import annotations

import json
from typing import Any

import streamlit as st

from components.ui import esc, short_event, text, verdict_tag


def _pretty_reply(reply: str) -> str:
    try:
        return json.dumps(json.loads(reply), indent=2, ensure_ascii=False)
    except (TypeError, ValueError):
        return reply or ""


def _call_title(ev: dict, pass_no: int, t: dict, ui: dict) -> str:
    name = ui["agents"].get(ev["agent"], ev["agent"])
    if ev["agent"] == "analyst":
        name = f"{name} ({t['pass_label'].format(n=pass_no)})"
    badge = ":orange-badge[CACHE]" if ev.get("cache_hit") else ":blue-badge[LIVE]"
    tokens = f"{ev.get('in_tokens', 0):,} in / {ev.get('out_tokens', 0):,} out"
    return f"**{name}** · {ev.get('latency_s', 0):.1f} s · {tokens} · {badge} · ${ev.get('cost_usd_total', 0):.4f} est."


def _note_row(ev: dict, t: dict) -> tuple[str, str]:
    kind = ev["type"]
    if kind == "verifier_result":
        bad = len(ev.get("unsupported_claims") or [])
        if ev.get("ok"):
            return "ok", "✓ Verifier: 0 unsupported claims"
        return "bad", f"✗ Verifier: {bad} unsupported claim(s)<br>" + "<br>".join(esc(c) for c in ev.get("unsupported_claims") or [])
    if kind == "evidence_requested":
        what = t["ev_field"].format(name=ev["name"], event=short_event(ev.get("event_id"))) if ev.get("kind") == "field" else t["ev_context"].format(name=ev["name"])
        result = t["ev_found"] if ev.get("found") else t["ev_not_found"]
        return "ask", f"Evidence request, round {esc(ev.get('round'))}: {esc(what)} (found: {esc(result)})"
    if kind == "revision":
        return "step", f"Revision {esc(ev.get('round'))}: {verdict_tag(ev.get('verdict_before'))} → {verdict_tag(ev.get('verdict_after'))}<br>{esc(ev.get('reason'))}"
    if kind == "final":
        return "gate", f"Decision → {verdict_tag(ev.get('verdict'))}"
    return "", ""


class TraceStream:
    """Adds one row per event. Give it an `st.empty()` slot; `waiting=True` keeps a visible pending row while a call is out."""

    def __init__(self, slot: Any, waiting: bool = True) -> None:
        self.slot, self.waiting = slot, waiting
        self.ui = text()
        self.t = self.ui["case_explorer"]
        self.box = slot.container()
        self.pending: Any = None
        self.passes = 0

    def handle(self, ev: dict) -> None:
        kind = ev.get("type")
        if kind == "case_started":
            self.slot.empty()  # a live run that fell back to its saved replay starts the trace again
            self.box = self.slot.container()
            self.pending, self.passes = None, 0
        elif kind == "call_started":
            if self.waiting:
                self.pending = self.box.empty()
                agent = self.ui["agents"].get(ev["agent"], ev["agent"])
                self.pending.html(f'<div class="tr wait">⏳ {esc(self.t["waiting"].format(agent=agent))}</div>')
        elif kind == "call_finished":
            self.passes += ev["agent"] == "analyst"
            target = self.pending.container() if self.pending is not None else self.box  # the row replaces its pending placeholder
            self.pending = None
            self._call_row(ev, target)
        else:
            css, body = _note_row(ev, self.t)
            if body:
                self.box.html(f'<div class="tr {css}">{body}</div>')

    def _call_row(self, ev: dict, target: Any) -> None:
        with target.expander(_call_title(ev, self.passes, self.t, self.ui)):
            extras = []
            if ev.get("reasoning_tokens"):
                extras.append(f"reasoning tokens: {ev['reasoning_tokens']:,}")
            if ev.get("repairs"):
                extras.append(f"JSON repairs: {ev['repairs']}")
            if extras:
                st.caption(" · ".join(extras))
            st.markdown("**Prompt**")
            st.code(ev.get("prompt", ""), language=None, wrap_lines=True, height=240)
            st.markdown("**JSON reply**")
            st.code(_pretty_reply(ev.get("response", "")), language="json", wrap_lines=True, height=240)


def render(trace: list[dict], slot: Any) -> None:
    stream = TraceStream(slot, waiting=False)
    for ev in trace:
        stream.handle(ev)
