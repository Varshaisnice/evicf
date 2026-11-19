"""Calls, tokens, cost and cache hits for this case and for the session (FR-12). Every cost is labelled estimated."""
from __future__ import annotations

import streamlit as st

from components.ui import note, text
from services import data_loader as dl

SESSION_KEY = "ce_session"


def empty_session() -> dict:
    return {"runs": 0, "calls": 0, "in_tokens": 0, "out_tokens": 0, "cache_hits": 0, "cost_total": 0.0, "new_spend": 0.0}


def record(result: dict) -> None:
    """Add one finished run to the session totals."""
    s = st.session_state.setdefault(SESSION_KEY, empty_session())
    u = result["usage"]
    s["runs"] += 1
    s["calls"] += u["calls"]
    s["in_tokens"] += u["in_tokens"]
    s["out_tokens"] += u["out_tokens"]
    s["cache_hits"] += u["cache_hits"]
    s["cost_total"] += u["cost_usd_total"]
    if result["meta"]["mode"] == "live":
        s["new_spend"] += u["cost_usd"]


def render(result: dict) -> None:
    ui = text()
    t = ui["case_explorer"]
    u = result["usage"]
    s = st.session_state.get(SESSION_KEY) or empty_session()
    left, right = st.columns(2)
    with left:
        st.markdown(f"**{t['use_case']}**")
        a, b, c = st.columns(3)
        a.metric(t["use_calls"], f"{u['calls']:,}")
        b.metric(t["use_tokens"], f"{u['in_tokens']:,} / {u['out_tokens']:,}")
        c.metric(t["use_cache"], f"{u['cache_hits']:,}")
        a, b, c = st.columns(3)
        a.metric(t["use_cost"], f"${u['cost_usd_total']:.4f}")
        b.metric(t["use_cost_run"], f"${u['cost_usd']:.4f}")
        c.metric(t["use_time"], f"{u['latency_s']:.1f}")
    with right:
        st.markdown(f"**{t['use_session']}**")
        a, b, c = st.columns(3)
        a.metric(t["use_runs"], f"{s['runs']:,}")
        b.metric(t["use_calls"], f"{s['calls']:,}")
        c.metric(t["use_cache"], f"{s['cache_hits']:,}")
        a, b, c = st.columns(3)
        a.metric(t["use_tokens"], f"{s['in_tokens']:,} / {s['out_tokens']:,}")
        b.metric(t["use_cost"], f"${s['cost_total']:.4f}")
        c.metric(t["use_new_spend"], f"${s['new_spend']:.4f}")
    if result["meta"]["mode"] == "replay":
        note(t["use_note_replay"])
    meta = (dl.site_data() or {}).get("meta") or {}
    note(f"{ui['labels']['estimated']}. {meta.get('cost_note', ui['labels']['cost_placeholder'])}")
