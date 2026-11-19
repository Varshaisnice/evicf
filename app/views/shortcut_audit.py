"""Shortcut audit (spec 8.4): what simple non-AI rules score. Every number is read from site_data.json."""
from __future__ import annotations

import altair as alt
import pandas as pd
import streamlit as st

from components.table import html_table
from components.ui import needs_site_data, note, partial_label, rule_label, screen_header, text
from theme.tokens import current


def _real_table(rows: list[dict], with_stratum: bool, c: dict) -> pd.DataFrame:
    chosen = [r for r in rows if r["attacker_stratum"] == with_stratum]
    names = list(dict.fromkeys(r["rule"] for r in chosen))
    out = []
    for name in names:
        by_ip = {r["ip_mode"]: r for r in chosen if r["rule"] == name}
        out.append({c["rule"]: rule_label(name), c["raw"]: by_ip.get("raw", {}).get("f1"), c["anon"]: by_ip.get("anon", {}).get("f1"),
                    c["n"]: (by_ip.get("anon") or by_ip.get("raw") or {}).get("n")})
    return pd.DataFrame(out)


def _ladder(rows: list[dict], a: dict) -> tuple[pd.DataFrame, float, int, int]:
    """The context rules, with the event-only rules folded into one row (twins have identical events, so they all sit at chance)."""
    chosen = [r for r in rows if r.get("fit_on") == "synth_dev" and r.get("ip_mode") == "anon" and r.get("subset") == "test"]
    context_rule = lambda name: name[:2] in ("h.", "i.", "j1", "j2", "j3", "j4", "j5")  # noqa: E731
    events = [r for r in chosen if not context_rule(r["rule"])]
    ladder = [r for r in chosen if context_rule(r["rule"])]
    chance = events[0]["accuracy"] if events else 0.0
    table = []
    if events:
        low, high = min(r["accuracy"] for r in events), max(r["accuracy"] for r in events)
        table.append({"rule": a["syn_event_rules"].format(count=len(events)), "accuracy": high if low == high else (low + high) / 2})
    table += [{"rule": rule_label(r["rule"]), "accuracy": r["accuracy"]} for r in ladder]
    n = chosen[0]["n"] if chosen else 0
    return pd.DataFrame(table), chance, n, len(events)


def render() -> None:
    ui = text()
    a = ui["audit"]
    screen_header(a["title"], a["intro"])
    partial_label()
    data = needs_site_data()
    if data is None:
        return
    st.html(f'<div class="box highlight">{a["why"]}</div>')
    audit = data.get("shortcut_audit") or {}

    st.subheader(a["real_title"])
    choice = st.radio(a["stratum_label"], [True, False], horizontal=True, format_func=lambda x: a["stratum_with"] if x else a["stratum_without"], key="audit_stratum")
    c = a["cols"]
    table = _real_table(audit.get("real") or [], choice, c)
    for col in (c["raw"], c["anon"]):
        table[col] = table[col].map(lambda v: "" if v is None or v != v else f"{v:.3f}")
    html_table(table)
    note(a["real_note"].format(split=ui["labels"]["split_test"]))

    st.subheader(a["syn_title"])
    ladder, chance, n, _ = _ladder(audit.get("synthetic") or [], a)
    if ladder.empty:
        return
    order = ladder["rule"].tolist()
    tok = current()
    hover = alt.selection_point(on="pointerover", fields=["rule"], empty=False)
    bars = alt.Chart(ladder).mark_bar(cornerRadiusEnd=4, size=16).encode(
        x=alt.X("accuracy:Q", title=a["chart_x"], scale=alt.Scale(domain=[0, 1])),
        y=alt.Y("rule:N", sort=order, title=None, axis=alt.Axis(labelLimit=340)),
        color=alt.condition(hover, alt.value(tok["chart_secondary"]), alt.value(tok["chart_primary"])),
        tooltip=[alt.Tooltip("rule:N", title=a["syn_cols"]["rule"]), alt.Tooltip("accuracy:Q", title=a["syn_cols"]["accuracy"], format=".3f")]).add_params(hover)
    values = alt.Chart(ladder).mark_text(align="left", dx=4, color=tok["ink"]).encode(x="accuracy:Q", y=alt.Y("rule:N", sort=order), text=alt.Text("accuracy:Q", format=".3f"))
    chance_line = alt.Chart(pd.DataFrame({"x": [chance]})).mark_rule(color=tok["muted"], strokeDash=[4, 3]).encode(x="x:Q")
    chart = (bars + values + chance_line).properties(height=max(200, 30 * len(ladder)), background="transparent").configure_view(strokeWidth=0)
    chart = chart.configure_axis(labelColor=tok["muted"], titleColor=tok["muted"], gridColor=tok["chart_grid"], domainColor=tok["chart_grid"])
    st.altair_chart(chart, width="stretch")
    note(a["syn_note"].format(split=ui["labels"]["split_test"], n=n, chance=f"{chance:.3f}"))
    note(a["syn_explain"])
