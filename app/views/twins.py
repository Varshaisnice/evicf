"""Twin pairs (FR-17): identical events, one differing paperwork entry, opposite truth. Everything about the truth waits for the reveal."""
from __future__ import annotations

from typing import Optional

import streamlit as st

from components import events_table
from components.ui import esc, go, note, partial_label, screen_header, system_label, text, verdict_tag
from services import data_loader as dl


def _same_events(a: dict, b: dict) -> bool:
    def strip(view: dict) -> list[dict]:
        return [{k: v for k, v in e.items() if k != "event_id"} for e in view["events"]]

    return strip(a["view"]) == strip(b["view"])


def _changed_key(a: dict, b: dict) -> Optional[str]:
    ca, cb = a["view"]["context"], b["view"]["context"]
    for key in sorted(set(ca) | set(cb)):
        if ca.get(key) != cb.get(key):
            return key
    return None


def _open_case(case: dict) -> None:
    st.session_state.update(ce_ready=True, ce_demo=None, ce_mode="Replay", ce_source="synthetic", ce_case=case["scenario_id"],
                            ce_system="evicf", ce_ip="anon", ce_level=0.0, ce_withheld=False)
    go("case_explorer")


def _side(case: dict, title: str, changed: Optional[str], revealed: bool, t: dict, key: str) -> None:
    st.markdown(f"**{title}**")
    st.html(events_table.events_html(case["view"]))
    st.html(events_table.context_html(case["view"]["context"], changed_key=changed if revealed else None))
    if revealed:
        g = case["ground_truth"]
        st.html(f'<div class="box highlight">{esc(t["truth_line"].format(label=str(g["label"]).capitalize()))} {verdict_tag(g["expected_decision"])}</div>')
        rows = ""
        for system in ("evicf", "baseline_single"):
            entry = dl.index_verdict(case["scenario_id"], system)
            if entry:
                rows += f"<tr><td>{esc(system_label(system))}</td><td>{verdict_tag(entry['verdict'])}</td></tr>"
        st.html(f'<div class="box"><h4>{esc(t["systems_title"])}</h4><table class="cmp">{rows}</table></div>')
    if st.button(t["open"], key=key):
        _open_case(case)


def render() -> None:
    ui = text()
    t = ui["twins"]
    screen_header(t["title"], t["intro"])
    partial_label()
    pairs = dl.twin_pairs()
    if not pairs:
        st.warning(t["no_pairs"])
        return
    index = st.selectbox(t["pick"], range(len(pairs)), format_func=lambda i: t["option"].format(n=i + 1), key="twin_pick")
    a, b = pairs[index]["members"]
    if st.session_state.get("twin_last") != index:
        st.session_state["twin_last"] = index
        st.session_state["twin_reveal"] = False
    note(f'{t["note"]} {t["same_events"] if _same_events(a, b) else t["diff_events"]}')
    revealed = st.toggle(t["reveal"], key="twin_reveal")
    if not revealed:
        note(t["hint"])
    changed = _changed_key(a, b)
    if revealed:
        factor = a["ground_truth"].get("differs_in")
        st.html(f'<div class="box highlight"><h4>{esc(t["why_title"])}</h4><b>{esc(ui["factors"].get(factor, factor))}.</b> {esc(ui["factor_why"].get(factor, ""))}<br>'
                f'{esc(t["differs_key"].format(key=changed))}</div>')
    left, right = st.columns(2)
    with left:
        _side(a, t["left"], changed, revealed, t, "twin_open_a")
    with right:
        _side(b, t["right"], changed, revealed, t, "twin_open_b")
