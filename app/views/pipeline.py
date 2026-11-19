"""Pipeline explorer (FR-16): clickable stages with plain words and an analogy."""
from __future__ import annotations

import streamlit as st

from components.ui import esc, screen_header, text
from services import data_loader as dl


def render() -> None:
    c = dl.content("pipeline")
    screen_header(text()["nav"]["pipeline"], c["intro"])
    stages = c["stages"]
    keys = list(stages)
    asked = st.query_params.get("stage")
    if asked in stages:  # a click on the Overview diagram
        st.session_state["pipeline_stage"] = asked
        del st.query_params["stage"]
    current = st.session_state.get("pipeline_stage", keys[0])
    for col, key in zip(st.columns(len(keys)), keys):
        kind = c["kind_ai"] if stages[key]["kind"] == "ai" else c["kind_code"]
        if col.button(stages[key]["name"], key=f"stage_{key}", type="primary" if key == current else "secondary", width="stretch", help=kind):
            st.session_state["pipeline_stage"] = current = key
            st.rerun()

    s = stages[current]
    labels = c["labels"]
    kind = c["kind_ai"] if s["kind"] == "ai" else c["kind_code"]
    st.subheader(s["name"])
    st.html(f'<span class="chip {"accent" if s["kind"] == "ai" else ""}">{esc(kind)}</span>')
    left, right = st.columns(2)
    with left:
        st.html(f'<div class="box"><h4>{esc(labels["does"])}</h4>{esc(s["does"])}</div>'
                f'<div class="box"><h4>{esc(labels["analogy"])}</h4>{esc(s["analogy"])}</div>')
    with right:
        note = s.get("note") or ((dl.site_data() or {}).get("meta") or {}).get(s.get("note_from_data"), "")
        st.html(f'<div class="box"><h4>{esc(labels["gets"])}</h4>{esc(s["gets"])}</div>'
                f'<div class="box"><h4>{esc(labels["gives"])}</h4>{esc(s["gives"])}</div>'
                f'<div class="box highlight"><h4>{esc(labels["note"])}</h4>{esc(note)}</div>')
    if s.get("rules"):
        st.markdown(f"**{s['rules_title']}**")
        st.html("<ul>" + "".join(f"<li>{esc(r)}</li>" for r in s["rules"]) + "</ul>")
