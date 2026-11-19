"""Facts and limits: dataset, protocol, evaluation setup, required limitation wording, references (all marked unverified)."""
from __future__ import annotations

import streamlit as st

from components.ui import esc, fill, note, partial_label, rich, screen_header, text
from services import data_loader as dl


def render() -> None:
    c = dl.content("limits")
    screen_header(text()["nav"]["facts_limits"], c["intro"])
    partial_label()
    left, right = st.columns(2)
    with left:
        for section in c["sections"]:
            st.subheader(section["title"])
            st.html("<ul>" + "".join(f"<li>{rich(fill(i))}</li>" for i in section["items"]) + "</ul>")
    with right:
        st.subheader(c["limits_title"])
        rows = [(topic, line) for topic, line in dl.limitations() if topic not in c["skip_topics"]]
        st.html("".join(f'<div class="box"><h4>{esc(topic)}</h4>{esc(line.replace("`", ""))}</div>' for topic, line in rows))
        note(c["replay_note"])
        st.subheader(c["extra_title"])
        st.html("<ul>" + "".join(f"<li>{rich(i)}</li>" for i in c["extra"]) + "</ul>")

    st.subheader(c["cost_title"])
    meta = (dl.site_data() or {}).get("meta") or {}
    labels = text()["labels"]
    st.html(f'<div class="box">{esc(meta.get("cost_note", labels["cost_placeholder"]))}</div>')

    st.subheader(c["references_title"])
    note(c["references_note"])
    st.html("".join(f'<div class="box"><span class="chip warn">{esc(c["references_status"])}</span> {esc(ref)}<br><span class="note">{esc(use)}</span></div>' for ref, use in dl.references()))
