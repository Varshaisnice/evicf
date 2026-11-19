"""Overview: the problem in one line, the three verdicts, how a case flows, and what was measured."""
from __future__ import annotations

import streamlit as st

from components.ui import esc, fill, go, partial_label, rich, screen_header, text
from services import data_loader as dl


def render() -> None:
    c = dl.content("overview")
    meta = (dl.site_data() or {}).get("meta") or {}
    screen_header(meta.get("project_title", "EviCF"), c["intro"])
    partial_label()
    st.markdown(f"#### {c['problem']}")

    st.subheader(c["verdicts_title"])
    verdicts = dl.content("verdicts")
    cards = "".join(
        f'<div><div class="verdict {v}">{esc(info["icon"])} {v}<small>{esc(info["wording"])}</small>'
        f'<small style="color:var(--muted);margin-top:.25rem">{esc(info["meaning"])}</small></div></div>' for v, info in verdicts.items())
    st.html(f'<div class="cards">{cards}</div>')

    st.subheader(c["how_title"])
    steps = []
    for i, s in enumerate(c["flow"]):
        if i:
            steps.append('<span class="ar">→</span>')
        css = {"ai": "ai", "code": "code"}.get(s["kind"], "")
        inner = f'{esc(s["name"])}<small>{rich(s["sub"])}</small>'
        if s.get("stage"):  # a real link, so it works from the keyboard as well as the mouse
            steps.append(f'<a class="st {css}" href="pipeline?stage={esc(s["stage"])}" target="_self">{inner}</a>')
        else:
            steps.append(f'<div class="st {css}">{inner}</div>')
    st.html(f'<div class="flow">{"".join(steps)}</div><p class="note">{esc(c["how_note"])}</p>')

    st.subheader(c["status_title"])
    st.html(f'<p>{rich(fill(c["status_sentence"]))}</p>')
    claim = (dl.site_data() or {}).get("claim_test") or {}
    slices = text()["results"]["claim_slices"]
    st.html('<div class="claim">' + "".join(f'<span class="chip warn">{esc(slices.get(k, k))}: {esc(v.get("verdict"))}</span>' for k, v in claim.items()) + "</div>")
    st.html("<ul>" + "".join(f"<li>{rich(line)}</li>" for line in c["findings"]) + "</ul>")

    left, right, _ = st.columns([2, 2, 4])
    if left.button(c["cta"], type="primary", width="stretch"):
        go("case_explorer")
    if right.button(c["cta_results"], width="stretch"):
        go("results")
