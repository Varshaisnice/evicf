"""The what-if panel (FR-08). Always labelled model-reported: nothing here was re-run on an edited case (decision D21)."""
from __future__ import annotations

import streamlit as st

from components.ui import esc, note, text, verdict_tag


def render(result: dict) -> None:
    t = text()["case_explorer"]
    final = result["final"]
    rows = final.get("counterfactuals") or []
    st.html(f'<span class="chip warn wrap">{esc(t["cf_label"])}</span>')
    note(t["cf_note"])
    if not rows:
        st.info(t["cf_none"])
        return
    c = t["cf_cols"]
    body = "".join(
        f'<tr><td>{esc(r["factor"])}</td><td>{esc(r["changed_to"])}</td><td>{verdict_tag(r["verdict"])}</td>'
        f'<td>{esc(t["cf_yes"] if r["flipped"] else t["cf_no"])}</td></tr>' for r in rows)
    st.html(f'<div class="ev-wrap"><table class="ev"><thead><tr><th>{esc(c["factor"])}</th><th>{esc(c["changed_to"])}</th>'
            f'<th>{esc(c["verdict"])}</th><th>{esc(c["flipped"])}</th></tr></thead><tbody>{body}</tbody></table></div>')
    stab = final.get("stability") or {}
    note(t["cf_stability"].format(variants=len(rows), flips=sum(1 for r in rows if r["flipped"]),
                                  tested=stab.get("perturbations_tested", 0), pflips=stab.get("flips", 0)))
