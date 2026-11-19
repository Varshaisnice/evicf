"""Entry point: page setup, the navigation list, the global footer and the safety net around every screen.

Run from the repository root:  python -m streamlit run app\\main.py
To add a screen: write app/views/name.py with a render() function and add one line to NAV.
"""
from __future__ import annotations

import logging
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))

from components import ui  # noqa: E402
from services import data_loader as dl  # noqa: E402
from settings import FEATURES  # noqa: E402
from theme.tokens import stylesheet, theme  # noqa: E402
from views import case_explorer, facts_limits, overview, pipeline, results, shortcut_audit, twins  # noqa: E402

NAV = [
    ("overview", overview.render, ":material/home:"),
    ("pipeline", pipeline.render, ":material/account_tree:"),
    ("case_explorer", case_explorer.render, ":material/search:"),
    ("twins", twins.render, ":material/compare:"),
    ("results", results.render, ":material/monitoring:"),
    ("shortcut_audit", shortcut_audit.render, ":material/rule:"),
    ("facts_limits", facts_limits.render, ":material/info:"),
]

# Streamlit forgets a widget's value when its screen is not drawn. Keeping these makes the Case Explorer survive a visit to another screen.
KEEP = ("dark_mode", "ce_ready", "ce_demo", "ce_source", "ce_case", "ce_mode", "ce_level", "ce_ip", "ce_withheld", "ce_system", "ce_paid", "ce_reveal", "large_text")


def guarded(view):
    """Wrap a screen so that an unexpected problem shows a plain message, never a stack trace (FR-13)."""

    def page() -> None:
        try:
            view()
        except Exception:  # noqa: BLE001  (Streamlit's own rerun and page-switch signals are not Exceptions, so they pass through)
            logging.getLogger("evicf.app").exception("screen failed")
            st.error(ui.text()["errors"]["unexpected"])

    return page


def sidebar(t: dict) -> None:
    with st.sidebar:
        st.toggle(t["dark_mode"], key="dark_mode", help=t["dark_mode_help"])
        if FEATURES["large_text_toggle"]:
            st.toggle(t["large_text"], key="large_text")
        with st.expander(t["glossary_title"]):
            for term, meaning in dl.content("glossary").items():
                st.markdown(f"**{term}**: {meaning}")


def main() -> None:
    st.set_page_config(page_title="EviCF demo", page_icon=":material/policy:", layout="wide", initial_sidebar_state="auto")
    for key in KEEP:
        if key in st.session_state:
            st.session_state[key] = st.session_state[key]
    st.session_state.setdefault("dark_mode", True)
    t = ui.text()
    pages = {key: st.Page(guarded(view), title=t["nav"][key], icon=icon, url_path=key, default=(i == 0)) for i, (key, view, icon) in enumerate(NAV)}
    st.session_state["_pages"] = pages
    current = st.navigation(list(pages.values()))
    sidebar(t)
    st.html(stylesheet(theme()))  # drawn after the toggle, so a click restyles the page in the same run
    if st.session_state.get("large_text"):
        st.html('<style>[data-testid="stMain"] { zoom: 1.2; }</style>')
    ui.footer(st.session_state.get("ce_mode", "Replay"))
    current.run()


main()
