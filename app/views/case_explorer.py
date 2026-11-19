"""The main screen (spec 5.1): case file, live trace, verdict, and the detail tabs."""
from __future__ import annotations

import time
from typing import Any, Optional

import streamlit as st

from components import counterfactual_table, events_table, panels, trace_panel, usage_meter, verdict_card
from components.ui import esc, level_label, note, partial_label, screen_header, system_label, text
from services import data_loader as dl
from services import pipeline_adapter as pa
from settings import FEATURES, REPLAY_PAUSE_S

ss = st.session_state


# ---- controls --------------------------------------------------------------------------------------------------------
def _load_demo() -> None:
    """Callback of the demo picker: set every control to that demo case's saved condition."""
    case = dl.demo_cases().get(ss.get("ce_demo"))
    if not case:
        return
    ss.ce_source = "synthetic" if case["scenario_id"].startswith("syn-") else "real"
    ss.ce_case, ss.ce_system, ss.ce_ip = case["scenario_id"], case["system"], case["ip_mode"]
    ss.ce_level, ss.ce_withheld = case["level"], case["withheld"]


def _clear_demo() -> None:
    ss.ce_demo = None


def _set_mode(mode: str) -> None:
    ss.ce_mode = mode
    ss.ce_failure = None


def _defaults() -> None:
    if "ce_ready" in ss:
        return
    ss.ce_ready = True
    letters = list(dl.demo_cases())
    ss.ce_demo = letters[0] if letters else None
    ss.ce_mode, ss.ce_source, ss.ce_ip, ss.ce_level, ss.ce_withheld, ss.ce_system = "Replay", "synthetic", "anon", 0.0, False, "evicf"
    _load_demo()


def _controls(t: dict, ui: dict) -> tuple[pa.Condition, str, bool, bool]:
    demos = dl.demo_cases()
    labels = {sid: label for src in ("real", "synthetic") for sid, label in dl.case_options(src)}
    top = st.columns([3, 2, 3])
    with top[0]:
        st.selectbox(t["demo_label"], [None, *demos], key="ce_demo", on_change=_load_demo,
                     format_func=lambda x: t["demo_none"] if x is None else t["demo_option"].format(letter=x, label=labels.get(demos[x]["scenario_id"], "")))
    with top[1]:
        st.radio(t["source_label"], ["real", "synthetic"], key="ce_source", horizontal=True, on_change=_clear_demo,
                 format_func=lambda x: ui["source_labels"][x])
    options = dl.case_options(ss.ce_source)
    ids = [sid for sid, _ in options]
    if ss.get("ce_case") not in ids:
        ss.ce_case = ids[0]
    with top[2]:
        st.selectbox(t["case_label"], ids, key="ce_case", format_func=dict(options).get, on_change=_clear_demo)

    modes = ["Replay", "Live"] + (["Mock"] if pa.backend_name() == "mock" else [])
    if ss.ce_mode not in modes:
        ss.ce_mode = "Replay"
    levels = dl.saved_levels() if ss.ce_mode == "Replay" else list(pa.ALL_LEVELS)
    if ss.ce_level not in levels:
        ss.ce_level = levels[0]
    systems = [s for s in pa.SYSTEM_ORDER if FEATURES["show_ablation"] or s != "evicf_nocf"]
    if ss.ce_source == "real":
        ss.ce_withheld = False

    bar = st.columns([3, 4, 2, 3, 3])
    with bar[0]:
        st.radio(t["mode_label"], modes, key="ce_mode", horizontal=True, format_func=lambda x: ui["modes"][x])
    with bar[1]:
        st.radio(t["level_label"], levels, key="ce_level", horizontal=True, format_func=level_label, help=t["level_help"], on_change=_clear_demo)
    with bar[2]:
        st.radio(t["ip_label"], ["anon", "raw"], key="ce_ip", horizontal=True, format_func=t["ip_options"].get, help=t["ip_help"], on_change=_clear_demo)
    with bar[3]:
        if ss.ce_source == "synthetic":
            st.toggle(t["withheld_label"], key="ce_withheld", help=t["withheld_help"], on_change=_clear_demo)
    with bar[4]:
        st.selectbox(t["system_label"], systems, key="ce_system", format_func=system_label, on_change=_clear_demo)

    cond = pa.Condition(ss.ce_case, ss.ce_system, ss.ce_ip, ss.ce_level, bool(ss.ce_withheld))
    mode = ss.ce_mode
    key = (cond, mode)
    if ss.get("ce_key") != key:  # any control change clears the old result (spec 5.1, 6.4)
        ss.ce_key, ss.ce_result, ss.ce_others, ss.ce_failure, ss.ce_reveal = key, None, {}, None, False

    blocked = pa.live_block_reason() if mode == "Live" else None
    missing = mode == "Replay" and not pa.saved_exists(cond)
    run_play = run_now = False
    buttons = st.columns([2, 2, 4])
    if mode == "Replay":
        run_play = buttons[0].button(t["run_replay"], type="primary", disabled=missing, width="stretch")
        run_now = buttons[1].button(t["run_now"], disabled=missing, width="stretch")
        if FEATURES["replay_autoload"] and not missing and not ss.ce_result and not ss.ce_failure:
            run_now = True
    elif mode == "Live":
        run_play = buttons[0].button(t["run_live"], type="primary", disabled=bool(blocked), width="stretch")
        buttons[1].checkbox(t["paid_label"], key="ce_paid", help=t["paid_help"], disabled=bool(blocked))
        spend = pa.estimated_spend()
        if spend is not None and not blocked:
            buttons[2].html(f'<p class="note">{esc(t["spend_line"].format(spend=spend, estimated=ui["labels"]["estimated"]))}</p>')
    else:
        run_play = buttons[0].button(t["run_mock"], type="primary", width="stretch")

    _banners(t, ui, mode, blocked, missing)
    return cond, mode, run_play or run_now, run_play


def _offer(t: dict, target: str) -> None:
    if target == "replay":
        st.button(t["switch_replay"], on_click=_set_mode, args=("Replay",))
    elif target == "live" and pa.live_block_reason() is None:
        st.button(t["switch_live"], on_click=_set_mode, args=("Live",))


def _banners(t: dict, ui: dict, mode: str, blocked: Optional[str], missing: bool) -> None:
    errors = ui["errors"]
    if blocked:
        st.warning(errors[blocked])
        _offer(t, "replay")
    if missing:
        st.warning(errors["replay_not_found"])
        _offer(t, "live")
    failure = ss.get("ce_failure")
    if failure:
        st.error(errors.get(failure["code"], errors["unexpected"]))
        _offer(t, failure.get("offer"))
    if mode == "Live" and not blocked:
        note(t["live_note"])
        if not pa.cache_present():
            note(t["no_cache_note"])
    result = ss.get("ce_result")
    if result:
        if result.get("cache_miss"):
            st.warning(t["cache_miss_note"])
        elif result["meta"].get("fallback"):
            st.warning(f'{t["fallback_title"]} {result["meta"]["fallback"]}')
        if not result.get("schema_ok", True):
            st.warning(errors["newer_schema"])


# ---- running ---------------------------------------------------------------------------------------------------------
def _run(cond: pa.Condition, mode: str, animate: bool, view: Optional[dict], case_slot: Any, trace_slot: Any, verdict_slot: Any, t: dict) -> None:
    stream = trace_panel.TraceStream(trace_slot)
    seen: list[dict] = []
    verdict_slot.html(verdict_card.pending_html(t["verdict_running"]))

    def on_event(ev: dict) -> None:
        seen.append(ev)
        stream.handle(ev)
        if ev.get("type") == "evidence_requested" and view:
            _draw_case(case_slot, view, [], [e for e in seen if e.get("type") == "evidence_requested"])
        if animate and mode == "Replay":
            time.sleep(REPLAY_PAUSE_S.get(ev.get("type"), REPLAY_PAUSE_S["default"]))

    run_mode = {"Replay": "replay", "Live": "live", "Mock": "mock"}[mode]
    try:
        result = pa.run(cond, on_event if animate or mode != "Replay" else None, mode=run_mode, allow_paid=bool(ss.get("ce_paid")) and mode == "Live")
    except pa.UiFailure as failure:
        ss.ce_failure = {"code": failure.code, "offer": failure.offer}
        st.rerun()
    ss.ce_result = result
    ss.ce_others = {k: v for k, v in pa.compare(cond, run_mode).items() if k != cond.system}
    usage_meter.record(result)
    st.rerun()


def _draw_case(slot: Any, view: dict, minimal: list[str], evidence: list[dict]) -> None:
    t = text()["case_explorer"]
    with slot.container():
        st.html(events_table.events_html(view, minimal, evidence))
        st.html(events_table.legend_html(view))
        st.html(f'<p class="panel-title">{esc(t["context_title"])}</p>')
        st.html(events_table.context_html(view.get("context") or {}, evidence))


# ---- screen ----------------------------------------------------------------------------------------------------------
def render() -> None:
    ui = text()
    t = ui["case_explorer"]
    screen_header(t["title"], t["intro"])
    partial_label()
    if not dl.replay_index():
        st.error(ui["errors"]["no_index"])
        return
    _defaults()
    cond, mode, run_any, animate = _controls(t, ui)

    view = _view(cond)
    if view is None:
        st.warning(ui["errors"]["no_view"])
    result = ss.get("ce_result")
    others = ss.get("ce_others") or {}
    revealed = bool(ss.get("ce_reveal")) and bool(result)

    col1, col2, col3 = st.columns([13, 8, 6], gap="small")
    with col1:
        st.html(f'<p class="panel-title">{esc(t["col_case"])}</p>')
        case_slot = st.empty()
    with col2:
        st.html(f'<p class="panel-title">{esc(t["col_trace"])}</p>')
        trace_slot = st.empty()
    with col3:
        st.html(f'<p class="panel-title">{esc(t["col_verdict"])}</p>')
        verdict_slot = st.empty()
        detail_slot = st.empty()

    shown_view = (result or {}).get("view") or view
    if shown_view:
        evidence = [e for e in (result or {}).get("trace", []) if e.get("type") == "evidence_requested"]
        minimal = ((result or {}).get("final") or {}).get("minimal_evidence_event_ids") or []
        _draw_case(case_slot, shown_view, minimal, evidence)

    if run_any:
        _run(cond, mode, animate, shown_view, case_slot, trace_slot, verdict_slot, t)

    if result:
        trace_panel.render(result.get("trace") or [], trace_slot)
        verdict_slot.html(verdict_card.verdict_html(result))
        detail_slot.html(verdict_card.details_html(result, others, revealed))
        if mode == "Replay" or result["meta"].get("mode") == "replay":
            with col2:
                note(t["replay_trace_note"])
    else:
        trace_slot.html(f'<p class="note">{esc(t["trace_empty"])}</p>')
        verdict_slot.html(verdict_card.pending_html(t["verdict_pending"]))

    _tabs(result, others, t)


@st.cache_data(show_spinner=False, max_entries=64)
def _view(cond: pa.Condition) -> Optional[dict]:
    return pa.preview_view(cond)


def _tabs(result: Optional[dict], others: dict, t: dict) -> None:
    names = t["tabs"]
    tabs = st.tabs([names[k] for k in ("counterfactuals", "evidence", "timeline", "verifier", "usage", "reveal", "repro")])
    if not result:
        for tab in tabs:
            with tab:
                note(t["tab_empty"])
        return
    with tabs[0]:
        counterfactual_table.render(result)
    with tabs[1]:
        panels.evidence(result)
    with tabs[2]:
        panels.timeline(result)
    with tabs[3]:
        panels.verifier(result)
    with tabs[4]:
        usage_meter.render(result)
    with tabs[5]:
        revealed = panels.reveal(result, others, ss.get("ce_demo"))
    with tabs[6]:
        panels.reproducibility(result, revealed)
