"""Small shared pieces: text lookup, safe HTML, badges and banners."""
from __future__ import annotations

import html
import re
from typing import Any, Optional

import streamlit as st

from services import data_loader as dl

_TERM = re.compile(r"\[\[([^\]|]+)(?:\|([^\]]+))?\]\]")


def esc(value: Any) -> str:
    """Everything that comes from a log or a model is escaped before it reaches the page."""
    return html.escape("" if value is None else str(value), quote=True)


def text() -> dict:
    return dl.content("ui")


def rich(line: str) -> str:
    """Escape a line of text and turn [[term]] or [[term|shown words]] into a glossary tooltip."""
    glossary = dl.content("glossary")

    def swap(m: re.Match) -> str:
        term, shown = m.group(1), m.group(2) or m.group(1)
        meaning = glossary.get(term)
        return f'<abbr class="term" title="{esc(meaning)}">{esc(shown)}</abbr>' if meaning else esc(shown)

    parts, last = [], 0
    for m in _TERM.finditer(line):
        parts.append(esc(line[last:m.start()]))
        parts.append(swap(m))
        last = m.end()
    parts.append(esc(line[last:]))
    return "".join(parts)


def fill(line: str, **extra: Any) -> str:
    """Fill {placeholders} from the data files."""
    return line.format_map({**dl.facts(), **extra})


def screen_header(title: str, intro: str) -> None:
    st.title(title)
    st.html(f'<p class="intro">{rich(intro)}</p>')


def note(line: str) -> None:
    st.html(f'<p class="note">{rich(line)}</p>')


def partial_label() -> None:
    """FR-14: if the run is incomplete, every result view says so."""
    if dl.is_partial():
        st.html(f'<span class="partial">{esc(text()["labels"]["partial"])}</span>')


def posthoc_label(extra: Optional[str] = None) -> None:
    labels = text()["labels"]
    chips = f'<span class="chip warn wrap">{esc(labels["posthoc"])}</span>'
    if extra:
        chips += f' <span class="chip bad wrap">{esc(extra)}</span>'
    st.html(f'<div class="claim">{chips}</div>')


def verdict_tag(verdict: Optional[str]) -> str:
    if not verdict:
        return ""
    icon = dl.content("verdicts").get(verdict, {}).get("icon", "")
    return f'<span class="vtag {esc(verdict)}">{esc(icon)} {esc(verdict)}</span>'


def source_badge(meta: dict) -> str:
    """FR-23: where this result came from."""
    if meta.get("backend") == "mock":
        return f'<span class="chip bad wrap">{esc(text()["labels"]["mock_badge"])}</span>'
    mode = str(meta.get("mode", "")).upper()
    return f'<span class="chip accent wrap">{esc(mode)} · {esc(meta.get("backend"))} · {esc(meta.get("model"))} · {esc(meta.get("run_date"))}</span>'


def footer(mode: str) -> None:
    t = text()
    chip = "warn" if mode != "Replay" else "accent"
    label = t["modes"].get(mode, mode)
    st.html(f'<div class="app-footer"><span class="chip {chip}">Mode: {esc(label)}</span><span class="chip">{esc(t["footer"])}</span></div>')


def needs_site_data() -> Optional[dict]:
    data = dl.site_data()
    if data is None:
        st.error(text()["errors"]["no_data"])
    return data


def go(page: str) -> None:
    pages = st.session_state.get("_pages") or {}
    if page in pages:
        st.switch_page(pages[page])


def level_label(level: float) -> str:
    return f"{round(level * 100)}%"


def system_label(system: str) -> str:
    return text()["systems"].get(system, system)


def rule_label(name: str) -> str:
    short = name.replace("rule:shortcut::", "").replace("rule:", "")
    return text()["rule_names"].get(short, short)


def short_event(event_id: Optional[str]) -> str:
    """syn-0002-e03 -> e03 (a case has one id prefix, so the short form is unambiguous on screen)."""
    return str(event_id).rsplit("-", 1)[-1] if event_id else ""
