"""A themed HTML table. Used instead of st.dataframe, whose canvas grid ignores CSS and so cannot follow the light/dark toggle."""
from __future__ import annotations

import re

import pandas as pd
import streamlit as st

from components.ui import esc

_NUMERIC = re.compile(r"^[\s\d.,\-–+%\[\]n=$]*\d[\s\d.,\-–+%\[\]n=$]*$")


def _is_num(value: object) -> bool:
    return isinstance(value, (int, float)) or bool(_NUMERIC.match(str(value)))


def html_table(frame: pd.DataFrame, max_height: int | None = None) -> None:
    """Draw a DataFrame. Number-like columns use the mono face with aligned digits; the first column reads as the row name."""
    if frame is None or frame.empty:
        return
    columns = list(frame.columns)
    numeric = {c for c in columns if all(_is_num(v) for v in frame[c].tolist() if v not in ("", None))}
    head = "".join(f"<th>{esc(c)}</th>" for c in columns)
    rows = []
    for record in frame.itertuples(index=False):
        cells = []
        for i, (col, value) in enumerate(zip(columns, record)):
            css = "num" if col in numeric else ("first" if i == 0 else "")
            shown = "" if value is None or (isinstance(value, float) and pd.isna(value)) else value
            cells.append(f'<td class="{css}">{esc(shown)}</td>')
        rows.append(f"<tr>{''.join(cells)}</tr>")
    style = f' style="max-height:{max_height}px;overflow-y:auto"' if max_height else ""
    st.html(f'<div class="tbl-wrap"{style}><table class="tbl"><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>')
