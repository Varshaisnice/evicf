"""Results (FR-14): measured numbers from results/site_data.json. Real and synthetic are never merged, and the rules stay next to the LLM systems."""
from __future__ import annotations

from typing import Callable, Optional

import altair as alt
import pandas as pd
import streamlit as st

from components.table import html_table
from components.ui import esc, level_label, needs_site_data, note, partial_label, posthoc_label, rule_label, screen_header, system_label, text
from services import data_loader as dl
from theme.tokens import current

LLM_SYSTEMS = ("evicf", "baseline_single", "baseline_conf")
LADDER = ("rule:j1", "rule:j2", "rule:j3", "rule:j4", "rule:j5", "rule:j5_abstain")
DASHES = {"primary": [1, 0], "secondary": [1, 0], "a": [6, 3], "b": [2, 3]}


def _fmt(value: Optional[float]) -> str:
    return "" if value is None else f"{value:.2f}"


def _cell(row: Optional[dict], metric: str) -> str:
    if not row or row.get(metric) is None:
        return ""
    if metric == "accuracy" and row.get("ci_low") is not None:
        return f"{row[metric]:.2f} [{row['ci_low']:.2f}, {row['ci_high']:.2f}]"
    return f"{row[metric]:.2f}"


def _find(rows: list[dict], **where) -> list[dict]:
    return [r for r in rows if all(r.get(k) == v for k, v in where.items())]


def _pick_series(subset: str, set_: str, withheld: bool, second_rule: str, ui: dict, second_label: str) -> list[tuple[str, str, list[dict]]]:
    """[(label, role, rows)] for one chart: EviCF, the two baselines, and one rule."""
    llm = _find(dl.llm_rows(), set=set_, subset=subset, ip_mode="anon", context_withheld=withheld)
    rules = _find(dl.rule_rows(), set=set_, subset=subset, ip_mode="anon", context_withheld=withheld, system=second_rule)
    return [
        (system_label("evicf"), "primary", _find(llm, system="evicf")),
        (second_label, "secondary", rules),
        (system_label("baseline_single"), "a", _find(llm, system="baseline_single")),
        (system_label("baseline_conf"), "b", _find(llm, system="baseline_conf")),
    ]


def _chart(series: list[tuple[str, str, list[dict]]], metric: str, y_title: str, short: str) -> Optional[alt.Chart]:
    """Lines against corruption. Two hues; the baselines are neutral grey told apart by dash and marker. One y axis."""
    rows, colors, dashes, shapes = [], {}, {}, {}
    marker = {"primary": "circle", "secondary": "square", "a": "triangle-up", "b": "diamond"}
    tok = current()
    color = {"primary": tok["chart_primary"], "secondary": tok["chart_secondary"], "a": tok["chart_neutral"], "b": tok["chart_neutral"]}
    nudges = {"primary": -0.9, "secondary": 0.9, "a": -0.3, "b": 0.3}
    levels: set[float] = set()
    tags = {"primary": series[0][0], "secondary": short}
    for label, role, data in series:
        colors[label], dashes[label], shapes[label] = color[role], DASHES[role], marker[role]
        last = max((r["corruption"] for r in data), default=None)
        for r in data:
            pct = round(r["corruption"] * 100)
            levels.add(pct)
            has_ci = metric == "accuracy" and r.get("ci_low") is not None
            rows.append({"series": label, "x": pct + nudges[role], "level": f"{pct}%", "value": r.get(metric), "lo": r["ci_low"] if has_ci else None,
                         "hi": r["ci_high"] if has_ci else None, "n": r["n"], "tag": tags.get(role, "") if r["corruption"] == last else ""})
    if not rows:
        return None
    df = pd.DataFrame(rows)
    names = [s[0] for s in series]
    ticks = sorted(levels)
    x = alt.X("x:Q", title="Log corruption", scale=alt.Scale(domain=[ticks[0] - 4, ticks[-1] + 16]), axis=alt.Axis(values=ticks, labelExpr="datum.value + '%'", grid=False))
    y = alt.Y("value:Q", title=y_title, scale=alt.Scale(domain=[0, 1]), axis=alt.Axis(gridColor=tok["chart_grid"], tickCount=5))
    hues = alt.Scale(domain=names, range=[colors[n] for n in names])
    colour = alt.Color("series:N", scale=hues, legend=alt.Legend(title=None, orient="bottom", columns=2, labelLimit=240, symbolStrokeWidth=2))
    dash = alt.StrokeDash("series:N", scale=alt.Scale(domain=names, range=[dashes[n] for n in names]), legend=None)
    shape = alt.Shape("series:N", scale=alt.Scale(domain=names, range=[shapes[n] for n in names]), legend=None)
    tips = [alt.Tooltip("series:N", title="System"), alt.Tooltip("level:N", title="Corruption"), alt.Tooltip("value:Q", title=y_title, format=".2f"), alt.Tooltip("n:Q", title="n")]
    if metric == "accuracy":
        tips[3:3] = [alt.Tooltip("lo:Q", title="95% low", format=".2f"), alt.Tooltip("hi:Q", title="95% high", format=".2f")]
    pick = alt.selection_point(fields=["series"], bind="legend")  # click a legend entry to pick out one system
    fade = alt.condition(pick, alt.value(1.0), alt.value(0.18))
    base = alt.Chart(df)
    layers = [base.mark_line(strokeWidth=2).encode(x=x, y=y, color=colour, strokeDash=dash, opacity=fade).add_params(pick)]
    if metric == "accuracy":
        layers.append(base.mark_rule(strokeWidth=1.2).encode(x=x, y="lo:Q", y2="hi:Q", color=alt.Color("series:N", scale=hues, legend=None),
                                                             opacity=alt.condition(pick, alt.value(0.65), alt.value(0.1))))
    layers.append(base.mark_point(size=80, filled=True, stroke=tok["surface"], strokeWidth=1).encode(x=x, y=y, color=colour, shape=shape, tooltip=tips, opacity=fade))
    layers.append(base.transform_filter("datum.tag != ''").mark_text(align="left", dx=14, fontSize=12, color=tok["ink"]).encode(x=x, y=y, text="tag:N", opacity=fade))
    return (alt.layer(*layers).properties(height=300, background="transparent").configure_view(strokeWidth=0)
            .configure_axis(labelColor=tok["muted"], titleColor=tok["muted"], domainColor=tok["chart_grid"], tickColor=tok["chart_grid"], labelFontSize=12, titleFontSize=12)
            .configure_legend(labelFontSize=12, labelColor=tok["ink"]))


def _table(series: list[tuple[str, str, list[dict]]], metric: str, r: dict) -> pd.DataFrame:
    levels = sorted({x["corruption"] for s in series for x in s[2]})
    out = []
    for label, _, rows in series:
        entry = {r["table_system"]: label}
        for level in levels:
            found = _find(rows, corruption=level)
            entry[level_label(level)] = _cell(found[0] if found else None, metric)
        entry[r["table_n"]] = rows[0]["n"] if rows else None
        out.append(entry)
    return pd.DataFrame(out)


def _caption(series: list, metric: str, r: dict, split: str) -> str:
    n = next((s[2][0]["n"] for s in series if s[2]), 0)
    return (r["chart_caption"] if metric == "accuracy" else r["no_interval"]).format(split=split, n=n)


def _metric_picker(r: dict, key: str) -> str:
    return st.radio(r["metric_label"], list(r["metrics"]), horizontal=True, format_func=r["metrics"].get, key=key)


def _claim_panel(data: dict, r: dict) -> None:
    claim = data.get("claim_test") or {}
    st.markdown(f"**{r['claim_title']}**")
    st.html('<div class="claim">' + "".join(f'<span class="chip warn">{esc(r["claim_slices"].get(k, k))}: {esc(v.get("verdict"))}</span>' for k, v in claim.items()) + "</div>")
    note(r["claim_sentence"])
    comp = data.get("completeness") or {}
    s = comp.get("summary") or {}
    failed = sum(int(s.get(k, 0)) for k in ("failed_infra", "failed_format", "failed_safety"))
    note(r["complete"].format(done=f"{s.get('done', 0):,}", total=f"{comp.get('total_jobs', 0):,}", failed=failed))


def _port_callout(r: dict) -> None:
    llm = _find(dl.llm_rows(), set="real", subset="week1", ip_mode="anon", context_withheld=False)
    rule = _find(dl.rule_rows(), set="real", subset="week1", ip_mode="anon", system=dl.PORT_RULE)
    above = bool(rule) and all(p["accuracy"] > max((x["accuracy"] for x in llm if x["corruption"] == p["corruption"]), default=1.0) for p in rule)
    n = rule[0]["n"] if rule else 0
    st.html(f'<div class="box highlight">{esc((r["port_above"] if above else r["port_not_above"]).format(n=n))}</div>')


def _real(r: dict, ui: dict) -> None:
    _port_callout(r)
    metric = _metric_picker(r, "res_real_metric")
    split = ui["labels"]["split_week1"]
    left, right = st.columns(2)
    tables = []
    for col, subset, title in ((left, "week1", r["with_stratum"]), (right, "week1_no_attacker_stratum", r["without_stratum"])):
        series = _pick_series(subset, "real", False, dl.PORT_RULE, ui, r["port_rule"])
        tables.append((title, series))
        with col:
            st.markdown(f"**{title}**")
            chart = _chart(series, metric, r["axis"][metric], r["port_short"])
            if chart is not None:
                st.altair_chart(chart, width="stretch")
            note(_caption(series, metric, r, split))
    for title, series in tables:
        st.markdown(f"**{title}**")
        html_table(_table(series, metric, r))
    note(r["table_note"].format(split=split))
    with st.expander(r["all_rules"]):
        rows = _find(dl.rule_rows(), set="real", subset="week1", ip_mode="anon")
        names = list(dict.fromkeys(x["system"] for x in rows))
        html_table(_table([(rule_label(n), "a", _find(rows, system=n)) for n in names], metric, r))


def _breakdown(block: str, column: str, labels: dict, level: float, withheld: bool, r: dict) -> pd.DataFrame:
    rows = _find((dl.site_data() or {}).get(block) or [], set="synthetic", subset="week1", ip_mode="anon", corruption=level, context_withheld=withheld)
    rows = [x for x in rows if x.get("source") != "mock" and x.get("backend") != "mock"]
    systems = [*LLM_SYSTEMS, "rule:j5_abstain"]
    out = []
    for key in sorted({x[column] for x in rows}):
        entry = {"": labels.get(key, key)}
        for system in systems:
            found = _find(rows, system=system, **{column: key})
            label = system_label(system) if system in LLM_SYSTEMS else r["j5_abstain"]
            entry[label] = (f"{_cell(found[0], 'accuracy')} n={found[0]['n']}") if found else ""
        out.append(entry)
    return pd.DataFrame(out)


def _request_table(withheld: bool, r: dict) -> pd.DataFrame:
    c = r["request_cols"]
    rows = _find((dl.site_data() or {}).get("request_correctness") or [], set="synthetic", subset="week1", ip_mode="anon", context_withheld=withheld)
    order = {s: i for i, s in enumerate(("evicf", "evicf_nocf", "rule:j5_abstain", "rule:j5_abstain_strict"))}
    out = []
    for x in sorted(rows, key=lambda v: (order.get(v["system"], 9), v["corruption"])):
        q = x["request_correctness"]
        name = system_label(x["system"]) if not x["system"].startswith("rule:") else rule_label(x["system"])
        out.append({c["system"]: name, c["level"]: level_label(x["corruption"]), c["needing"]: q["cases_needing_a_request"], c["recall"]: _fmt(q["recall"]),
                    c["precision"]: _fmt(q["precision"]), c["mean"]: _fmt(q["mean_requests"])})
    return pd.DataFrame(out)


def _synthetic(r: dict, ui: dict) -> None:
    st.html(f'<div class="box highlight">{esc(r["syn_warning"])}</div>')
    top = st.columns(2)
    withheld = top[0].radio(r["context_label"], [False, True], horizontal=True, key="res_syn_ctx", format_func=lambda x: r["context_withheld"] if x else r["context_full"])
    metric = _metric_picker(r, "res_syn_metric")
    split = ui["labels"]["split_week1"]
    series = _pick_series("week1", "synthetic", withheld, "rule:j5_abstain", ui, r["j5_abstain"])
    chart = _chart(series, metric, r["axis"][metric], r["j5_short"])
    if chart is not None:
        st.altair_chart(chart, width="stretch")
    note(_caption(series, metric, r, split))
    note(r["syn_system_note"])
    html_table(_table(series, metric, r))
    st.markdown(f"**{r['ladder_title']}**")
    rows = _find(dl.rule_rows(), set="synthetic", subset="week1", ip_mode="anon", context_withheld=withheld)
    html_table(_table([(rule_label(n), "a", _find(rows, system=n)) for n in LADDER], metric, r))

    level = st.radio(r["level_label"], dl.saved_levels(), horizontal=True, format_func=level_label, key="res_syn_level")
    st.markdown(f"**{r['factor_title']}**")
    html_table(_breakdown("per_factor", "differs_in", ui["factors"], level, withheld, r))
    st.markdown(f"**{r['template_title']}**")
    html_table(_breakdown("per_template", "template", ui["templates"], level, withheld, r))
    note(r["breakdown_note"].format(split=split))

    st.markdown(f"**{r['request_title']}**")
    table = _request_table(withheld, r)
    if table.empty:
        note(r["request_none"])
    else:
        html_table(table)
        note(split)


def _usage(r: dict, ui: dict, data: dict) -> None:
    c = r["usage_cols"]
    st.markdown(f"**{r['usage_title']}**")
    out = []
    for x in _find(dl.llm_rows(), subset="week1", ip_mode="anon", context_withheld=False):
        out.append({c["system"]: system_label(x["system"]), c["set"]: ui["source_labels"][x["set"]], c["level"]: level_label(x["corruption"]), c["n"]: x["n"], c["calls"]: _fmt(x["mean_calls"]),
                    c["tokens_in"]: round(x["mean_in_tokens"]), c["tokens_out"]: round(x["mean_out_tokens"]), c["cost"]: f"{x['mean_cost_usd_total']:.4f}"})
    table = pd.DataFrame(out)
    for label in ui["source_labels"].values():
        st.markdown(f"*{label}*")
        html_table(table[table[c["set"]] == label].drop(columns=[c["set"]]))
    note(f"{ui['labels']['split_week1']}. {ui['labels']['estimated']}. {(data.get('meta') or {}).get('cost_note', '')}")


def _selective(r: dict, data: dict) -> None:
    block = data.get("posthoc_selective") or {}
    st.markdown(f"**{r['sel_title']}**")
    posthoc_label()
    choice = st.radio(r["sel_slice"], list(r["sel_slices"]), horizontal=True, format_func=r["sel_slices"].get, key="res_sel_slice")
    c = r["sel_cols"]
    rows = []
    for x in _find(block.get("cells") or [], slice=choice):
        if x["system"] in LLM_SYSTEMS:
            rows.append({c["system"]: system_label(x["system"]), c["level"]: level_label(x["corruption"]), c["n"]: x["n"], c["answered"]: x["n_answered"], c["coverage"]: _fmt(x["coverage"]["value"]),
                         c["acc_answered"]: _fmt(x["accuracy_answered"]["value"]), c["acc_main"]: _fmt(x["accuracy_main"]["value"])})
    html_table(pd.DataFrame(rows))
    note(block.get("note", ""))


def _twin(r: dict, data: dict) -> None:
    block = data.get("posthoc_twin_cf") or {}
    st.markdown(f"**{r['twin_title']}**")
    posthoc_label()
    levels = block.get("levels") or {}
    names = {k: f"{r['context_withheld'] if v['context_withheld'] else r['context_full']}, {level_label(v['corruption'])}" for k, v in levels.items()}
    key = st.selectbox(r["twin_level"], list(levels), format_func=names.get, key="res_twin_level")
    c = r["twin_cols"]
    rows = [{c["name"]: m["name"], c["value"]: _fmt(m["value"]), c["n"]: m["n"], c["interval"]: f"[{m['ci_low']:.2f}, {m['ci_high']:.2f}]" if m.get("ci_low") is not None else ""} for m in levels[key]["metrics"]]
    html_table(pd.DataFrame(rows))


def _abstention(r: dict, data: dict) -> None:
    block = data.get("posthoc_abstention") or {}
    st.markdown(f"**{r['abst_title']}**")
    posthoc_label()
    c = r["abst_cols"]
    rows = [{c["slice"]: r["sel_slices"].get(x["slice"], x["slice"]), c["system"]: system_label(x["system"]), c["level"]: level_label(x["corruption"]), c["n"]: x["n"], c["abstentions"]: x["abstentions"],
             c["justified"]: x["justified"], c["unjustified"]: x["unjustified"]} for x in block.get("justification") or [] if x["system"] in LLM_SYSTEMS]
    html_table(pd.DataFrame(rows))
    note(block.get("justification_rule", ""))


def _gate(r: dict, data: dict, ui: dict) -> None:
    block = data.get("posthoc_gate") or {}
    st.markdown(f"**{r['gate_title']}**")
    posthoc_label(ui["labels"]["gate_diagnostic"])
    c = r["gate_cols"]
    rows = [{c["slice"]: r["sel_slices"].get(x["slice"], x["slice"]), c["level"]: level_label(x["corruption"]), c["n"]: x["n"], c["analyst"]: x["abstentions_where_the_analyst_itself_said_abstain"],
             c["gate"]: x["abstentions_added_by_the_gate"]} for x in block.get("cells") or [] if x["system"] == "evicf"]
    html_table(pd.DataFrame(rows))
    note(block.get("limits", ""))


def _posthoc(r: dict, ui: dict, data: dict) -> None:
    note(r["posthoc_intro"])
    parts: list[Callable[[], None]] = [lambda: _selective(r, data), lambda: _twin(r, data), lambda: _abstention(r, data), lambda: _gate(r, data, ui)]
    for part in parts:
        part()


def render() -> None:
    ui = text()
    r = ui["results"]
    screen_header(r["title"], r["intro"])
    partial_label()
    data = needs_site_data()
    if data is None:
        return
    if dl.mock_rows_present():
        st.html(f'<span class="chip bad wrap">{esc(ui["labels"]["mock_badge"])}</span>')
    _claim_panel(data, r)
    tabs = st.tabs([r["tabs"][k] for k in ("real", "synthetic", "usage", "posthoc")])
    with tabs[0]:
        _real(r, ui)
    with tabs[1]:
        _synthetic(r, ui)
    with tabs[2]:
        _usage(r, ui, data)
    with tabs[3]:
        _posthoc(r, ui, data)
