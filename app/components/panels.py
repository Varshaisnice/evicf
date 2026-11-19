"""The detail tabs under the Case Explorer: evidence, timeline, Verifier, the reveal and reproducibility."""
from __future__ import annotations

import json
from typing import Optional

import streamlit as st

from components.ui import esc, note, short_event, system_label, text, verdict_tag
from components.verdict_card import outcome
from services import data_loader as dl
from settings import FEATURES


def _evidence_events(result: dict) -> list[dict]:
    return [e for e in result.get("trace") or [] if e.get("type") == "evidence_requested"]


def _what(e: dict, t: dict) -> str:
    if e.get("kind") == "field":
        return t["ev_field"].format(name=e["name"], event=short_event(e.get("event_id")))
    return t["ev_context"].format(name=e["name"])


def evidence(result: dict) -> None:
    t = text()["case_explorer"]
    rows = _evidence_events(result)
    if not rows:
        st.info(t["ev_none"])
        return
    c = t["ev_cols"]
    body = ""
    for e in rows:
        value = json.dumps(e.get("returned_value"), ensure_ascii=False, indent=1, default=str)
        found = t["ev_found"] if e.get("found") else t["ev_not_found"]
        body += f'<tr><td>{esc(e.get("round"))}</td><td>{esc(_what(e, t))}</td><td>{esc(found)}</td><td><pre style="margin:0;white-space:pre-wrap;font-size:13px">{esc(value)}</pre></td></tr>'
    st.html(f'<div class="ev-wrap"><table class="ev"><thead><tr><th>{esc(c["round"])}</th><th>{esc(c["what"])}</th><th>{esc(c["found"])}</th><th>{esc(c["value"])}</th></tr></thead><tbody>{body}</tbody></table></div>')


def timeline(result: dict) -> None:
    t = text()["case_explorer"]
    final = result["final"]
    history = final.get("revision_history") or []
    if not history:
        st.info(t["tl_none"])
    asked: dict[int, list[dict]] = {}
    for e in _evidence_events(result):
        asked.setdefault(e.get("round"), []).append(e)
    for h in history:
        requests = asked.get(h["round"]) or []
        what = "; ".join(_what(e, t) for e in requests)
        line = t["tl_request"].format(what=what) if requests else t["tl_nothing"]
        st.html(f'<div class="tr step"><b>{esc(t["tl_round"].format(round=h["round"]))}</b><br>{esc(line)}<br>'
                f'{t["tl_verdicts"].format(before=verdict_tag(h["verdict_before"]), after=verdict_tag(h["verdict_after"]))}<br>'
                f'<span class="note">{esc(h.get("reason"))}</span></div>')
    st.html(f'<div class="tr gate">{t["tl_final"].format(verdict=verdict_tag(final["verdict"]), passes=esc(final.get("rounds")))}</div>')


def verifier(result: dict) -> None:
    t = text()["case_explorer"]
    final = result["final"]
    claims = final.get("unsupported_claims") or []
    made = final.get("claims_made") or 0
    if claims:
        st.html(f'<div class="tr bad"><b>✗ {esc(t["ver_fail"].format(bad=len(claims), n=made))}</b><br>' + "<br>".join(esc(c) for c in claims) + "</div>")
    else:
        st.html(f'<div class="tr ok"><b>✓ {esc(t["ver_pass"].format(n=made))}</b></div>')
    note(t["ver_note"])
    reasons = final.get("gate_reasons") or []
    if reasons:
        st.html(f'<div class="box"><h4>{esc(t["gate_title"])}</h4>' + "<br>".join(esc(r) for r in reasons) + "</div>")


def reveal(result: dict, others: dict, demo_letter: Optional[str]) -> bool:
    """FR-11. Nothing from `ground_truth` or `correct` is drawn unless the toggle is on."""
    t = text()["case_explorer"]
    ui = text()
    on = st.toggle(t["reveal_toggle"], key="ce_reveal")
    if not on:
        note(t["reveal_hidden"])
        return False
    g = result["ground_truth"]
    rows = [(t["reveal_truth"], esc(g.get("label"))), (t["reveal_expected"], verdict_tag(g.get("expected_decision")))]
    if g.get("family"):
        rows.append((t["reveal_family"], esc(g["family"])))
    if g.get("template"):
        rows.append((t["reveal_template"], esc(ui["templates"].get(g["template"], g["template"]))))
    if g.get("twin_id"):
        rows.append((t["reveal_twin"], esc(g["twin_id"])))
    if g.get("differs_in"):
        rows.append((t["reveal_differs"], esc(ui["factors"].get(g["differs_in"], g["differs_in"]))))
    if g.get("decisive_context_keys"):
        rows.append((t["reveal_decisive"], esc(", ".join(g["decisive_context_keys"]))))
    rows.append((t["reveal_cells"], esc(len(g.get("corrupted_cells") or []))))
    left, right = st.columns(2)
    with left:
        st.html('<div class="box"><table class="cmp">' + "".join(f"<tr><td>{esc(k)}</td><td>{v}</td></tr>" for k, v in rows) + "</table></div>")
    with right:
        shown = {**others, result["system"]: result}
        body = "".join(f"<tr><td>{esc(system_label(s))}</td><td>{verdict_tag(r['final']['verdict'])} {esc(outcome(r, t))}</td></tr>" for s, r in shown.items())
        st.html(f'<div class="box"><h4>{esc(t["reveal_systems"])}</h4><table class="cmp">{body}</table></div>')
    takeaway = (dl.demo_cases().get(demo_letter) or {}).get("takeaway") if demo_letter else None
    if takeaway:
        st.html(f'<div class="box highlight"><h4>{esc(t["takeaway"])}</h4>{esc(takeaway)}</div>')
    return True


def case_report(result: dict, revealed: bool) -> str:
    """The downloadable report. The true answer stays out of it until it has been revealed."""
    leave_out = {"schema_ok", "cache_miss"} | (set() if revealed else {"ground_truth", "correct"})
    return json.dumps({k: v for k, v in result.items() if k not in leave_out}, indent=1, ensure_ascii=False)


def reproducibility(result: dict, revealed: bool) -> None:
    t = text()["case_explorer"]
    c = t["repro_cols"]
    meta, cond = result["meta"], result["condition"]
    site = (dl.site_data() or {}).get("meta") or {}
    manifest = site.get("synthetic_manifest_sha256") if result["scenario_id"].startswith("syn-") else site.get("real_manifest_sha256")
    rows = [(c["seed"], meta.get("seed")), (c["model"], meta.get("model")), (c["backend"], meta.get("backend")), (c["mode"], meta.get("mode")),
            (c["date"], meta.get("run_date")), (c["schema"], result.get("schema_version") or 1), (c["manifest"], manifest)]
    rows += [(f"{c['prompts']}: {agent}", digest) for agent, digest in (cond.get("prompt_hashes") or {}).items()]
    st.html('<div class="box"><table class="cmp">' + "".join(f'<tr><td>{esc(k)}</td><td><code>{esc(v)}</code></td></tr>' for k, v in rows) + "</table></div>")
    if FEATURES["export_case"]:
        st.download_button(t["export_label"], case_report(result, revealed), file_name=f"{result['scenario_id']}__{result['system']}.json", mime="application/json")
        note(t["export_note"])
