"""Column 3 of the Case Explorer: the verdict, why, the side-by-side, and what the system would ask for next."""
from __future__ import annotations

import json
from typing import Optional

from components.ui import esc, short_event, source_badge, system_label, text, verdict_tag
from services import data_loader as dl


def _still_needed(result: dict) -> list[dict]:
    """The blocking gaps in the Analyst's last reply: what it says it still needs."""
    for ev in reversed(result.get("trace") or []):
        if ev.get("type") == "call_finished" and ev.get("agent") == "analyst":
            try:
                gaps = json.loads(ev.get("response") or "{}").get("gaps") or []
            except (ValueError, AttributeError):
                return []
            return [g for g in gaps if isinstance(g, dict) and g.get("blocking", True) and g.get("name")]
    return []


def _gap_line(gap: dict) -> str:
    where = f" ({short_event(gap['event_id'])})" if gap.get("event_id") else ""
    why = f": {gap['why']}" if gap.get("why") else ""
    return f"{gap['name']}{where}{why}"


def pending_html(message: str) -> str:
    return f'<div class="verdict PENDING">{esc(message)}</div>'


def verdict_html(result: dict) -> str:
    final = result["final"]
    verdict = final["verdict"]
    info = dl.content("verdicts")[verdict]
    return (f'<div>{source_badge(result["meta"])}</div>'
            f'<div class="verdict {esc(verdict)}">{esc(info["icon"])} {esc(verdict)}<small>{esc(info["wording"])}</small></div>')


def details_html(result: dict, others: dict, revealed: bool) -> str:
    t = text()["case_explorer"]
    final = result["final"]
    parts = [f'<div class="box"><h4>{esc(t["rationale_title"])}</h4>{esc(final.get("rationale"))}']
    if final.get("analyst_verdict") and final["analyst_verdict"] != final["verdict"]:
        parts.append(f'<br>{t["analyst_said"].format(analyst=verdict_tag(final["analyst_verdict"]), final=verdict_tag(final["verdict"]))}')
    if final.get("confidence") is not None:
        parts.append(f'<br>{esc(t["confidence"].format(value=final["confidence"]))}')
    parts.append("</div>")

    if final["verdict"] == "ABSTAIN":
        parts.append(_asks_html(result, t))
    parts.append(_compare_html(result, others, revealed, t))

    ids = final.get("minimal_evidence_event_ids") or []
    evidence = ", ".join(esc(short_event(i)) for i in ids) or esc(t["evidence_none"])
    stab = final.get("stability") or {}
    tested = stab.get("perturbations_tested") or 0
    stability = t["stability_value"].format(flips=stab.get("flips", 0), tested=tested) if tested else t["stability_none"]
    parts.append(f'<div class="box"><h4>{esc(t["evidence_title"])}</h4>{evidence}<h4 style="margin-top:.35rem">{esc(t["stability_title"])}</h4>{esc(stability)}</div>')
    return "".join(parts)


def _asks_html(result: dict, t: dict) -> str:
    gaps = _still_needed(result)
    asked = [e for e in result.get("trace") or [] if e.get("type") == "evidence_requested"]
    if not gaps and not asked:
        return f'<div class="box highlight"><h4>{esc(t["asks_title"])}</h4>{esc(t["no_ask"])}</div>'
    body = f'<h4>{esc(t["asks_title"])}</h4>'
    body += esc(_gap_line(gaps[0])) if gaps else esc(t["none"])
    if asked:
        names = ", ".join(esc(e["name"]) for e in asked)
        body += f'<h4 style="margin-top:.35rem">{esc(t["asked_title"])}</h4>{names}'
    return f'<div class="box highlight">{body}</div>'


def _compare_html(result: dict, others: dict, revealed: bool, t: dict) -> str:
    rows = []
    shown = {**others, result["system"]: result}
    for system, r in shown.items():
        if system == "evicf_nocf" and result["system"] != system:
            continue
        verdict = r["final"]["verdict"]
        flag = f' <span class="note">{esc(t["unsupported_tag"])}</span>' if r["final"].get("unsupported_claims") else ""
        check = ""
        if revealed:
            check = f' <span class="note">{esc(_outcome(r, t))}</span>'
        name = f"<b>{esc(system_label(system))}</b>" if system == result["system"] else esc(system_label(system))
        rows.append(f"<tr><td>{name}</td><td>{verdict_tag(verdict)}{flag}{check}</td></tr>")
    return f'<div class="box"><h4>{esc(t["compare_title"])}</h4><table class="cmp">{"".join(rows)}</table><span class="note">{esc(t["compare_note"])}</span></div>'


def _outcome(result: dict, t: dict) -> str:
    if result["final"]["verdict"] == "ABSTAIN":
        return t["abstained"]
    return t["right"] if result.get("correct") else t["wrong"]


def outcome(result: dict, t: Optional[dict] = None) -> str:
    return _outcome(result, t or text()["case_explorer"])
