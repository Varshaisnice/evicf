"""A CaseResult rendered as plain text for a human to read: the case file, every model call (reply, tokens, time), the verifier, the evidence
requests, the revisions and the final verdict. `include_prompts=True` also prints the complete prompt of every call (long: about 3,000 tokens each).
Ground truth is shown only at the very end, under an explicit "ANSWER KEY" heading, so you can read the reasoning first.
"""
from __future__ import annotations

import json
from typing import Any

from .agents.models import CaseResult

_COLS = ("timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes")
_HEAD = ("time", "src", "sport", "dst", "dport", "proto", "dur_us", "fwd_pk", "bwd_pk", "fwd_by", "bwd_by")


def _events_table(events: list[dict[str, Any]]) -> str:
    rows = [[("?" if e.get(c) is None else str(e.get(c))) for c in _COLS] for e in events]
    width = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(_HEAD)]
    line = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, width)).rstrip()  # noqa: E731
    out = ["  " + line(_HEAD)]
    for r, e in zip(rows, events):
        out.append("  " + line(r) + (("   notes: " + "; ".join(e["notes"])) if e.get("notes") else ""))
    return "\n".join(out)


def format_trace(res: CaseResult, include_prompts: bool = False, show_answer: bool = True) -> str:
    c = res.condition
    out = [
        "=" * 100,
        f"CASE {res.scenario_id} | system={res.system} | ip_mode={c.ip_mode} | corruption={int(c.corruption_level * 100)}% | "
        f"context_withheld={c.context_withheld} | backend={res.meta.backend} model={res.meta.model}",
        "=" * 100,
        "", "CASE FILE (what the model was given)", "context:", json.dumps(res.view.context, indent=2), "events (time = offset from the first event):", _events_table(res.view.events), "",
    ]
    step = 0
    for e in res.trace:
        t = e["type"]
        if t == "call_started":
            step += 1
        elif t == "call_finished":
            out += [f"--- model call {step}: {e['agent']} | {e['latency_s']:.1f} s | in {e['in_tokens']} / out {e['out_tokens']} tokens "
                    f"(reasoning {e.get('reasoning_tokens', 0)}) | {'cache hit' if e['cache_hit'] else 'live'} | json repairs: {e.get('repairs', 0)}"]
            if include_prompts:
                out += ["PROMPT:", e["prompt"], ""]
            try:
                out += ["REPLY:", json.dumps(json.loads(e["response"]), indent=2)]
            except (json.JSONDecodeError, TypeError):
                out += ["REPLY (not valid JSON as returned):", str(e["response"])]
            out.append("")
        elif t == "verifier_result":
            out.append(f"--- verifier (plain code): {'OK, every claim supported' if e['ok'] else 'UNSUPPORTED CLAIMS FOUND'}")
            out += [f"      - {d['reason']}: {d['claim']}" for d in e.get("details", [])]
            out.append("")
        elif t == "evidence_requested":
            what = f"{e['kind']} {e['name']}" + (f" of {e['event_id']}" if e.get("event_id") else "")
            out += [f"--- evidence request, round {e['round']}: {what} -> {'returned' if e.get('found', True) else 'NOT FOUND / not a valid request'}",
                    "      value: " + json.dumps(e.get("returned_value"), default=str)[:400], ""]
        elif t == "revision":
            out += [f"--- revision after evidence (round {e['round']}): {e['verdict_before']} -> {e['verdict_after']} | {e['reason']}", ""]
    f = res.final
    out += ["FINAL", f"  verdict: {f.verdict}   (model said: {f.analyst_verdict}; passes: {f.rounds})", f"  rationale: {f.rationale}",
            f"  minimal evidence: {f.minimal_evidence_event_ids}", f"  stability: {f.stability.perturbations_tested} irrelevant changes tested, {f.stability.flips} flips"]
    out += [f"  what-if: {x.factor} -> {x.verdict}{' (FLIPPED)' if x.flipped else ''}" for x in f.counterfactuals]
    out += [f"  gate: {g}" for g in f.gate_reasons]
    out += [f"  unsupported claim: {u}" for u in f.unsupported_claims]
    u = res.usage
    out += [f"  usage: {u.calls} calls, {u.in_tokens} in / {u.out_tokens} out tokens ({u.reasoning_tokens} reasoning), {u.latency_s:.1f} s of model time, "
            f"{u.cache_hits} cache hits, estimated cost ${u.cost_usd_total:.4f} (UNVERIFIED prices)"]
    if show_answer:
        g = res.ground_truth
        out += ["", "ANSWER KEY (never shown to the model)", f"  expected: {g.expected_decision} | label {g.label} | family {g.family} | template {g.template} | factor {g.differs_in}",
                f"  decisive context keys: {g.decisive_context_keys} | corrupted cells: {len(g.corrupted_cells)} | RESULT: {'CORRECT' if res.correct else 'NOT correct'}"]
    return "\n".join(out)
