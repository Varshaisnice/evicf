"""Scripted offline "agents" behind the Mock backend: plausible, deterministic, free, and NOT evidence.

The mock reads ONLY the prompt text (the case file inside it), exactly like a real model would, so it can never see ground truth.
It is a small rule-based imitation: it notices missing/blurred cells and missing record types, decides with simple rules, and
(to make the UI worth testing) the baselines sometimes state precise values for blurred cells, which the Verifier then flags.
Anything measured on this backend is a demonstration of the plumbing, never a result (DECISIONS D23); every CaseResult records
`meta.backend == "mock"`.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from ..cells import cell_state, scenario_from_view, usable_int
from ..data.synth import AUTH_KEYS, authorization_level
from ..llm.backends import MockBackend
from ..llm.cache import LLMCache
from ..llm.client import LLMClient


def _block(text: str, tag: str) -> str:
    m = re.search(rf"<<<{tag}>>>\n(.*?)\n<<<END_{tag}>>>", text, re.S)
    return m.group(1) if m else ""


def _h(sid: str, mod: int) -> int:
    return int(hashlib.sha256(sid.encode()).hexdigest(), 16) % mod


def _synthetic(view: dict) -> bool:
    return "record_types_available" in view["context"]


def _gaps(view: dict) -> list[dict]:
    ctx, events = view["context"], view["events"]
    gaps: list[dict] = []
    for rt in ctx.get("record_types_available", []):
        if rt not in ctx:
            gaps.append({"kind": "context", "name": rt, "why": f"{rt} was not provided, so I cannot tell whether it authorises this activity", "blocking": True})
    for f in ("timestamp", "dst_port"):
        bad = [e for e in events if cell_state(f, e.get(f), e.get("notes")) in ("missing", "blurred")]
        if bad and (_synthetic(view) or (f == "dst_port" and len(bad) >= 3)):
            gaps.append({"kind": "field", "name": f, "event_id": bad[0]["event_id"],
                         "why": f"{f} of {bad[0]['event_id']} is not exact and the verdict depends on it", "blocking": True})
    return gaps


def _port_cites(view: dict, n: int = 2, hallucinate: bool = False) -> list[dict]:
    out = []
    for e in view["events"]:
        st = cell_state("dst_port", e.get("dst_port"), e.get("notes"))
        if st == "ok" and len(out) < n:
            out.append({"kind": "event", "event_id": e["event_id"], "field": "dst_port", "value": e["dst_port"]})
        elif st != "ok" and hallucinate:
            out.append({"kind": "event", "event_id": e["event_id"], "field": "dst_port", "value": 22})  # a made-up exact value
            break
    return out[: n + 1]


def _decide(view: dict, hallucinate: bool) -> tuple[str, str, list[dict]]:
    """(verdict, rationale, citations) using only what is visible."""
    if _synthetic(view):
        scn = scenario_from_view(view)
        level = authorization_level(scn)
        cites = _port_cites(view, 1, hallucinate)
        ctx = view["context"]
        for key in AUTH_KEYS:
            if key in ctx:
                entry = ctx[key][0] if ctx[key] else None
                ident = next((entry[k] for k in ("ticket", "job_id", "rule_id") if entry and k in entry), None)
                cites.append({"kind": "context", "key": key, "value": ident if ident else []})
                if ident:
                    break
        if level == 5:
            return "BENIGN", "A visible authorisation record names this host, role, ports and time window, so the activity is covered.", cites
        return "ALERT", "No visible authorisation record fully covers this activity (host, role, ports and time window), so it looks unauthorised.", cites
    events = view["events"]
    ports = [p for p in (usable_int(e.get("dst_port")) for e in events) if p is not None]
    cites = _port_cites(view, 3, hallucinate)
    if len(set(ports)) >= 5:
        return "ALERT", "Many different destination ports were contacted in a short burst, which looks like a port scan.", cites
    if len(ports) >= 4 and all(p in (21, 22) for p in ports):
        return "ALERT", "Repeated short connections to a login service (FTP/SSH), which looks like password guessing.", cites
    if len(ports) >= 6 and all(p == 80 for p in ports):
        return "ALERT", "Many repeated connections to the same web port, which looks like a flood.", cites
    return "BENIGN", "The traffic looks like ordinary service use; no attack pattern is visible.", cites


def _analyst(view: dict) -> dict:
    gaps = _gaps(view)
    verdict, rationale, cites = _decide(view, hallucinate=False)
    if any(g["blocking"] for g in gaps):
        verdict, rationale = "ABSTAIN", "I cannot decide: " + "; ".join(g["why"] for g in gaps[:2]) + "."
        cites = _port_cites(view, 1)
    return {
        "narrative": f"{len(view['events'])} flows from one host were observed.",
        "hypotheses": [{"kind": "benign", "explanation": "scheduled or authorised activity"},
                       {"kind": "malicious", "explanation": "scanning, guessing or flooding by an unauthorised host"}],
        "verdict": verdict, "rationale": rationale, "citations": cites, "gaps": gaps,
    }


def _counterfactual(view: dict, analyst: dict) -> dict:
    sid, verdict = view["scenario_id"], analyst["verdict"]
    cfs: list[dict] = []
    for g in analyst.get("gaps", [])[:2]:
        cfs.append({"factor": f"{g['name']} turns out to support a benign explanation", "changed_to": "covering record / exact value found",
                    "verdict": "BENIGN", "plausible": True})
        cfs.append({"factor": f"{g['name']} turns out to support a malicious explanation", "changed_to": "no covering record / exact value found",
                    "verdict": "ALERT", "plausible": True})
    if not cfs:
        other = "BENIGN" if verdict == "ALERT" else "ALERT"
        cfs.append({"factor": "a legitimate approval covered this activity" if verdict == "ALERT" else "the activity was unauthorised",
                    "changed_to": "yes", "verdict": other, "plausible": False})
    cited = [c["event_id"] for c in analyst.get("citations", []) if c.get("kind") == "event"]
    minimal = list(dict.fromkeys(cited))[:3] or [e["event_id"] for e in view["events"][:2]]
    pert = [{"detail": d, "verdict": verdict} for d in ("ticket number changed", "source port values changed", "byte counts changed by 3 percent")]
    if verdict != "ABSTAIN" and _h(sid, 13) == 0:  # a deliberately unstable case, to exercise the gate and the UI
        pert[1]["verdict"] = "BENIGN" if verdict == "ALERT" else "ALERT"
    return {"counterfactuals": cfs, "minimal_evidence_event_ids": minimal, "perturbations": pert}


def _requester(analyst: dict) -> dict:
    gaps = [g for g in analyst.get("gaps", []) if g.get("blocking")]
    gaps.sort(key=lambda g: g["kind"] != "context")  # a whole missing record outweighs one cell
    return {"requests": [{k: g[k] for k in ("kind", "name", "event_id") if k in g and g[k] is not None} | {"reason": g["why"]} for g in gaps[:1]]}


def _baseline(view: dict, conf: bool) -> dict:
    verdict, rationale, cites = _decide(view, hallucinate=True)  # the baselines state exact values even for blurred cells
    gaps = _gaps(view)
    out: dict[str, Any] = {"verdict": verdict, "rationale": rationale, "citations": cites}
    if conf:
        out["confidence"] = 0.6 if gaps else 0.9
    return out


def respond(system: str, prompt: str) -> str:
    agent = re.search(r"^AGENT: (\w+)", prompt, re.M).group(1)
    view = json.loads(_block(prompt, "VIEW"))
    if agent == "analyst":
        out = _analyst(view)
    elif agent == "counterfactual":
        out = _counterfactual(view, json.loads(_block(prompt, "ANALYST")))
    elif agent == "requester":
        out = _requester(json.loads(_block(prompt, "ANALYST")))
    elif agent == "baseline_single":
        out = _baseline(view, conf=False)
    elif agent == "baseline_conf":
        out = _baseline(view, conf=True)
    else:
        raise ValueError(f"mock: unknown agent {agent!r}")
    return json.dumps(out)


def mock_backend() -> MockBackend:
    return MockBackend(responder=respond, model="mock-agents-1")


def mock_client(cache: LLMCache | None = None) -> LLMClient:
    return LLMClient(mock_backend(), cache or LLMCache(":memory:"))
