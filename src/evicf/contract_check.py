"""Contract validation (C3): replay files and results/site_data.json against docs/INTERFACE_SPEC.md. No model calls.

`check_replay_dir(dir, expect_real_only)` and `check_site(site)` return a list of violations (strings); an empty list means the contract holds. Checks:
required fields and types (via the pydantic CaseResult, the executable version of the spec), schema_version, allowed trace event types and order, backend labels, no mock rows where
real results are expected, case_label neutrality in index.json (no family, template, expected answer), and no real IP address in anonymised views or trace prompts/responses.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .agents.models import SCHEMA_VERSION, CaseResult

EVENT_TYPES = {"case_started", "call_started", "call_finished", "evidence_requested", "verifier_result", "revision", "final"}
AGENTS = {"analyst", "counterfactual", "requester", "baseline_single", "baseline_conf"}
BACKENDS = {"mock", "gemini", "ollama"}
SYSTEMS_SPEC = {"evicf", "baseline_single", "baseline_conf"}  # the 3 systems of INTERFACE_SPEC section 1; evicf_nocf is an additive 4th (reported in docs/UI_SPEC_DELTA.md)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
FORBIDDEN_LABEL_WORDS = ("malicious", "benign", "attack", "alert", "abstain", "patator", "dos", "ddos", "bot", "xss", "portscan", "heartbleed", "infiltration", "injection", "brute",
                         "ssh", "ftp", "authorized", "authorised", "role", "scan", "template", "family", "twin", "pair", "window", "expected")
INDEX_KEYS = {"file", "scenario_id", "case_label", "set", "system", "ip_mode", "corruption_level", "context_withheld", "verdict", "correct", "backend"}
SITE_KEYS = ("meta", "dataset", "shortcut_audit", "rules", "llm", "per_factor", "per_template", "request_correctness", "scenario_index", "replay_index")
LLM_ROW_KEYS = ("system", "kind", "source", "backend", "set", "subset", "ip_mode", "corruption", "context_withheld", "n", "accuracy", "abstain_rate")
SCENARIO_INDEX_KEYS = {"scenario_id", "set", "split", "week1"}


def _ips(text: str) -> list[str]:
    return [m for m in IPV4.findall(text or "") if all(0 <= int(p) <= 255 for p in m.split("."))]


def check_case(d: dict[str, Any], name: str, real_only: bool, real_ips: set[str] | None = None) -> list[str]:
    v: list[str] = []
    try:
        res = CaseResult.model_validate(d)
    except Exception as e:  # noqa: BLE001
        return [f"{name}: does not validate as a CaseResult: {str(e)[:160]}"]
    if res.schema_version != SCHEMA_VERSION:
        v.append(f"{name}: schema_version {res.schema_version} != {SCHEMA_VERSION}")
    if res.condition.time_mode != "relative":
        v.append(f"{name}: time_mode is {res.condition.time_mode!r}, expected 'relative'")
    if res.meta.backend not in BACKENDS:
        v.append(f"{name}: unknown backend label {res.meta.backend!r}")
    if real_only and res.meta.backend == "mock":
        v.append(f"{name}: mock row where real results are expected")
    tr = res.trace
    types = [e.get("type") for e in tr]
    if not tr or types[0] != "case_started":
        v.append(f"{name}: trace does not start with case_started")
    if types and types[-1] != "final":
        v.append(f"{name}: trace does not end with a final event")
    for e in tr:
        if e.get("type") not in EVENT_TYPES:
            v.append(f"{name}: unknown trace event type {e.get('type')!r}")
        if e.get("type") in ("call_started", "call_finished") and e.get("agent") not in AGENTS:
            v.append(f"{name}: unknown agent {e.get('agent')!r}")
    for need in ("prompt", "response", "in_tokens", "out_tokens", "latency_s", "cache_hit", "cost_usd"):
        for e in tr:
            if e.get("type") == "call_finished" and need not in e:
                v.append(f"{name}: call_finished without {need}")
                break
    if res.correct != (res.final.verdict == res.ground_truth.expected_decision):
        v.append(f"{name}: `correct` disagrees with verdict vs expected_decision")
    if res.condition.ip_mode == "anon":
        for ev in d["view"]["events"]:  # plain dicts in the saved file
            for f in ("src_ip", "dst_ip"):
                val = str(ev.get(f) or "")
                if _ips(val) and (real_ips is None or val in real_ips):
                    v.append(f"{name}: real IP {val!r} in anonymised view ({ev.get('event_id')}.{f})")
        ctx = json.dumps(d["view"].get("context", {}), default=str)
        hits_ctx = sorted(set(_ips(ctx)) if real_ips is None else set(_ips(ctx)) & real_ips)
        if hits_ctx:
            v.append(f"{name}: real IP in the anonymised context: {hits_ctx[:3]}")
        leaks = {ip for e in tr for key in ("prompt", "response") for ip in _ips(str(e.get(key, "")))}
        # An IPv4-looking text is a LEAK only if it is a real address of the raw data. The model may invent a hypothetical address in a what-if ("changed_to": "192.168.1.50");
        # that is reported separately by the validator script as a note, not as a violation. Without the set of real addresses every IPv4-looking text is flagged.
        hits = sorted(leaks if real_ips is None else leaks & real_ips)
        if hits:
            v.append(f"{name}: real IP address in anonymised trace prompts/responses: {hits[:3]}")
    return v


def check_replay_dir(directory: Path, real_only: bool, real_ips: set[str] | None = None) -> tuple[list[str], dict[str, int]]:
    v: list[str] = []
    counts: dict[str, int] = {"files": 0, "mock": 0, "gemini": 0, "ollama": 0}
    for f in sorted(directory.glob("*.json")):
        if f.name == "index.json":
            continue
        d = json.loads(f.read_text(encoding="utf-8"))
        counts["files"] += 1
        counts[d.get("meta", {}).get("backend", "unknown")] = counts.get(d.get("meta", {}).get("backend", "unknown"), 0) + 1
        v += check_case(d, f.name, real_only, real_ips)
    ip = directory / "index.json"
    if not ip.exists():
        v.append(f"{directory.name}: index.json missing")
    else:
        idx = json.loads(ip.read_text(encoding="utf-8"))
        files = {p.name for p in directory.glob("*.json") if p.name != "index.json"}
        if {e["file"] for e in idx} != files:
            v.append(f"{directory.name}/index.json does not list exactly the files in the folder ({len(idx)} entries, {len(files)} files)")
        for e in idx:
            miss = INDEX_KEYS - set(e)
            if miss:
                v.append(f"index entry {e.get('file')}: missing keys {sorted(miss)}")
                continue
            lab = e["case_label"].lower()
            bad = [w for w in FORBIDDEN_LABEL_WORDS if re.search(rf"\b{w}\b", lab)]
            if not re.fullmatch(r"case \d+, (real|synthetic) traffic", lab) or bad:
                v.append(f"index entry {e['file']}: case_label {e['case_label']!r} is not neutral ({bad})")
            if e["backend"] not in BACKENDS:
                v.append(f"index entry {e['file']}: unknown backend {e['backend']!r}")
            if real_only and e["backend"] == "mock":
                v.append(f"index entry {e['file']}: mock row where real results are expected")
    return v, counts


def load_real_ips(raw_scenarios: Path) -> set[str]:
    """Every source / destination address of the RAW scenarios (data/processed/scenarios_raw.jsonl): the addresses that must never appear in an anonymised view."""
    ips: set[str] = set()
    for line in raw_scenarios.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        s = json.loads(line)
        for ev in s.get("events", []):
            for k in ("src_ip", "dst_ip"):
                if ev.get(k):
                    ips.add(str(ev[k]))
    return ips


def check_site(site: dict[str, Any], real_only: bool = True) -> list[str]:
    v: list[str] = []
    for k in SITE_KEYS:
        if k not in site:
            v.append(f"site_data.json: missing key {k!r}")
    meta = site.get("meta", {})
    for k in ("generated_at", "schema_version", "seed", "prompt_hashes", "llm_backend_note"):
        if k not in meta:
            v.append(f"site_data.json meta: missing {k!r}")
    if meta.get("schema_version") != SCHEMA_VERSION:
        v.append(f"site_data.json meta.schema_version {meta.get('schema_version')} != {SCHEMA_VERSION}")
    for i, m in enumerate(site.get("llm", [])):
        miss = [k for k in LLM_ROW_KEYS if k not in m]
        if miss:
            v.append(f"llm row {i}: missing {miss}")
            continue
        if m["backend"] not in BACKENDS:
            v.append(f"llm row {i}: unknown backend {m['backend']!r}")
        if m["source"] not in ("mock", "measured"):
            v.append(f"llm row {i}: source {m['source']!r}")
        if m["source"] == "mock" and m["backend"] != "mock" or m["source"] == "measured" and m["backend"] == "mock":
            v.append(f"llm row {i}: source {m['source']!r} contradicts backend {m['backend']!r}")
        if real_only and (m["source"] == "mock" or m["backend"] == "mock"):
            v.append(f"llm row {i}: mock row ({m['system']}, {m['set']}, c{m['corruption']})")
        if not isinstance(m["n"], int) or not 0 <= m["accuracy"] <= 1:
            v.append(f"llm row {i}: bad n or accuracy")
    for i, e in enumerate(site.get("scenario_index", [])):
        if set(e) != SCENARIO_INDEX_KEYS:
            v.append(f"scenario_index entry {i}: keys {sorted(e)} (ground truth must not be in the index)")
            break
    if real_only:
        for i, e in enumerate(site.get("replay_index", [])):
            if e.get("backend") == "mock" or e.get("source") == "mock":
                v.append(f"replay_index entry {i} ({e.get('file')}): mock row")
                break
    return v
