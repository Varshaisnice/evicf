"""Reads the data files and the text files, and caches them. Nothing here touches the pipeline or changes a file.

Every number on screen comes through this file (NFR-07): from results/site_data.json, the replay index, or the generated docs.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

import streamlit as st
import yaml

from settings import CONTENT, DEMO_CASES, DOCS, REPLAY_FINAL, SITE_DATA

PORT_RULE = "rule:shortcut::c. dst port, mostly-malicious"  # the rule named in docs/CLAIMS.md C3


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


# ---- text ------------------------------------------------------------------------------------------------------------
@st.cache_data(show_spinner=False)
def _yaml(path: str, stamp: float) -> dict:  # `stamp` is the file time: Streamlit skips arguments that start with "_", so the name matters
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def content(name: str) -> dict:
    """One file from app/content. The file time is part of the cache key, so an edit shows up on the next rerun."""
    path = CONTENT / f"{name}.yaml"
    return _yaml(str(path), _mtime(path))


# ---- aggregates ------------------------------------------------------------------------------------------------------
@st.cache_resource(show_spinner=False)
def _site_data(stamp: float) -> Optional[dict]:
    try:
        return json.loads(SITE_DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def site_data() -> Optional[dict]:
    """The aggregate file, read once. Treat it as read-only."""
    return _site_data(_mtime(SITE_DATA))


def llm_rows() -> list[dict]:
    """Measured LLM rows only. A mock row is not a result, so it never reaches a chart (FR-23, AC-9)."""
    return [r for r in (site_data() or {}).get("llm", []) if r.get("source") == "measured" and r.get("backend") != "mock"]


def mock_rows_present() -> bool:
    return any(r.get("source") == "mock" or r.get("backend") == "mock" for r in (site_data() or {}).get("llm", []))


def rule_rows() -> list[dict]:
    return (site_data() or {}).get("rules", [])


def is_partial() -> bool:
    c = (site_data() or {}).get("completeness") or {}
    return int((c.get("summary") or {}).get("done", 0)) < int(c.get("total_jobs", 0))


# ---- the case picker -------------------------------------------------------------------------------------------------
@st.cache_resource(show_spinner=False)
def _index(stamp: float) -> list[dict]:
    try:
        return json.loads((REPLAY_FINAL / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def replay_index() -> list[dict]:
    return _index(_mtime(REPLAY_FINAL / "index.json"))


def case_options(source: str) -> list[tuple[str, str]]:
    """[(scenario_id, neutral label)] for one source, in number order. Only neutral fields leave this function (FR-01)."""
    seen = {e["scenario_id"]: e["case_label"] for e in replay_index() if e["set"] == source}
    return sorted(seen.items(), key=lambda kv: int(kv[0].split("-")[1]))


def saved_levels() -> list[float]:
    return sorted({e["corruption_level"] for e in replay_index()})


def saved_systems() -> list[str]:
    return sorted({e["system"] for e in replay_index()})


# ---- demo cases ------------------------------------------------------------------------------------------------------
@st.cache_data(show_spinner=False)
def _demo(stamp_a: float, stamp_b: float) -> dict:
    """{letter: {scenario_id, system, ip_mode, level, withheld, takeaway}}. The takeaway is shown only after the reveal."""
    try:
        raw = json.loads(DEMO_CASES.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    try:
        script = (DOCS / "DEMO_SCRIPT.md").read_text(encoding="utf-8")
    except OSError:
        script = ""
    blocks = {m.group(1): m.group(2).strip() for m in re.finditer(r"### Case (\w):.*?\*\*Honest takeaway:\*\* (.*?)\n", script, flags=re.DOTALL)}
    out = {}
    for letter, entry in raw.items():
        sid, system, ip, level, withheld = entry["key"]
        out[letter] = {"scenario_id": sid, "system": system, "ip_mode": ip, "level": level, "withheld": withheld, "takeaway": blocks.get(letter, "")}
    return out


def demo_cases() -> dict:
    return _demo(_mtime(DEMO_CASES), _mtime(DOCS / "DEMO_SCRIPT.md"))


# ---- twin pairs ------------------------------------------------------------------------------------------------------
@st.cache_resource(show_spinner=False)
def _twins(stamp: float) -> list[dict]:
    pairs: dict[str, list[dict]] = {}
    for e in replay_index():
        if e["set"] == "synthetic" and e["system"] == "evicf" and e["ip_mode"] == "anon" and e["corruption_level"] == 0 and not e["context_withheld"]:
            try:
                d = json.loads((REPLAY_FINAL / e["file"]).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            pairs.setdefault(d["ground_truth"]["twin_id"], []).append(d)
    out = []
    for twin_id in sorted(pairs):
        members = sorted(pairs[twin_id], key=lambda d: d["scenario_id"])
        if len(members) == 2:
            out.append({"twin_id": twin_id, "members": members})
    return out


def twin_pairs() -> list[dict]:
    """Saved pairs (no corruption, full context). Holds ground truth: the screen shows it only after the reveal."""
    return _twins(_mtime(REPLAY_FINAL / "index.json"))


def index_verdict(scenario_id: str, system: str, level: float = 0.0, withheld: bool = False) -> Optional[dict]:
    for e in replay_index():
        if (e["scenario_id"], e["system"], e["ip_mode"], e["corruption_level"], e["context_withheld"]) == (scenario_id, system, "anon", level, withheld):
            return e
    return None


# ---- generated documents ---------------------------------------------------------------------------------------------
def _table_rows(text: str, heading: str) -> list[list[str]]:
    """The body rows of the first Markdown table under a heading."""
    part = text.split(heading, 1)[-1] if heading in text else ""
    rows = []
    for line in part.splitlines():
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if not all(set(c) <= {"-", ":", " "} for c in cells):
                rows.append(cells)
        elif rows:
            break
    return rows[1:]


@st.cache_data(show_spinner=False)
def _limitations(stamp: float) -> list[tuple[str, str]]:
    try:
        text = (DOCS / "CLAIMS.md").read_text(encoding="utf-8")
    except OSError:
        return []
    return [(r[0], r[1]) for r in _table_rows(text, "## 3. Required wording for limitations") if len(r) >= 2]


def limitations() -> list[tuple[str, str]]:
    """The required limitation wording, read live from docs/CLAIMS.md section 3 (topic, sentence)."""
    return _limitations(_mtime(DOCS / "CLAIMS.md"))


@st.cache_data(show_spinner=False)
def _references(stamp: float) -> list[tuple[str, str]]:
    try:
        text = (DOCS / "REFERENCES.md").read_text(encoding="utf-8")
    except OSError:
        return []
    rows = _table_rows(text, "# References")
    return [(r[1].replace("*", ""), r[2].replace("*", "")) for r in rows if len(r) >= 3]


def references() -> list[tuple[str, str]]:
    return _references(_mtime(DOCS / "REFERENCES.md"))


# ---- numbers for the text files --------------------------------------------------------------------------------------
def facts() -> dict[str, Any]:
    """Values the YAML text may use as {placeholders}, all read from data files, so no number is typed into the text."""
    d = site_data() or {}
    ds = (d.get("dataset") or {})
    base, real, syn = ds.get("dataset", {}), ds.get("real_protocol", {}), ds.get("synth", {})
    params, head, week = real.get("params", {}), real.get("headline", {}), real.get("week1", {})
    comp = d.get("completeness") or {}
    families = real.get("families", {})
    out: dict[str, Any] = {
        "flows": f"{base.get('flows', 0):,}",
        "families_total": len(base.get("families", {})),
        "window": params.get("window"),
        "max_span": params.get("max_span_minutes"),
        "benign_cap": params.get("benign_host_cap"),
        "attacker_benign": params.get("benign_attacker_ip"),
        "headline_total": head.get("total"),
        "headline_mal": head.get("malicious"),
        "headline_ben": head.get("benign"),
        "headline_dev": head.get("dev"),
        "headline_test": head.get("test"),
        "headline_families": sum(1 for f in families.values() if f.get("status") == "headline"),
        "case_study_families": ", ".join(k for k, f in families.items() if f.get("status") == "case_study"),
        "syn_pairs": syn.get("pairs"),
        "syn_scenarios": syn.get("scenarios"),
        "syn_templates": (syn.get("params") or {}).get("templates"),
        "week1_real": week.get("scenarios"),
        "week1_syn": (syn.get("week1") or {}).get("scenarios"),
        "week1_pairs": (syn.get("week1") or {}).get("pairs"),
        "jobs_done": f"{(comp.get('summary') or {}).get('done', 0):,}",
        "jobs_total": f"{comp.get('total_jobs', 0):,}",
        "levels": ", ".join(f"{int(x * 100)}%" for x in saved_levels()),
        "seed": (d.get("meta") or {}).get("seed"),
        "model": saved_model() or "",
    }
    return out


@st.cache_data(show_spinner=False)
def _saved_model(stamp: float) -> Optional[str]:
    index = replay_index()
    if not index:
        return None
    try:
        return json.loads((REPLAY_FINAL / index[0]["file"]).read_text(encoding="utf-8"))["meta"]["model"]
    except (OSError, ValueError, KeyError):
        return None


def saved_model() -> Optional[str]:
    return _saved_model(_mtime(REPLAY_FINAL / "index.json"))
