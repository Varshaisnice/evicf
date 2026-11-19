"""Build the static Vercel site's data: web/data/app.json plus a copy of every saved final result in web/cases/.

The Vercel site (web/) is a replay-only rebuild of the Streamlit demo in app/. It reads ONLY what this script writes, and this script
reads only files the Streamlit app already reads (app/content/*.yaml, results/site_data.json, results/replay_final/, results/demo/,
docs/CLAIMS.md, docs/REFERENCES.md, docs/DEMO_SCRIPT.md). No pipeline code runs and no API is called.

Run it again whenever those inputs change, then commit web/:
    python scripts/build_web.py
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CONTENT = ROOT / "app" / "content"
RESULTS = ROOT / "results"
REPLAY = RESULTS / "replay_final"
DOCS = ROOT / "docs"
WEB = ROOT / "web"
OUT_DATA = WEB / "data"
OUT_CASES = WEB / "cases"

SITE_KEYS = ("meta", "shortcut_audit", "rules", "llm", "request_correctness", "claim_test", "posthoc_twin_cf", "posthoc_selective",
             "posthoc_abstention", "posthoc_gate")


def _table_rows(text: str, heading: str) -> list[list[str]]:
    """The body rows of the first Markdown table under a heading (same rule as app/services/data_loader.py)."""
    part = text.split(heading, 1)[-1] if heading in text else ""
    rows: list[list[str]] = []
    for line in part.splitlines():
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if not all(set(c) <= {"-", ":", " "} for c in cells):
                rows.append(cells)
        elif rows:
            break
    return rows[1:]


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def _facts(site: dict, levels: list[float], model: str) -> dict:
    ds = site.get("dataset") or {}
    base, real, syn = ds.get("dataset", {}), ds.get("real_protocol", {}), ds.get("synth", {})
    params, head, week = real.get("params", {}), real.get("headline", {}), real.get("week1", {})
    comp = site.get("completeness") or {}
    families = real.get("families", {})
    return {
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
        "levels": ", ".join(f"{int(x * 100)}%" for x in levels),
        "seed": (site.get("meta") or {}).get("seed"),
        "model": model,
    }


def main() -> None:
    content = {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) or {} for p in sorted(CONTENT.glob("*.yaml"))}
    site = json.loads((RESULTS / "site_data.json").read_text(encoding="utf-8"))
    index = json.loads((REPLAY / "index.json").read_text(encoding="utf-8"))

    # cases: copy every saved result the index names (git stores identical content once, so this costs no repo space)
    if OUT_CASES.exists():
        shutil.rmtree(OUT_CASES)
    OUT_CASES.mkdir(parents=True)
    twins: dict[str, list[tuple[str, str]]] = {}
    model = ""
    for e in index:
        src = REPLAY / e["file"]
        shutil.copyfile(src, OUT_CASES / e["file"])
        if not model:
            model = json.loads(src.read_text(encoding="utf-8"))["meta"]["model"]
        if e["set"] == "synthetic" and e["system"] == "evicf" and e["ip_mode"] == "anon" and e["corruption_level"] == 0 and not e["context_withheld"]:
            twin_id = json.loads(src.read_text(encoding="utf-8"))["ground_truth"]["twin_id"]
            twins.setdefault(twin_id, []).append((e["scenario_id"], e["file"]))
    twin_pairs = [{"twin_id": k, "files": [f for _, f in sorted(v)]} for k, v in sorted(twins.items()) if len(v) == 2]

    levels = sorted({e["corruption_level"] for e in index})
    keep = ("file", "scenario_id", "case_label", "set", "system", "ip_mode", "corruption_level", "context_withheld", "verdict")
    slim_index = [{k: e[k] for k in keep} for e in index]

    # demo cases, with the honest takeaway from the demo script
    demo_raw = json.loads(_read(RESULTS / "demo" / "demo_cases.json") or "{}")
    script = _read(DOCS / "DEMO_SCRIPT.md")
    takeaways = {m.group(1): m.group(2).strip() for m in re.finditer(r"### Case (\w):.*?\*\*Honest takeaway:\*\* (.*?)\n", script, flags=re.DOTALL)}
    demo = {}
    for letter, entry in demo_raw.items():
        sid, system, ip, level, withheld = entry["key"]
        demo[letter] = {"scenario_id": sid, "system": system, "ip_mode": ip, "level": level, "withheld": withheld, "takeaway": takeaways.get(letter, "")}

    limitations = [(r[0], r[1]) for r in _table_rows(_read(DOCS / "CLAIMS.md"), "## 3. Required wording for limitations") if len(r) >= 2]
    references = [(r[1].replace("*", ""), r[2].replace("*", "")) for r in _table_rows(_read(DOCS / "REFERENCES.md"), "# References") if len(r) >= 3]

    synth_week1 = lambda rows: [r for r in rows if r.get("set") == "synthetic" and r.get("subset") == "week1" and r.get("ip_mode") == "anon"]  # noqa: E731
    comp = site.get("completeness") or {}
    out = {
        "content": content,
        "site": {**{k: site.get(k) for k in SITE_KEYS},
                 "completeness": {"summary": comp.get("summary") or {}, "total_jobs": comp.get("total_jobs", 0)},
                 "per_factor": synth_week1(site.get("per_factor") or []),
                 "per_template": synth_week1(site.get("per_template") or [])},
        "facts": _facts(site, levels, model),
        "levels": levels,
        "index": slim_index,
        "twins": twin_pairs,
        "demo": demo,
        "limitations": limitations,
        "references": references,
    }
    OUT_DATA.mkdir(parents=True, exist_ok=True)
    (OUT_DATA / "app.json").write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    size = (OUT_DATA / "app.json").stat().st_size
    print(f"web/data/app.json: {size / 1024:.0f} KB; web/cases: {len(index)} files; twin pairs: {len(twin_pairs)}; demo cases: {len(demo)}")


if __name__ == "__main__":
    main()
