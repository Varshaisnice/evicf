"""Assemble results/site_data.json: every number the UI shows (the UI never types a number).

  python scripts/export_results.py            # evaluates the rules (about a minute) and writes results/site_data.json
  python scripts/export_results.py --reuse    # reuse results/rule_eval.json from the last run

Sources (all measured from files): the data/protocol facts (src/evicf/facts.py), the shortcut audits (results/*.json), the rule
baselines on corrupted views (src/evicf/eval/rule_eval.py) and the saved CaseResults in results/replay/ for the LLM systems. LLM rows
carry `source`: "mock" rows come from the scripted offline backend and are NOT results; "measured" rows come from a real model.
"""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.agents.data_access import CaseData
from evicf.agents.models import SCHEMA_VERSION
from evicf.agents.pipeline import load_case_result
from evicf.agents.promptlib import prompt_hashes
from evicf.config import Settings
from evicf.eval.claim import claim_test
from evicf.eval.metrics import breakdown, row_from_case_result, summarise
from evicf.eval.rule_eval import evaluate_rules
from evicf.facts import collect_facts


def shortcut_rows(facts: dict) -> dict:
    real = []
    for cond, by_view in facts["shortcut_real"]["relative"].items():
        for view, rules in by_view.items():
            for rule, m in rules.items():
                real.append({"rule": rule, "attacker_stratum": cond.startswith("with_"), "ip_mode": view, **m["test"], "recall_on_ambiguous": m["recall_on_ambiguous"]})
    synth = []
    for fit, by_cond in facts["shortcut_synth"].items():
        for cond, rules in by_cond.items():
            for rule, m in rules.items():
                for subset in ("test", "week1"):
                    synth.append({"rule": rule, "fit_on": fit, "ip_mode": cond, "subset": subset, **m[subset]})
    return {"real": real, "synthetic": synth,
            "note": "F1 is for the malicious class; on the synthetic set (50/50) the chance measure is accuracy 0.5."}


def llm_rows(replay_dir: Path, attacker_ids: set[str] | None = None) -> tuple[list[dict], list[dict], list[dict]]:
    """One row per (system, set, ip view, corruption, withheld, backend). Real rows also get a second row without the attacker-address stratum."""
    groups: dict[tuple, list] = defaultdict(list)
    for f in sorted(replay_dir.glob("*.json")):
        if f.name == "index.json":
            continue
        res = load_case_result(f)
        row = row_from_case_result(res)
        key = (res.system, row["set"], res.condition.ip_mode, res.condition.corruption_level, res.condition.context_withheld, res.meta.backend)
        groups[key].append((row, res))
    metrics, pf, pt = [], [], []
    for (system, set_, ip, level, wh, backend), items in groups.items():
        rows = [r for r, _ in items]
        cond = {"system": system, "kind": "llm", "source": "mock" if backend == "mock" else "measured", "backend": backend, "set": set_,
                "subset": "replay_sample" if backend == "mock" else "week1", "ip_mode": ip, "corruption": level, "context_withheld": wh}
        metrics.append({**cond, **summarise(rows)})
        if set_ == "real" and attacker_ids is not None and backend != "mock":
            sub = [r for r in rows if r["scenario_id"] not in attacker_ids]
            metrics.append({**{**cond, "subset": "week1_no_attacker_stratum"}, **summarise(sub)})
        if set_ == "synthetic":
            pf += [{**cond, **b} for b in breakdown(rows, "differs_in")]
            pt += [{**cond, **b} for b in breakdown(rows, "template")]
    return metrics, pf, pt


def final_extras(replay_dir: Path) -> tuple[dict, list[dict]]:
    """Headline-claim test and the measured usage (calls, tokens, estimated cost) per system and corruption level, from the saved real results."""
    rows, use = [], defaultdict(lambda: {"cases": 0, "calls": 0, "cache_hits": 0, "in_tokens": 0, "out_tokens": 0, "cost_usd_estimated": 0.0, "latency_s": 0.0})
    for f in sorted(replay_dir.glob("*.json")):
        if f.name == "index.json":
            continue
        res = load_case_result(f)
        if res.meta.backend == "mock":
            continue
        rows.append(dict(row_from_case_result(res), system=res.system, corr=res.condition.corruption_level, withheld=res.condition.context_withheld, ip_mode=res.condition.ip_mode))
        u = use[(res.system, rows[-1]["set"], res.condition.corruption_level, res.condition.context_withheld, res.condition.ip_mode)]
        u["cases"] += 1
        u["calls"] += res.usage.calls
        u["cache_hits"] += res.usage.cache_hits
        u["in_tokens"] += res.usage.in_tokens
        u["out_tokens"] += res.usage.out_tokens
        u["cost_usd_estimated"] += res.usage.cost_usd
        u["latency_s"] += res.usage.latency_s
    usage = [{"system": k[0], "set": k[1], "corruption": k[2], "context_withheld": k[3], "ip_mode": k[4], **{a: round(b, 4) for a, b in v.items()}} for k, v in sorted(use.items(), key=str)]
    return claim_test(rows, expected_per_cell={"real": 60, "synthetic": 60, "synthetic_withheld": 60}), usage


def main() -> None:
    s = Settings()
    facts = collect_facts()
    if facts is None:
        sys.exit("missing data/results files: run build_dataset.py, build_synthetic.py, audit_synthetic.py first")
    cache = s.results_dir / "rule_eval.json"
    if "--reuse" in sys.argv and cache.exists():
        rules = json.loads(cache.read_text())
    else:
        data = CaseData(s)
        rules = evaluate_rules(data, pd.read_csv(s.manifest_path), pd.read_csv(s.manifest_synth_path))
        data.close()
        cache.write_text(json.dumps(rules), encoding="utf-8")
    replay_dir = Path(sys.argv[sys.argv.index("--replay-dir") + 1]) if "--replay-dir" in sys.argv else s.results_dir / "replay"
    man, sman = pd.read_csv(s.manifest_path), pd.read_csv(s.manifest_synth_path)
    claim_result, usage_rows = final_extras(replay_dir) if ("--replay-dir" in sys.argv and replay_dir.exists()) else (None, [])
    attacker_ids = set(man.loc[man["stratum"] == "benign_attacker_ip", "scenario_id"])
    llm, llm_pf, llm_pt = llm_rows(replay_dir, attacker_ids) if replay_dir.exists() else ([], [], [])
    status_path = s.results_dir / "final" / "status.json"
    completeness = json.loads(status_path.read_text(encoding="utf-8")) if status_path.exists() and "--replay-dir" in sys.argv else None
    if completeness is not None:
        jobs = {j["job_id"]: j for j in json.loads((s.results_dir / "final" / "jobs.json").read_text(encoding="utf-8"))["jobs"]}
        cells: dict[str, dict] = {}
        for jid, st in completeness["jobs"].items():
            j = jobs[jid]
            c = cells.setdefault(f"{j['block']}|{j['system']}|{j['set']}|c{int(round(j['corruption'] * 100))}", {"planned": 0, "done": 0, "failed_infra": 0, "failed_format": 0, "failed_safety": 0, "pending": 0})
            c["planned"] += 1
            c[st["state"]] += 1
        failed = [{"job_id": jid, "state": st["state"], "attempts": st["attempts"], "error": st["error"]} for jid, st in completeness["jobs"].items()
                  if st["state"] not in ("done", "pending")]
        completeness = {"updated_utc": completeness["updated_utc"], "summary": completeness["summary"], "total_jobs": completeness["total_jobs"], "cells": cells,
                        "stopped": completeness.get("stopped"), "failed_to_run": failed}
    index = [{"scenario_id": r.scenario_id, "set": "real", "split": r.split, "week1": bool(r.week1)} for r in man.itertuples()]
    index += [{"scenario_id": r.scenario_id, "set": "synthetic", "split": r.split, "week1": bool(r.week1)} for r in sman.itertuples()]
    any_mock = any(m["source"] == "mock" for m in llm)
    site = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "schema_version": SCHEMA_VERSION, "seed": s.seed,
            "real_manifest_sha256": facts["real_protocol"]["manifest_sha256"], "synthetic_manifest_sha256": facts["synth"]["manifest_sha256"],
            "synthetic_scenarios_sha256": facts["synth"]["scenarios_sha256"], "prompt_hashes": prompt_hashes(),
            "model_prices_verified": False,
            "project_title": "EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs",
            "counterfactual_note": "The counterfactual step is a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline (post-hoc twin analysis).",
            "cost_note": "All cost figures are estimated; prices unverified. Real total from AI Studio: Rs ____ (to be filled by the project owner).",
            "llm_backend_note": ("LLM rows marked source=mock come from the scripted offline backend: they demonstrate the plumbing and are NOT results."
                                 if any_mock else "LLM rows are from real model runs." if llm else "No LLM rows yet."),
        },
        "dataset": {k: facts[k] for k in ("dataset", "real_protocol", "synth")},
        "shortcut_audit": shortcut_rows(facts),
        "rules": rules["rules"], "llm": llm,
        "per_factor": rules["per_factor"] + llm_pf, "per_template": rules["per_template"] + llm_pt,
        "request_correctness": [{k: m[k] for k in ("system", "source", "set", "subset", "ip_mode", "corruption", "context_withheld", "request_correctness") if k in m}
                                for m in rules["rules"] + llm if m.get("request_correctness")],
        "completeness": completeness,
        "claim_test": claim_result, "usage": usage_rows,
        "scenario_index": index,
        "replay_index": json.loads((replay_dir / "index.json").read_text()) if (replay_dir / "index.json").exists() else [],
    }
    out = s.results_dir / "site_data.json"
    out.write_text(json.dumps(site, indent=1, default=str), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size // 1024} KB): {len(site['rules'])} rule rows, {len(llm)} LLM rows ({'mock' if any_mock else 'measured'}), "
          f"{len(site['per_factor'])} per-factor rows, {len(index)} scenarios indexed")


if __name__ == "__main__":
    main()
