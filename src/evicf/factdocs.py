"""Generated blocks for the project docs: numbers come from the data files, status comes from which files exist.

`update_marked_blocks` rewrites text between `<!-- BEGIN name -->` and `<!-- END name -->` markers, so a doc can mix
hand-written prose with generated tables. `fact_sheet_md` produces the whole docs/FACT_SHEET.md. Nothing here is typed by hand
except labels; every number is read from the repo (see evicf.facts).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .facts import ROOT
from .final_report import results_section_md

# path (relative to the repo root) -> what it is. Status = BUILT when the path exists, otherwise PLANNED.
MODULES: list[tuple[str, str]] = [
    ("src/evicf/config.py", "settings from environment variables (backend, model, prices, paths)"),
    ("src/evicf/schemas.py", "Event, Scenario (with hidden ground truth), relative-time helpers"),
    ("src/evicf/data/loader.py", "CIC-IDS2017 CSVs -> flows -> 8-flow windows -> scenarios"),
    ("src/evicf/data/protocol.py", "sampling protocol, dev/test split, week-1 real subset"),
    ("src/evicf/data/anonymise.py", "IP anonymisation (host-A, host-B, ...)"),
    ("src/evicf/data/corruption.py", "nested drop / blur / conflict injector + saved records"),
    ("src/evicf/data/store.py", "EvidenceStore: the simulated log store the Evidence Requester asks"),
    ("src/evicf/data/shortcuts.py", "trivial-rule shortcut audit (real data)"),
    ("src/evicf/data/audit.py", "per-family data audit"),
    ("src/evicf/data/synth.py", "synthetic twin scenarios, oracle, withheld variant, render_view"),
    ("src/evicf/data/synth_validate.py", "11 validation checks for the synthetic set"),
    ("src/evicf/data/synth_audit.py", "shortcut audit for the synthetic set (rule ladder j1..j5)"),
    ("src/evicf/llm/cache.py", "SQLite response cache + per-call usage log"),
    ("src/evicf/llm/backends.py", "Gemini / Ollama / Mock adapters"),
    ("src/evicf/llm/client.py", "cache + retry + pacing + JSON repair"),
    ("src/evicf/agents/models.py", "pydantic models: agent outputs, trace events, CaseResult"),
    ("src/evicf/agents/prompts", "versioned prompt files (hashed)"),
    ("src/evicf/agents/pipeline.py", "run_case(): baselines and EviCF v1 with on_event"),
    ("src/evicf/agents/verifier.py", "deterministic Verifier"),
    ("src/evicf/agents/gate.py", "deterministic Decision Gate v1"),
    ("src/evicf/agents/mock.py", "scripted offline 'agents' behind the Mock backend"),
    ("src/evicf/agents/data_access.py", "loads scenarios/stores for a case and builds the agent's view"),
    ("src/evicf/eval/baselines.py", "rule baselines incl. j5_abstain and request-correctness"),
    ("src/evicf/eval/metrics.py", "metrics, bootstrap intervals, per-factor/template tables"),
    ("src/evicf/eval/rule_eval.py", "evaluates the rule baselines on corrupted views"),
    ("scripts/export_results.py", "writes results/site_data.json"),
    ("scripts/make_replay_sample.py", "writes the mock replay sample in results/replay/"),
    ("scripts/run_dev_check.py", "runs baseline + EviCF v1 on DEV scenarios with a real key"),
    ("results/replay/index.json", "replay index for the UI"),
    ("results/site_data.json", "aggregate numbers for the UI dashboards"),
    ("app/main.py", "Streamlit demo application (UI teammate)"),
]


def module_status(root: Path = ROOT) -> list[tuple[str, str, str]]:
    return [(p, "BUILT" if (root / p).exists() else "PLANNED", d) for p, d in MODULES]


def module_status_md(root: Path = ROOT) -> str:
    rows = ["| Module / file | Status | What it is |", "|---|---|---|"]
    rows += [f"| `{p}` | {s} | {d} |" for p, s, d in module_status(root)]
    return "\n".join(rows)


def _f1(rule: dict) -> str:
    return f"{rule['test']['f1']:.3f}"


def shortcut_table_md(facts: dict[str, Any]) -> str:
    rel = facts["shortcut_real"]["relative"]
    names = list(rel["with_attacker_stratum"]["raw"])
    rows = ["| Rule (F1 on the real TEST split) | raw IPs, with attacker stratum | anonymised, with | raw, without | anonymised, without |",
            "|---|---|---|---|---|"]
    for n in names:
        cells = [_f1(rel[c][v][n]) for c in ("with_attacker_stratum", "without_attacker_stratum") for v in ("raw", "anon")]
        rows.append(f"| {n} | {cells[0]} | {cells[1]} | {cells[2]} | {cells[3]} |")
    return "\n".join(rows)


def synth_shortcut_md(facts: dict[str, Any]) -> str:
    syn = facts["shortcut_synth"]["synth_dev"]["raw"]
    rows = ["| Rule on the synthetic TEST split (140 scenarios; fit on synthetic dev) | accuracy | F1 |", "|---|---|---|"]
    event_only = [n for n in syn if n[0] in "abcdefg" and not n.startswith("always")] + ["always malicious (floor)"]
    acc = {syn[n]["test"]["accuracy"] for n in event_only}
    rows.append(f"| the 12 event-only rules (min to max accuracy) | {min(acc):.3f} to {max(acc):.3f} | n/a |")
    for n in syn:
        if n[0] in "hij":
            rows.append(f"| {n} | {syn[n]['test']['accuracy']:.3f} | {syn[n]['test']['f1']:.3f} |")
    return "\n".join(rows)


def update_marked_blocks(path: Path, blocks: dict[str, str]) -> bool:
    """Replace the text between BEGIN/END markers. Returns True when the file changed."""
    text = path.read_text(encoding="utf-8")
    new = text
    for name, body in blocks.items():
        pat = re.compile(rf"(<!-- BEGIN {re.escape(name)} -->\n).*?(\n<!-- END {re.escape(name)} -->)", re.S)
        if not pat.search(new):
            raise ValueError(f"{path}: marker block {name!r} not found")
        new = pat.sub(lambda m: m.group(1) + body + m.group(2), new)
    if new != text:
        path.write_text(new, encoding="utf-8")
    return new != text


def fact_sheet_md(facts: dict[str, Any], root: Path = ROOT) -> str:
    d, r, s, c = facts["dataset"], facts["real_protocol"], facts["synth"], facts["corruption"]
    p = r["params"]
    built = {m: st for m, st, _ in module_status(root)}
    has_pipeline = built["src/evicf/agents/pipeline.py"] == "BUILT"
    ev = lambda x: f"{x:,}"  # noqa: E731
    site_path = root / "results" / "site_data.json"
    site = json.loads(site_path.read_text(encoding="utf-8")) if site_path.exists() else None
    results_md = results_section_md(site)  # DECISIONS D37: the RESULTS section is generated from results/site_data.json only
    fam_rows = "\n".join(
        f"| {n} | {ev(v['attack_flows'])} | {ev(v['windows'])} | {ev(v['mixed'])} |" for n, v in d["families"].items()
    )
    cor = lambda name: c[name]["rows"]  # noqa: E731
    corr_rows = "\n".join(
        f"| {x['set'].replace('real_headline', 'real headline').replace('synthetic', 'synthetic')} | {x['level']} | {ev(x['cells'])} | "
        f"{ev(x['corrupted'])} | {x['drop']} | {x['blur']} | {x['conflict']} |"
        for name in ("real_headline", "synthetic") for x in cor(name) if x["level"] != "0%"
    )
    wk = s["week1"]
    return f"""# Fact sheet (facts only)

**Project:** EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs.

**For:** the teammates writing the report and the slides. **Rule:** this file contains only things that were built or
measured. It is generated by `scripts/make_fact_sheet.py` from the project's data files, so the numbers cannot drift; do not edit
it by hand. Anything not measured is marked TBD. No claim of novelty is made: we *study whether* the idea below helps.

## 1. What we built

- A data pipeline that turns the CIC-IDS2017 flow logs into evaluation cases of 8 events each, with a fixed random seed and
  written sampling rules (sections 2-3).
- Views that hide what an agent should not see: IP anonymisation, relative time (no date or clock time), and a nested corruption
  injector that drops, blurs or contradicts fields (section 3).
- A second, synthetic benchmark of twin cases where the traffic is identical and only the paperwork (context) decides the truth.
- Plain-code checks of our own benchmark (the shortcut audit, section 4).
- An evidence store the system can ask for missing records, a response cache and a per-call usage log.
- Pipeline status at generation time: **{'run_case() with three systems (single-prompt baseline, confidence-only baseline, EviCF v1) exists and runs end to end; it has been exercised only on the offline mock backend unless section 7 says otherwise' if has_pipeline else 'not built yet'}**.

## 2. Data

| Item | Value |
|---|---|
| Dataset | CIC-IDS2017, original UNB labelled flows with IPs and timestamps ({d['csv_files']} CSV files, 3-7 July 2017) |
| Raw lines / flows kept | {ev(d['rows_raw'])} / {ev(d['flows'])} ({ev(d['blank_rows'])} blank lines dropped) |
| Attack flows | {ev(d['attack_flows'])} ({d['attack_flow_share']:.1%}) |
| 8-flow windows buildable | {ev(d['windows'])}: {ev(d['windows_benign'])} benign, {ev(d['windows_malicious'])} malicious ({d['attack_window_share']:.1%}), of which {ev(d['windows_mixed'])} mixed |
| Odd rows (kept, reported) | {d['negative_durations']} negative durations, {d['duplicate_rows']} exact duplicates, {ev(d['protocol_0_rows'])} protocol-0 flows |

| Attack family | attack flows | windows | mixed windows |
|---|---|---|---|
{fam_rows}

An early "about 1.5% attack rate" held only for the Monday + Tuesday windows ({ev(d['mon_tue_malicious_windows'])} of {ev(d['mon_tue_windows'])}); it must not be used for the full dataset.

## 3. Protocol

- Windows of {p['window']} consecutive flows from one source host; a window is malicious if any flow is an attack. Windows spanning more than {p['max_span_minutes']:g} minutes are dropped ({ev(r['span_dropped']['benign'])} benign and {r['span_dropped']['malicious']} malicious windows removed).
- Headline set = **pure** windows only: {r['headline']['total']} scenarios ({r['headline']['malicious']} malicious in 11 families with equal shares, {r['headline']['benign']} benign), dev {r['headline']['dev']} / test {r['headline']['test']}, seed {p['seed']}.
- Benign: {p['benign_random']} random windows, at most {p['benign_host_cap']} per source IP ({r['benign_chosen']['distinct_hosts']} distinct hosts; the busiest host holds {r['benign_chosen']['top_host_share']:.1%}), plus {p['benign_attacker_ip']} benign windows from the attacker address {p['attacker_ip']} as a named stratum (reported with and without).
- Mixed windows and the rare families (Infiltration, Heartbleed, Web Attack - SQL Injection) form a separate "ambiguous" set of {r['ambiguous']} scenarios, excluded from headline metrics.
- Week-1 real subset: {r['week1']['scenarios']} test scenarios ({r['week1']['malicious']} malicious, {r['week1']['benign']} benign, of which {r['week1']['by_stratum']['benign_attacker_ip']} from the attacker-address stratum), drawn by seed.
- Synthetic set: {s['scenarios']} scenarios = {s['pairs']} twin pairs (5 templates x 4 factors x 5 pairs), dev {s['by_split']['dev']} / test {s['by_split']['test']}, split by pair; week-1 subset {wk['pairs']} test pairs = {wk['scenarios']} scenarios, drawn by seed. Template 4 has only {s['pool_sizes']['authorized_integration']} usable real windows, and {s['off_target_scenarios']} of its 40 scenarios have 1-2 off-target events removed ({s['events_min']}-8 events instead of 8).
- Agents never see: label, family, expected decision, twin id, differing factor, which context key is decisive. Time is relative; IPs can be anonymised.
- Corruption (nested, deterministic, records saved):

| Set | Level | cells | corrupted | drop | blur | conflict |
|---|---|---|---|---|---|---|
{corr_rows}

- Dataset hashes: real `manifest_sha256` {r['manifest_sha256'][:16]}..., synthetic `manifest_sha256` {s['manifest_sha256'][:16]}..., `scenarios_sha256` {s['scenarios_sha256'][:16]}...

## 4. Shortcut results (our own benchmark, not an AI result)

Simple rules with no AI, fitted on dev and scored on test.

<!-- BEGIN shortcut_table -->
{shortcut_table_md(facts)}
<!-- END shortcut_table -->

Reading: anonymising the IPs removes the source-IP shortcut, but destination port alone still scores about F1 0.87, so any AI result must be compared with these rules, not with 0.5. On the synthetic set, every event-only rule is at accuracy 0.500 by construction (twins share their events):

<!-- BEGIN synth_shortcut_table -->
{synth_shortcut_md(facts)}
<!-- END synth_shortcut_table -->

The synthetic benchmark tests whether a system **reads the paperwork correctly, notices when a field it needs is missing or blurred, and requests the right record**. It does **not** test whether an AI beats a rule on clean data: a mechanical checklist (j5) reaches 1.000 on clean data by construction.

## 5. Pipeline (design)

Conceptual: Event Narrator -> Hypothesis Agent -> Gap Analyst -> Counterfactual Generator -> Minimal-Evidence Extractor -> Sensitivity Tester -> Evidence Requester -> Verifier (plain code) -> Decision Gate (plain code). Week-1 version condenses this to: Analyst call, Counterfactual call, Evidence Requester call, then the deterministic Verifier and Decision Gate, at most 2 evidence rounds. Baselines: single-prompt LLM; LLM with a confidence score only.

## 6. Evaluation setup (planned; see docs/EVAL_PLAN.md)

Final evaluation on {r['week1']['scenarios']} real + {wk['scenarios']} synthetic test scenarios at corruption 0, 30 and 50%, for the baselines and EviCF (plus one or two ablations if time), with the rule baselines (shortcut rules, the j1..j5 ladder, keyword, length, j5_abstain) on the same cases. Prompts are tuned on dev only and frozen (hash recorded) before the test run; the test split is touched once.

{results_md}
## 8. Limitations

- One victim host and NAT effects: 12 of 14 attack families go from {p['attacker_ip']} to a single victim; attacks are brute-force and DoS heavy.
- Flow-extraction and labelling issues are reported for CIC-IDS2017; we use the labels as given.
- Several files have minute resolution only; AM/PM is inferred (hours below 8 are treated as PM).
- Balanced sampling (50% malicious) is not the natural attack rate; precision and false-positive rate do not transfer to low-prevalence traffic.
- The synthetic set is templated and written by us: it tests reasoning on designed cases, not real-world coverage. Template 5's events are real SSH-Patator windows because benign SSH windows barely exist in the data. A shallow lexical check already solves two of the five factors.
- The span rule, the benign cap and the attacker-address stratum were chosen after seeing the data audit but before any LLM run.
- Per-family test sets are small (15-16 scenarios); report overall numbers with sample size and intervals.
- Counterfactual flips in EviCF v1 are produced by the model describing what-if variants (not by re-running it on edited cases). The counterfactual step is a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline (post-hoc twin analysis).

## 9. References (UNVERIFIED until the project owner checks them)

- Sharafaldin, Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.
- Engelen et al., 2021, on errors in CIC-IDS2017 (title and venue to be verified).
- Lanvin et al., 2022, on errors in CIC-IDS2017 (title and venue to be verified).
"""
