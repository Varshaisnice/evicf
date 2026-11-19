"""Demo support (Part C): choose five demo cases from the SAVED final results by fixed rules, and render docs/DEMO_SCRIPT.md from them. No model calls; nothing typed by hand.

Rules (all on anonymised-IP results, EviCF unless stated; ties broken by lowest corruption, then lowest scenario id; a scenario id is used for one demo case only):
  (a) withheld record, EviCF abstains in round 1, asks for the decisive record, gets it, ends correct          (synthetic, context_withheld)
  (b) EviCF ends with ABSTAIN and abstaining was justified: a decisive event field is corrupted (tier 1), else the decisive record is withheld at corruption > 0 (tier 2), else withheld at 0 (tier 3)
  (c) the single prompt gives a WRONG verdict (not an abstention) and EviCF is correct (tier 1); else the single prompt abstains and EviCF is correct (tier 2)
  (d) REAL traffic, EviCF abstains or is wrong at corruption > 0, and the free destination-port rule (fitted on dev) is right on the same corrupted view
  (e) EviCF where the Verifier flagged the most unsupported claims
"""
from __future__ import annotations

import re
from typing import Any, Callable, Optional

from .contract_check import _ips  # noqa: F401  (kept importable for the demo checks)

PORT_RULE = "rule:shortcut::c. dst port, mostly-malicious"


def key_of(d: dict) -> tuple:
    c = d["condition"]
    return d["scenario_id"], d["system"], c["ip_mode"], round(c["corruption_level"], 2), bool(c["context_withheld"])


def _first_revision_abstain(d: dict) -> bool:
    h = d["final"].get("revision_history") or []
    return bool(h) and h[0]["verdict_before"] == "ABSTAIN"


def select_cases(cases: dict[tuple, dict], port_rule_correct: Callable[[dict], Optional[bool]]) -> dict[str, dict]:
    """cases: key_of(d) -> CaseResult dict. Returns {'a'..'e': {'key': key, 'tier': ..., 'why': ...}}."""
    anon = {k: d for k, d in cases.items() if k[2] == "anon"}
    ev = {k: d for k, d in anon.items() if k[1] == "evicf"}
    used: set[str] = set()
    out: dict[str, dict] = {}

    def pick(letter: str, cands: list[tuple[int, tuple, str]]) -> None:
        cands = sorted((c for c in cands if c[1][0] not in used), key=lambda c: (c[0], c[1][3], c[1][0]))
        if cands:
            tier, k, why = cands[0]
            used.add(k[0])
            out[letter] = {"key": list(k), "tier": tier, "why": why, "candidates": len(cands)}

    pick("a", [(1, k, "withheld record: round-1 ABSTAIN, requested the decisive record, found it, ended correct") for k, d in ev.items()
               if k[0].startswith("syn-") and k[4] and d["correct"] and d["final"]["requested_evidence"] and _first_revision_abstain(d)
               and set(d["ground_truth"]["decisive_context_keys"]) & {r["name"] for r in d["final"]["requested_evidence"] if r.get("found")}])
    cb = []
    for k, d in ev.items():
        if not (k[0].startswith("syn-") and d["final"]["verdict"] == "ABSTAIN"):
            continue
        gt = d["ground_truth"]
        cor = {x["field"] for x in gt["corrupted_cells"]}
        if set(gt["decisive_event_fields"]) & cor:
            cb.append((1, k, "final ABSTAIN, and a decisive event field is corrupted (abstaining is justified)"))
        elif k[4] and gt["decisive_context_keys"]:
            cb.append((2 if k[3] > 0 else 3, k, "final ABSTAIN with the decisive record withheld (abstaining is justified)"))
    pick("b", cb)
    cc = []
    for k, d in ev.items():
        if d["correct"]:
            s = anon.get((k[0], "baseline_single", k[2], k[3], k[4]))
            if s and not s["correct"]:
                cc.append((1 if s["final"]["verdict"] != "ABSTAIN" else 2, k, "single-prompt wrong" if s["final"]["verdict"] != "ABSTAIN" else "single-prompt abstained"))
    pick("c", cc)
    cd = []
    for k, d in ev.items():
        if k[0].startswith("scn-") and k[3] > 0 and not d["correct"]:
            ok = port_rule_correct(d)
            if ok:
                cd.append((1 if d["final"]["verdict"] == "ABSTAIN" else 2, k, "EviCF " + ("abstains" if d["final"]["verdict"] == "ABSTAIN" else "is wrong") + " while the destination-port rule is right"))
    pick("d", cd)
    mx = max((len(d["final"]["unsupported_claims"]) for d in ev.values()), default=0)
    pick("e", [(1, k, f"the Verifier flagged {mx} unsupported claim(s)") for k, d in ev.items() if mx and len(d["final"]["unsupported_claims"]) == mx])
    return out


def story(d: dict) -> list[str]:
    """Plain steps of one saved trace, for the 'what the audience should see' column."""
    from .llm.client import _loads_lenient

    steps = []
    n_an = 0
    for e in d["trace"]:
        t = e.get("type")
        if t == "call_finished" and e.get("agent") in ("analyst", "baseline_single", "baseline_conf"):
            n_an += 1
            try:
                o = _loads_lenient(e["response"])
                gaps = [g.get("name") for g in o.get("gaps", []) if g.get("blocking", True)]
                steps.append(f"{'Analyst' if e['agent'] == 'analyst' else e['agent']} (pass {n_an}) says {str(o.get('verdict')).upper()}" + (f"; blocking gaps: {', '.join(g for g in gaps if g)}" if gaps else ""))
            except Exception:  # noqa: BLE001
                steps.append(f"{e['agent']} (pass {n_an}) answered")
        elif t == "call_finished" and e.get("agent") == "counterfactual":
            steps.append("Counterfactual call lists what-if variants (model-reported)")
        elif t == "evidence_requested":
            steps.append(f"Requester asks for {e.get('kind')} '{e.get('name')}'" + (f" of {e.get('event_id')}" if e.get("event_id") else "") + f"; the store {'returns it' if e.get('found') else 'has nothing'} (round {e.get('round')})")
        elif t == "verifier_result":
            steps.append("Verifier: all cited items check out" if e.get("ok") else f"Verifier flags {len(e.get('unsupported_claims', []))} unsupported claim(s)")
    f = d["final"]
    steps.append(f"Decision Gate: final {f['verdict']} (truth {d['ground_truth']['expected_decision']}, {'correct' if d['correct'] else 'not correct'}); gate says: {f['gate_reasons'][0] if f['gate_reasons'] else 'n/a'}")
    return steps


def cond_text(k: tuple) -> str:
    return f"ip_mode={k[2]}, corruption={k[3]}, context_withheld={k[4]}"


def file_name(k: tuple) -> str:
    return f"{k[0]}__{k[1]}__{k[2]}__c{int(round(k[3] * 100)):02d}__w{int(k[4])}.json"


TAKEAWAY = {
    "a": "On this synthetic case the system did what it is designed to do: it declined to guess, asked for exactly the missing record and then answered correctly. This is the setting where EviCF was clearly ahead of the baselines (see the withheld-record claim in docs/CLAIMS.md), but it is a code-generated test set.",
    "b": "By the rule of the abstention audit (a decisive field is corrupted, or the decisive record is withheld) declining is justified here: the system asked for more evidence, still lacked what it needed, and did not guess. It is one example; for real traffic justification is undefined, so no such statement can be made about real abstentions.",
    "c": "One case where the single prompt is wrong and EviCF is right. Over the whole real set EviCF was not better (docs/CLAIMS.md), so this is an illustration, not evidence of an advantage.",
    "d": "Honest limitation: on real traffic under corruption EviCF mostly declines or errs while a one-field destination-port rule is right (docs/CLAIMS.md). Do not present the LLM system as better than simple rules on real traffic.",
    "e": "The Verifier is plain code that checks every cited item against the case file. It caught claims the model could not support; unsupported-claim rates were low for all systems and no system was shown to have fewer (docs/CLAIMS.md).",
}
TITLE = {"a": "A withheld-record case: abstain, ask, answer", "b": "A justified abstention under corruption or missing context", "c": "Single prompt fails, EviCF succeeds",
         "d": "Real traffic: EviCF fails or over-abstains, a simple port rule is right (limitation)", "e": "The Verifier flags an unsupported claim"}


def render_demo_md(sel: dict[str, dict], cases: dict[tuple, dict], checks: dict[str, Any], site: dict) -> str:
    ct = site["claim_test"]
    comp = site.get("completeness") or {}
    L = ["# Demo script (five saved cases and a five-minute talk track)\n",
         "*EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs.* **Generated by `scripts/make_demo_script.py` from the saved final results (`results/demo/demo_cases.json`, "
         "`results/demo/demo_checks.json`, `results/site_data.json`); do not edit by hand.** Everything shown is a saved result of the frozen run; nothing is re-run. "
         "Wording must respect `docs/CLAIMS.md`.\n",
         "**Where the files are.** The saved results of the final run are in `results/replay_final/` (copies of `results/final/cases/`). The older folder `results/replay/` is frozen and holds only scripted mock samples "
         "and dev traces, so the demo cases are NOT in it; the file names below exist in `results/replay_final/`. In the app use `run_case(..., mode=\"replay\", replay_dir=\"results/replay_final\")`.\n",
         "## Cases\n",
         "| # | Case | Scenario | Condition | System | File (in results/replay_final) | Replay loads and re-emits its trace | Live mode, cache only |\n|---|---|---|---|---|---|---|---|"]
    for L_ in "abcde":
        if L_ not in sel:
            L.append(f"| {L_} | {TITLE[L_]} | NOT FOUND in the saved results | | | | | |")
            continue
        k = tuple(sel[L_]["key"])
        ck = checks.get(L_, {})
        L.append(f"| {L_} | {TITLE[L_]} | {k[0]} | {cond_text(k)} | {k[1]} | `{file_name(k)}` | {ck.get('replay', 'not checked')} | {ck.get('live_cache', 'not checked')} |")
    L.append("")
    for L_ in "abcde":
        if L_ not in sel:
            continue
        k = tuple(sel[L_]["key"])
        d = cases[k]
        L += [f"### Case {L_}: {TITLE[L_]}\n", f"- **Scenario / condition / system:** {k[0]} / {cond_text(k)} / {k[1]} (selected because: {sel[L_]['why']}; {sel[L_]['candidates']} candidate(s) met the rule).",
              f"- **File:** `results/replay_final/{file_name(k)}`.", "- **What the audience should see:**"]
        L += [f"  {i}. {s}" for i, s in enumerate(story(d), 1)]
        if L_ == "c":
            s = cases.get((k[0], "baseline_single", k[2], k[3], k[4]))
            if s:
                L.append(f"  Single-prompt on the same case: {s['final']['verdict']} (truth {s['ground_truth']['expected_decision']}) - `{file_name((k[0], 'baseline_single', k[2], k[3], k[4]))}`.")
        if L_ == "d":
            L.append("  The destination-port rule, fitted on the dev split and applied to the same corrupted view, gives the correct answer for this case.")
        if L_ == "e":
            L.append("  Flagged: " + "; ".join(d["final"]["unsupported_claims"][:2]))
        L += [f"- **Honest takeaway:** {TAKEAWAY[L_]}\n"]
    n_ok = sum(1 for v in checks.values() if v.get("replay", "").startswith("OK"))
    cached = [c for c in "abcde" if checks.get(c, {}).get("live_cache", "").startswith("fully cached")]
    L += ["## Checks (C2)\n", f"- Replay mode: {n_ok} of {len(sel)} chosen cases load through `run_case(mode=\"replay\")` and re-emit their full saved trace in order.",
          f"- Live mode, cache only (a guard raises instead of calling the API when a prompt is not in the cache): fully cached = {', '.join(cached) or 'none'}; "
          f"not fully cached = {', '.join(c for c in sel if c not in cached) or 'none'}. A fully cached case can be shown live for free; a case that is not fully cached would need a paid call and must be shown in replay.\n",
          "## Five-minute talk track\n", "Numbers are read from the saved data; say them as given and no more.\n"]
    real, syn, wh = ct["real"], ct["synthetic"], ct["synthetic_withheld"]
    f = lambda x: f"{x:.2f}"  # noqa: E731
    L += ["| Time | Say |", "|---|---|",
          "| 0:00 | The problem: network logs are often incomplete or contradictory. A careful analyst says \"I cannot decide, and here is the one record I need\". We built EviCF, a pipeline of AI calls with a plain-code Verifier and Decision Gate, to try that behaviour and to measure it honestly. |",
          f"| 0:45 | How we tested: {comp.get('total_jobs')} frozen runs on a test split we never tuned on - {real['n']['evicf']['0.0']} real CIC-IDS2017 windows and {syn['n']['evicf']['0.0']} synthetic twin cases, at 0, 30 and 50% corrupted fields, against a single-prompt baseline and a confidence-only baseline, plus simple rules. Real and synthetic are always reported separately. |",
          f"| 1:15 | Case a (withheld record): show it. \"It abstained, asked for exactly the missing record, and then answered.\" On this synthetic test EviCF scored {f(site['claim_test']['synthetic_withheld']['accuracy']['evicf']['0.0'])} at no corruption against {f(site['claim_test']['synthetic_withheld']['accuracy']['baseline_single']['0.0'])} for the single prompt. It is a code-generated set; say so. |",
          "| 2:00 | Case b (justified abstention): \"Abstaining is right when the deciding information is missing.\" |",
          f"| 2:30 | Case c (single prompt fails, EviCF right): \"One example; over all 60 real cases the systems were close, {f(real['accuracy']['evicf']['0.0'])} for EviCF against {f(real['accuracy']['baseline_single']['0.0'])} for the single prompt.\" |",
          f"| 3:00 | Case d (limitation): \"On real traffic a one-field destination-port rule beat every AI system, and under corruption the AI systems mostly abstained (EviCF abstained on {f(real['abstain_rate']['evicf']['0.3'])} of cases at 30% corruption).\" |",
          "| 3:45 | Case e (Verifier): \"A plain-code check caught unsupported claims; rates were low for every system, and none was shown to have fewer.\" |",
          f"| 4:15 | The headline question - does EviCF degrade more gracefully than a single prompt - came out **{real['verdict']}** on real, **{syn['verdict']}** on synthetic and **{wh['verdict']}** on the withheld set: we cannot say it does. The counterfactual step is a model-reported explanation; no accuracy benefit was shown, and its predicted flips were no better than a trivial baseline (post-hoc analysis). |",
          "| 4:45 | What is next: fix over-abstention in the Analyst (a diagnostic points there, not at the gate), a larger test set, a stronger model check. Costs are estimated; prices unverified. Questions. |", ""]
    L += ["**Do not say:** \"more robust\", \"counterfactuals improve accuracy\", \"beats rules on real traffic\", \"fewer unsupported claims\", or anything about novelty (see `docs/CLAIMS.md` section 2).\n"]
    return "\n".join(L) + "\n"
