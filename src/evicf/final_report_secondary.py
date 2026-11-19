"""Section 10 of docs/FINAL_REPORT.md (and a compact version for the fact sheet): the secondary analyses A1-A3, generated ONLY from results/site_data.json
(keys posthoc_selective, posthoc_abstention, posthoc_gate). Every table is labelled "post-hoc / exploratory, defined after the main results"; the gate tables also carry
"diagnostic; test-set peeking by design; do not cite as performance". Nothing here changes the headline verdict or the frozen design.
"""
from __future__ import annotations

from typing import Any

LABEL = "post-hoc / exploratory, defined after the main results"
GATE_LABEL = "diagnostic; test-set peeking by design; do not cite as performance"
SLICE_TITLE = {"real_all": "REAL, all 60", "real_no_stratum": "REAL without the attacker-address stratum (50)", "synthetic_full": "SYNTHETIC, full context (60)",
               "synthetic_withheld": "SYNTHETIC, decisive record withheld (60)"}
SYS = {"baseline_single": "single-prompt", "baseline_conf": "confidence-only (abstain < 0.7)", "evicf": "EviCF", "evicf_nocf": "EviCF without counterfactuals (ablation)"}


def _f(x: Any, nd: int = 2) -> str:
    return "n/a" if x is None else f"{x:.{nd}f}"


def _ci(m: dict) -> str:
    return f"{_f(m['value'])} [{_f(m['ci_low'])}, {_f(m['ci_high'])}]"


def _pct(lv: float) -> str:
    return f"{int(round(lv * 100))}%"


def has_secondary(site: dict) -> bool:
    return all(k in site for k in ("posthoc_selective", "posthoc_abstention", "posthoc_gate"))


def _a1(site: dict, short: bool) -> list[str]:
    sel = site["posthoc_selective"]
    out = [f"### 10.1 Selective-prediction view ({LABEL})\n",
           "**Label: " + LABEL + ".** " + sel["note"] + " Intervals: bootstrap, 1,000 resamples, seed 42, resampling whole twin pairs for synthetic slices. 'Risk on answered' = 1 - accuracy on answered cases.\n"]
    wanted = ("real_all", "synthetic_full") if short else tuple(SLICE_TITLE)
    for key in wanted:
        cells = [c for c in sel["cells"] if c["slice"] == key]
        if not cells:
            continue
        out.append(f"**{SLICE_TITLE[key]}**\n")
        out.append("| system | corruption | n | answered | coverage [95% CI] | accuracy on answered [95% CI] | accuracy, abstentions counted wrong (MAIN, unchanged) [95% CI] |\n|---|---:|---:|---:|---|---|---|")
        for c in cells:
            if short and c["system"] == "evicf_nocf":
                continue
            out.append(f"| {SYS[c['system']]} | {_pct(c['corruption'])} | {c['n']} | {c['n_answered']} | {_ci(c['coverage'])} | {_ci(c['accuracy_answered'])} | {_ci(c['accuracy_main'])} |")
        out.append("")
    if not short:
        out.append("**Confidence-only: coverage and accuracy on answered cases as the threshold moves (exploratory sweep; the frozen threshold is 0.7).** Each cell: coverage / accuracy on answered.\n")
        for key in tuple(SLICE_TITLE):
            cs = {c["corruption"]: c for c in sel["cells"] if c["slice"] == key and c["system"] == "baseline_conf" and c.get("risk_coverage_points")}
            if not cs:
                continue
            lvs = sorted(cs)
            out.append(f"{SLICE_TITLE[key]}\n")
            out.append("| threshold | " + " | ".join(f"corruption {_pct(l)}" for l in lvs) + " |\n|---:|" + "---|" * len(lvs))
            for i, p in enumerate(cs[lvs[0]]["risk_coverage_points"]):
                out.append(f"| {p['threshold']}{' (frozen)' if p['frozen'] else ''} | " + " | ".join(
                    f"{_f(cs[l]['risk_coverage_points'][i]['coverage'])} / {_f(cs[l]['risk_coverage_points'][i]['accuracy_answered'])}" for l in lvs) + " |")
            out.append("")
    ev = [c for c in sel["cells"] if c["system"] == "evicf" and c["slice"] == "real_all"]
    if ev:
        a = {c["corruption"]: c for c in ev}
        out.append("**Reading (computed from the table above):** on real traffic EviCF answers " + ", ".join(f"{_f(a[l]['coverage']['value'])} of cases at {_pct(l)}" for l in sorted(a))
                   + " and is right on " + ", ".join(f"{_f(a[l]['accuracy_answered']['value'])}" for l in sorted(a)) + " of the answered ones. Its low main accuracy under corruption is therefore mostly "
                   "'declined to answer', not 'wrong answers'; but the answered subset is small and chosen by the system itself, so a high accuracy on answered cases is not a result to quote without its coverage.\n")
    return out


def _a2(site: dict, short: bool) -> list[str]:
    au = site["posthoc_abstention"]
    out = [f"### 10.2 Abstention audit ({LABEL})\n", "**Label: " + LABEL + ".** " + au["justification_rule"] + "\n"]
    wanted = ("synthetic_full", "synthetic_withheld")
    out.append("**Synthetic: justified vs unjustified abstentions** (per system and corruption level; n = 60 cases per cell).\n")
    out.append("| slice | system | corruption | abstentions | justified | unjustified | cases where abstaining was justified | of those, share that abstained |\n|---|---|---:|---:|---:|---:|---:|---:|")
    for c in au["justification"]:
        if c["slice"] in wanted and not (short and c["system"] == "evicf_nocf"):
            out.append(f"| {SLICE_TITLE[c['slice']]} | {SYS[c['system']]} | {_pct(c['corruption'])} | {c['abstentions']} | {c['justified']} | {c['unjustified']} | {c['cases_where_abstaining_was_justified']} | {_f(c['justified_cases_that_abstained'])} |")
    out.append("")
    if not short:
        out.append("**Real traffic: justification is undefined** (the ground truth names no decisive field for real windows), so only rates are reported.\n")
        out.append("| slice | system | corruption | n | abstain rate | abstain rate on attacks | abstain rate on benign |\n|---|---|---:|---:|---:|---:|---:|")
        for c in au["rates"]:
            if c["slice"] in ("real_all", "real_no_stratum"):
                out.append(f"| {SLICE_TITLE[c['slice']]} | {SYS[c['system']]} | {_pct(c['corruption'])} | {c['n']} | {_f(c['abstain_rate'])} | {_f(c['abstain_rate_on_attacks'])} | {_f(c['abstain_rate_on_benign'])} |")
        out.append("")
    out.append("**Top 5 reasons for abstaining**, counted over all abstentions of all corruption levels (a case can fire several rules; 'blocking gaps' are the missing items the Analyst named in its last reply).\n")
    out.append("| system | set | abstentions | top reasons (count) | top blocking gaps (count) |\n|---|---|---:|---|---|")
    for t in au["top_reasons"]:
        if short and t["system"] == "evicf_nocf":
            continue
        out.append(f"| {SYS[t['system']]} | {t['set']} | {t['abstentions']} | " + "; ".join(f"{a} ({b})" for a, b in t["top_reasons"]) + " | " + ("; ".join(f"{a} ({b})" for a, b in t["top_blocking_gaps"]) or "n/a") + " |")
    out.append("")
    return out


def _a3(site: dict, short: bool) -> list[str]:
    g = site["posthoc_gate"]
    chk = g["replay_check"]
    cells = [c for c in g["cells"] if c["system"] == "evicf"]
    by_an = sum(c["abstentions_where_the_analyst_itself_said_abstain"] for c in cells)
    by_gate = sum(c["abstentions_added_by_the_gate"] for c in cells)
    out = [f"### 10.3 Offline gate sensitivity ({LABEL}; {GATE_LABEL})\n",
           f"**Label: {LABEL}. {GATE_LABEL}.** {g['limits']}\n",
           f"Replay check: the frozen gate code reproduces the saved verdict in {chk['frozen_gate_reproduces_saved_verdict']} of {chk['cases_replayed']} EviCF and ablation cases, and the rule-by-rule copy in "
           f"{chk['variant_reproduces_saved_verdict']} of {chk['cases_replayed']} ({chk['skipped_no_inputs']} skipped).\n",
           f"**Main finding (computed):** over the EviCF cells below, {by_an} abstentions come from cases where the Analyst itself answered ABSTAIN in its last round, and only {by_gate} abstentions were added by the gate "
           "to an Analyst verdict that was ALERT or BENIGN. Switching off any single rule therefore changes few or no verdicts: the over-abstention is a property of the Analyst's own answers under "
           "corrupted logs, not of the gate's thresholds. (R3 'the Analyst cannot decide' fires on the Analyst's own ABSTAIN, and the gate passes that ABSTAIN through whether R3 is on or off.)\n"]
    out.append(f"*{GATE_LABEL}.* EviCF cells. 'Changed' = verdicts that differ from the saved one when that rule alone is off (maximum over R1..R5); 'all off' = the Analyst's own final-round verdict.\n")
    out.append("| slice | corruption | n | abstentions by the Analyst itself | abstentions added by the gate | rules fired (cases) | max changed verdicts, one rule off | frozen: abstain / accuracy / attack recall | all rules off: abstain / accuracy / attack recall |\n|---|---:|---:|---:|---:|---|---:|---|---|")
    for c in cells:
        fr = c["variants"][0]
        off = [v for v in c["variants"] if v["variant"].startswith("all five")][0]
        single = [v["changed_verdicts"] for v in c["variants"] if v["variant"].endswith("switched off") and v["variant"][0] == "R" and "+" not in v["variant"]]
        fired = ", ".join(f"{k}: {v}" for k, v in sorted(c["rule_fired_in_cases"].items())) or "none"
        out.append(f"| {SLICE_TITLE[c['slice']]} | {_pct(c['corruption'])} | {c['n']} | {c['abstentions_where_the_analyst_itself_said_abstain']} | {c['abstentions_added_by_the_gate']} | {fired} | "
                   f"{max(single) if single else 0} | {fr['abstain']} / {_f(fr['accuracy_main'])} / {_f(fr['attack_recall'])} | {off['abstain']} / {_f(off['accuracy_main'])} / {_f(off['attack_recall'])} |")
    out.append("")
    if not short:
        out.append(f"*{GATE_LABEL}.* Full per-rule variants for every EviCF cell (ablation cells are in results/posthoc/gate_sensitivity.json).\n")
        out.append("| slice | corruption | variant | abstain | accuracy (abstain wrong) | accuracy on answered | attack recall | false BENIGN (count) | false ALERT (count) | changed verdicts | abstentions turned correct | abstentions turned wrong |\n|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for c in cells:
            for v in c["variants"]:
                out.append(f"| {SLICE_TITLE[c['slice']]} | {_pct(c['corruption'])} | {v['variant']} | {v['abstain']} | {_f(v['accuracy_main'])} | {_f(v['accuracy_answered'])} | {_f(v['attack_recall'])} | {v['false_benign']} | "
                           f"{v['false_alert']} | {v['changed_verdicts']} | {v['abstentions_turned_into_correct']} | {v['abstentions_turned_into_wrong']} |")
        out.append("")
    out.append("**Use:** this points future work at the Analyst's behaviour under missing and blurred fields (and its prompt), not at the gate. It is a diagnostic on the test set, it does not describe a better system, "
               "and it is not to be cited as performance.\n")
    return out


def secondary_section(site: dict, short: bool = False) -> list[str]:
    if not has_secondary(site):
        return []
    head = ("## Secondary analyses (post-hoc / exploratory)\n" if short else "## 10. Secondary analyses (post-hoc / exploratory, defined after the main results)\n")
    intro = (f"**Label: {LABEL}.** These analyses were defined after the main results were known. They read the saved results only (no model calls), change nothing frozen, "
             "and are never used to change the headline verdict (UNCLEAR) or the design. Section 9 (counterfactual twin analysis) is the first post-hoc analysis; this section holds the rest. "
             "The main metric of every table in sections 3 to 7 is unchanged.\n")
    return [head, intro] + _a1(site, short) + _a2(site, short) + _a3(site, short)
