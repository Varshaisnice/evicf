"""docs/FINAL_REPORT.md and the RESULTS section of docs/FACT_SHEET.md, generated ONLY from results/site_data.json (nothing is typed by hand).

`final_report_md(site)` returns the full test-set report; `results_section_md(site)` the short RESULTS section of the fact sheet. Both return None-safe text: with no
measured LLM rows the fact sheet keeps its "TBD" sentence. All cost figures are labelled "estimated" (unverified prices). Dev numbers never appear here.
"""
from __future__ import annotations

from typing import Any

from .final_report_secondary import secondary_section

LEVELS = (0, 0.3, 0.5)
SYSTEMS = ("baseline_single", "baseline_conf", "evicf", "evicf_nocf")
LABEL = {"baseline_single": "single-prompt", "baseline_conf": "confidence-only (abstain < 0.7)", "evicf": "EviCF", "evicf_nocf": "EviCF without counterfactuals (ablation)"}
PORT_RULE = "rule:shortcut::c. dst port, mostly-malicious"
PACKET_RULE = "rule:shortcut::f. mean packets per flow"
SLICES = (
    ("real_all", "REAL traffic, all 60 test scenarios (incl. the 10 benign windows from the attacker's address)", "real", "week1", False),
    ("real_no_stratum", "REAL traffic WITHOUT the attacker-address stratum (50 scenarios)", "real", "week1_no_attacker_stratum", False),
    ("synthetic_full", "SYNTHETIC twin pairs, full context (60 scenarios)", "synthetic", "week1", False),
    ("synthetic_withheld", "SYNTHETIC twin pairs, decisive record WITHHELD (60 scenarios; correct behaviour = abstain, then request exactly that record)", "synthetic", "week1", True),
)


def _f(x: Any, nd: int = 2) -> str:
    return "n/a" if x is None else f"{x:.{nd}f}"


def _eq(a: float, b: float) -> bool:
    return abs(float(a) - float(b)) < 1e-9


def has_final_results(site: dict) -> bool:
    return any(m.get("source") == "measured" and m.get("backend") == "gemini" for m in site.get("llm", []))


def _llm(site: dict, system: str, set_: str, subset: str, level: float, wh: bool, ip: str = "anon") -> dict | None:
    for m in site.get("llm", []):
        if (m["system"] == system and m["set"] == set_ and m["subset"] == subset and m["ip_mode"] == ip and m["context_withheld"] == wh
                and _eq(m["corruption"], level) and m.get("source") == "measured"):
            return m
    return None


def _rule(site: dict, name: str, set_: str, subset: str, level: float, wh: bool, ip: str = "anon") -> dict | None:
    for m in site.get("rules", []):
        if (m["system"] == name and m["set"] == set_ and m["subset"] == subset and m["ip_mode"] == ip and m["context_withheld"] == wh and _eq(m["corruption"], level)):
            return m
    return None


def _row(label: str, m: dict | None) -> str:
    if m is None:
        return f"| {label} | not in the planned matrix for this slice (the ablation covers real and full-context synthetic only; see section 2) | | | | | | | |"
    rc = m.get("request_correctness")
    req = f"{_f(rc['recall'])} / {_f(rc['precision'])} (n={rc['cases_needing_a_request']})" if rc else "n/a"
    claims = f"{m['unsupported_claims']}/{m['claims_made']}" + (f" ({_f(m['unsupported_claim_rate'], 3)})" if m.get("claims_made") else "")
    return (f"| {label} | {m['n']} | {_f(m['accuracy'])} [{_f(m.get('ci_low'))}, {_f(m.get('ci_high'))}] | {_f(m['abstain_rate'])} | {_f(m.get('recall'))} | "
            f"{_f(m.get('false_benign_rate'))} | {_f(m.get('false_alert_rate'))} | {claims if m.get('kind') != 'rule' else 'n/a (rule)'} | {req} |")


HEADER = ("| system | n | accuracy [95% CI] | abstain rate | attack recall | false BENIGN (BENIGN on attacks / attacks) | false ALERT (ALERT on benign / benign) | "
          "unsupported claims (flagged/made) | request recall / precision |\n|---|---:|---|---:|---:|---:|---:|---|---|")


def _main_tables(site: dict) -> list[str]:
    out: list[str] = []
    for key, title, set_, subset, wh in SLICES:
        out.append(f"### {title}\n")
        for lv in LEVELS:
            out.append(f"**Corruption {int(lv * 100)}%**\n")
            out.append(HEADER)
            for s in SYSTEMS:
                out.append(_row(LABEL[s], _llm(site, s, set_, subset, lv, wh)))
            ref = [(PORT_RULE, "RULE: destination-port rule"), (PACKET_RULE, "RULE: mean-packets rule")] if set_ == "real" else \
                  [("rule:j5_abstain", "RULE: j5_abstain (honest checklist, asks for the record)"), ("rule:j5", "RULE: j5 (mechanical checklist)"), ("rule:keyword", "RULE: keyword")]
            for name, label in ref:
                out.append(_row(label, _rule(site, name, set_, subset, lv, wh)))
            out.append("")
    return out


def _beats_section(site: dict) -> list[str]:
    out = ["## 4. Where EviCF does NOT beat a baseline\n",
           "A baseline is listed when its accuracy is at least EviCF's in the same slice and corruption level (accuracy counts ABSTAIN as wrong). Rules are the free, no-model rules fitted on dev "
           "and applied to the same corrupted cases.\n"]
    any_listed = False
    for key, title, set_, subset, wh in SLICES:
        lines = []
        for lv in LEVELS:
            e = _llm(site, "evicf", set_, subset, lv, wh)
            if e is None:
                lines.append(f"- corruption {int(lv * 100)}%: EviCF has no result for this cell, so no comparison is made.")
                continue
            cands = [(LABEL[s], _llm(site, s, set_, subset, lv, wh)) for s in ("baseline_single", "baseline_conf", "evicf_nocf")]
            cands += [(m["system"].replace("rule:", "rule "), m) for m in site.get("rules", [])
                      if m["set"] == set_ and m["subset"] == subset and m["ip_mode"] == "anon" and m["context_withheld"] == wh and _eq(m["corruption"], lv)]
            better = sorted(((a["accuracy"], n) for n, a in cands if a is not None and a["accuracy"] >= e["accuracy"]), reverse=True)
            if better:
                any_listed = True
                lines.append(f"- corruption {int(lv * 100)}% (EviCF accuracy {_f(e['accuracy'])}, n={e['n']}): " + "; ".join(f"{n} {_f(a)}" for a, n in better))
            else:
                lines.append(f"- corruption {int(lv * 100)}% (EviCF accuracy {_f(e['accuracy'])}, n={e['n']}): no listed baseline or rule reaches it.")
        out += [f"**{title}**\n"] + lines + [""]
    if not any_listed:
        out.append("No baseline or rule reaches EviCF's accuracy in any complete cell.\n")
    return out


def _claim_section(site: dict) -> list[str]:
    ct = site.get("claim_test")
    out = ["## 5. The headline claim, tested\n",
           "**Claim to test:** EviCF degrades more gracefully than the single-prompt baseline as logs degrade, with fewer unsupported claims at comparable recall.\n",
           "**Rule fixed before the final numbers (src/evicf/eval/claim.py):** drop = accuracy at corruption 0 minus accuracy at corruption 50%, on scenarios present at both levels; "
           "gap = drop(single-prompt) minus drop(EviCF); a paired bootstrap (1,000 resamples, whole twin pairs resampled together for synthetic) gives a 95% interval for the gap. "
           "YES = gap > 0 with an interval above 0, EviCF's unsupported-claim rate lower, and EviCF's recall within 0.05 of the baseline's at every level. NO = gap < 0 with an interval below 0, "
           "or gap >= 0 with neither fewer unsupported claims nor comparable recall. Otherwise UNCLEAR. An incomplete slice is never called.\n"]
    if not ct:
        return out + ["No claim test is available (no complete results).\n"]
    out.append("| slice | n at 0/30/50% (EviCF; single) | accuracy EviCF 0/30/50% | accuracy single 0/30/50% | accuracy confidence 0/30/50% | abstain EviCF | abstain single | recall EviCF | recall single | "
               "drop EviCF | drop single | gap [95% CI] vs single | unsupported claims EviCF / single | verdict |\n|---|---|---|---|---|---|---|---|---|---:|---:|---|---|---|")
    names = {"real": "real (all 60)", "synthetic": "synthetic, full context", "synthetic_withheld": "synthetic, record withheld"}

    def tri(d: dict, s: str) -> str:
        return " / ".join(_f(d[s][str(lv)]) for lv in (0.0, 0.3, 0.5))

    for k, e in ct.items():
        g = e["gap_vs_single"]
        n = " / ".join(str(e["n"]["evicf"][str(lv)]) for lv in (0.0, 0.3, 0.5)) + "; " + " / ".join(str(e["n"]["baseline_single"][str(lv)]) for lv in (0.0, 0.3, 0.5))
        ev, bs = e["claims"]["evicf"], e["claims"]["baseline_single"]
        out.append(f"| {names[k]} | {n} | {tri(e['accuracy'], 'evicf')} | {tri(e['accuracy'], 'baseline_single')} | {tri(e['accuracy'], 'baseline_conf')} | "
                   f"{tri(e['abstain_rate'], 'evicf')} | {tri(e['abstain_rate'], 'baseline_single')} | {tri(e['recall'], 'evicf')} | {tri(e['recall'], 'baseline_single')} | "
                   f"{_f(g.get('evicf_drop'))} | {_f(g.get('baseline_drop'))} | {_f(g.get('gap'))} [{_f(g.get('ci_low'))}, {_f(g.get('ci_high'))}] | {ev[0]}/{ev[1]} vs {bs[0]}/{bs[1]} | "
                   f"**{e['verdict']}**{' (incomplete)' if e['incomplete'] else ''} |")
    out.append("")
    verdicts = {names[k]: e["verdict"] for k, e in ct.items()}
    kinds = set(verdicts.values())
    if kinds == {"YES"}:
        ans = "YES in every slice"
    elif kinds == {"NO"}:
        ans = "NO in every slice"
    elif kinds == {"UNCLEAR"}:
        ans = "UNCLEAR in every slice"
    else:
        ans = "MIXED: " + "; ".join(f"{k} = {v}" for k, v in verdicts.items())
    out.append(f"**Answer: {ans}.** Real and synthetic results are never merged. The sample is small (60 scenarios per slice; synthetic resampled as 30 pairs), so an UNCLEAR is an honest outcome, not a hidden failure.\n")
    return out


def _factor_section(site: dict) -> list[str]:
    out = ["## 6. Synthetic accuracy per factor (EviCF vs the baselines)\n",
           "Factors: what differs between the two twins of a pair. Each cell: accuracy (n). The keyword rule and the lexical rules solve some factors; read the LLM columns against them.\n"]
    rows = [m for m in site.get("per_factor", []) if m.get("kind") == "llm" and m.get("set") == "synthetic" and m.get("subset") == "week1" and m["ip_mode"] == "anon"]
    if not rows:
        return out + ["No per-factor results yet.\n"]
    factors = sorted({m["differs_in"] for m in rows})
    for wh in (False, True):
        out.append(f"**{'Record withheld' if wh else 'Full context'}**\n")
        out.append("| factor | " + " | ".join(f"{LABEL[s].split(' (')[0]} {int(lv * 100)}%" for s in ("baseline_single", "baseline_conf", "evicf") for lv in LEVELS) + " |\n|---|" + "---|" * 9)
        for f in factors:
            cells = []
            for s in ("baseline_single", "baseline_conf", "evicf"):
                for lv in LEVELS:
                    m = next((x for x in rows if x["system"] == s and x["differs_in"] == f and x["context_withheld"] == wh and _eq(x["corruption"], lv)), None)
                    cells.append(f"{_f(m['accuracy'])} ({m['n']})" if m else "-")
            out.append(f"| {f} | " + " | ".join(cells) + " |")
        out.append("")
    return out


def _cost_section(site: dict) -> list[str]:
    out = ["## 8. Cost and usage (estimated; prices unverified: USD 0.30 in / 2.50 out per 1M tokens)\n",
           "**Real total from AI Studio: Rs ____ (to be filled by the project owner).** Every other cost figure in this report is an estimate from unverified prices and is not a bill.\n",
           "From the saved per-case usage of the final run. Cache hits are calls answered from the cache (no API call). The ablation's first Analyst call is identical to EviCF's, so it is mostly a cache hit.\n",
           "| system | cases | live API calls | cache hits | live calls per case | input tokens | output tokens | estimated cost USD | mean model time per case (s) |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    tot = dict(cases=0, live=0, hits=0, i=0, o=0, c=0.0)
    for s in SYSTEMS:
        u = [x for x in site.get("usage", []) if x["system"] == s]
        if not u:
            continue
        cases = sum(x["cases"] for x in u)
        live = sum(x["calls"] - x["cache_hits"] for x in u)
        hits = sum(x["cache_hits"] for x in u)
        i, o, c, lat = sum(x["in_tokens"] for x in u), sum(x["out_tokens"] for x in u), sum(x["cost_usd_estimated"] for x in u), sum(x["latency_s"] for x in u)
        out.append(f"| {LABEL[s]} | {cases} | {live} | {hits} | {live / cases:.2f} | {i} | {o} | ${c:.2f} | {lat / cases:.1f} |")
        tot["cases"] += cases
        tot["live"] += live
        tot["hits"] += hits
        tot["i"] += i
        tot["o"] += o
        tot["c"] += c
    out.append(f"| **all** | {tot['cases']} | {tot['live']} | {tot['hits']} | | {tot['i']} | {tot['o']} | ${tot['c']:.2f} | |")
    out.append("\nThe per-case cost counts the tokens of every call the case needed (cache hits included at their original token counts), so it is the method's cost; the money actually billed is lower by the cache hits.\n")
    return out


def _completeness_section(site: dict) -> list[str]:
    c = site.get("completeness")
    out = ["## 2. Completeness: planned vs done vs failed vs pending\n"]
    if not c:
        return out + ["No status file: nothing to report.\n"]
    sm = c["summary"]
    out.append(f"Planned jobs: **{c['total_jobs']}**. Done: **{sm['done']}**. Failed to run: **{sm['failed_infra'] + sm['failed_format'] + sm['failed_safety']}** "
               f"(infrastructure {sm['failed_infra']}, format {sm['failed_format']}, safety {sm['failed_safety']}). Pending: **{sm['pending']}**. Status written {c['updated_utc']}. "
               f"Last stop reason: {c.get('stopped') or 'none (the run finished its pass)'}.\n")
    if sm["pending"] or sm["failed_infra"] or sm["failed_format"] or sm["failed_safety"]:
        out.append("**NOT every planned job is done: the cells below with pending or failed jobs are PARTIAL and must not be read as complete.**\n")
    out.append("| block | system | set | corruption | planned | done | failed | pending |\n|---|---|---|---:|---:|---:|---:|---:|")
    for key, v in sorted(c["cells"].items()):
        block, system, set_, lv = key.split("|")
        failed = v["failed_infra"] + v["failed_format"] + v["failed_safety"]
        flag = "" if v["done"] == v["planned"] else " **partial**"
        out.append(f"| {block} | {system} | {set_} | {lv[1:]}% | {v['planned']} | {v['done']} | {failed} | {v['pending']}{flag} |")
    ftr = c.get("failed_to_run") or []
    out.append("")
    out.append("**Failed to run (never counted right or wrong; not the same as ABSTAIN):** " + ("none." if not ftr else ""))
    for f in ftr:
        out.append(f"- {f['job_id']}: {f['state']} after {f['attempts']} attempt(s): {f['error']}")
    out.append("")
    return out


def _raw_section(site: dict) -> list[str]:
    out = ["## 7. Raw IP addresses (block C, corruption 0): does the IP shortcut change things?\n",
           "The main tables use anonymised IPs (aliases). Here the real addresses are shown to single-prompt and EviCF, to see the effect of the shortcut (source IP alone separates the classes on raw data without the attacker-address stratum).\n"]
    any_row = False
    for set_, title in (("real", "Real, all 60"), ("synthetic", "Synthetic, full context")):
        out.append(f"**{title}**\n")
        out.append(HEADER)
        for s in ("baseline_single", "evicf"):
            for ip in ("anon", "raw"):
                m = _llm(site, s, set_, "week1", 0, False, ip)
                any_row = any_row or (m is not None and ip == "raw")
                out.append(_row(f"{LABEL[s]} - {ip} IPs", m))
        out.append("")
    return out if any_row else out + ["(block C has not produced results yet)\n"]


def _ph(lv: dict, needle: str) -> dict | None:
    for m in lv["metrics"]:
        if m["name"].startswith(needle):
            return m
    return None


def _phv(m: dict | None) -> str:
    if not m or m["value"] is None:
        return "n/a"
    return f"{m['value']:.2f} [{_f(m['ci_low'])}, {_f(m['ci_high'])}] (n={m['n']})"


def _posthoc_section(site: dict, short: bool = False) -> list[str]:
    """POST-HOC (defined after the main results): do EviCF's counterfactuals on one twin predict the other twin? Definitions: src/evicf/eval/twin_cf.py."""
    ph = site.get("posthoc_twin_cf")
    if not ph or not ph.get("levels"):
        return []
    head = "### Post-hoc analysis: do the counterfactuals on one twin predict the other twin?\n" if short else "## 9. Post-hoc analysis: do the counterfactuals on one twin predict the other twin?\n"
    out = [head, f"**Label: {ph['label']}.** This analysis was not planned before the final run; it reads the saved synthetic EviCF results only (no model calls, nothing frozen changed). "
           "Definitions (fixed from the schema and the `differs_in` names before the counterfactual texts were tallied): for each ordered pair A -> B, 'named the decisive record' = some "
           "counterfactual of A has a factor text containing A's decisive context key; 'named the decisive factor' = that AND a keyword for the `differs_in` value (list in "
           "`src/evicf/eval/twin_cf.py`); 'predicted twin verdict' = the majority verdict of the counterfactuals that name the decisive record (a tie is no prediction; ABSTAIN never matches). "
           "The twins always have opposite truth, so the **trivial reference** 'say the opposite of A's own verdict' is right exactly when A itself is right; a counterfactual has to be read against it. "
           "Intervals: bootstrap over whole twin pairs (1,000 resamples, seed 42); each pair contributes both directions, so n = 60 cases from 30 pairs per cell.\n"]
    full = {lv["corruption"]: lv for lv in ph["levels"].values() if not lv["context_withheld"]}
    wh = {lv["corruption"]: lv for lv in ph["levels"].values() if lv["context_withheld"]}
    rows = (("had at least one counterfactual", "had at least one"), ("named the decisive record", "named the decisive record"), ("named the decisive factor", "named the decisive factor"),
            ("predicted twin verdict = twin's real answer (all cases)", "predicted twin verdict = twin's real answer (all"),
            ("predicted twin verdict = twin's real answer (only cases that named the record)", "predicted twin verdict = twin's real answer (only"),
            ("trivial reference on the same subset (named the record)", "trivial reference on the same subset"),
            ("trivial reference, all cases", "trivial reference: "),
            ("predicted twin verdict = EviCF's actual verdict on the twin (all cases)", "predicted twin verdict = EviCF's actual verdict on the twin (all"),
            ("predicted twin verdict = EviCF's actual verdict on the twin (only cases that named the record)", "predicted twin verdict = EviCF's actual verdict on the twin (only"),
            ("EviCF's actual verdict on the twin is correct (context)", "EviCF's actual verdict on the twin is correct"))
    for title, group in (("Full context (primary)", full), ("Decisive record withheld (secondary)", wh)):
        if not group:
            continue
        out.append(f"**{title}**\n")
        lvs = sorted(group)
        out.append("| measure | " + " | ".join(f"corruption {int(l * 100)}%" for l in lvs) + " |\n|---|" + "---|" * len(lvs))
        for label, needle in rows:
            if short and not label.startswith(("named the decisive record", "named the decisive factor", "predicted twin verdict = twin's real answer (all", "trivial reference, all")):
                continue
            out.append(f"| {label} | " + " | ".join(_phv(_ph(group[l], needle)) for l in lvs) + " |")
        irr = [group[l]["irrelevant"] for l in lvs]
        out.append("| flip rate on irrelevant changes (flips / changes tested) | " + " | ".join(
            (f"{i['flips']}/{i['changes_tested']} = {_f(i['value'], 3)} [{_f(i['ci_low'], 3)}, {_f(i['ci_high'], 3)}] (cases n={i['n']})" if i["value"] is not None else "n/a") for i in irr) + " |\n")
    # plain-language reading, computed from the numbers above
    lvs = sorted(full)
    pm = {l: _ph(full[l], "predicted twin verdict = twin's real answer (all") for l in lvs}
    tr = {l: _ph(full[l], "trivial reference: ") for l in lvs}
    nm = {l: _ph(full[l], "named the decisive record") for l in lvs}
    nf = {l: _ph(full[l], "named the decisive factor") for l in lvs}
    pc = {l: _ph(full[l], "predicted twin verdict = twin's real answer (only") for l in lvs}
    tc = {l: _ph(full[l], "trivial reference on the same subset") for l in lvs}

    def vals(d: dict) -> str:
        return " / ".join(_f(d[l]["value"]) for l in lvs)

    worse = [l for l in lvs if pm[l]["value"] < tr[l]["value"]]
    pcts = " / ".join(str(int(l * 100)) + "%" for l in lvs)
    lines = [f"- **Naming the decisive item (full context, corruption {pcts}):** the counterfactuals named the decisive record in {vals(nm)} of cases "
             f"and the finer `differs_in` factor in {vals(nf)}.",
             f"- **Predicting the twin (full context, all cases):** {vals(pm)}, against the trivial reference {vals(tr)}. The prediction is below the trivial reference at {len(worse)} of {len(lvs)} levels"
             + (", so over all cases it adds nothing beyond 'the other twin has the opposite answer'. " if len(worse) == len(lvs) else ". ")
             + f"Restricted to the cases that named the record it is {vals(pc)} against {vals(tc)} for the trivial reference on the same subset; that subset is chosen by the model itself, "
             "so this is not a like-for-like gain and the intervals in the table overlap."]
    zero = all(g[l]["irrelevant"]["flips"] == 0 for g in (full, wh) for l in g)
    tested = sum(g[l]["irrelevant"]["changes_tested"] for g in (full, wh) for l in g)
    lines.append("- **Irrelevant changes:** " + (
        f"the Sensitivity step recorded 0 flips in {tested} irrelevant changes across all cells. That is the behaviour we want, but a test that never fires cannot show it could have detected instability, "
        "so read it as 'no instability seen', not as proof of robustness (the interval [0, 0] in the table is degenerate: there is no flip to resample)." if zero else "see the table above."))
    weak = len(worse) == len(lvs) and nf[lvs[0]]["value"] < 0.75
    lines.append("- **Plain verdict:** " + (
        "the numbers are weak. The counterfactual output is a partly useful explanation (it often points at the right record), but as a predictor of the twin it does not beat the trivial rule over all cases, "
        "and it names the finer decisive factor only about half the time. " if weak else "see the table; compare every row with the trivial reference. ")
        + "The sample is 30 pairs per cell, so differences of a few points are within noise. No claim is made beyond that.\n")
    return out + lines + [""]


def final_report_md(site: dict) -> str:
    meta = site["meta"]
    ph = meta["prompt_hashes"]
    comp = site.get("completeness") or {}
    partial = (not comp) or comp.get("summary", {}).get("done") != comp.get("total_jobs")
    L = ["# Final report: week-1 test run" + (" (PARTIAL INTERIM EXPORT)" if partial else "") + "\n",
         "*EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs.* The counterfactual step is a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline (post-hoc twin analysis, section 9).\n",
         ("> **PARTIAL: the final run is not finished. Only finished cells are shown; do not draw final conclusions, and do not read any partial cell as complete.**\n" if partial else ""),
         "**Generated by `scripts/make_final_report.py` from `results/site_data.json` only: every number below is read from that file.** Real model results (backend gemini, model gemini-3.5-flash-lite, "
         "temperature 0); no mock row is used. Test split only; real and synthetic are reported SEPARATELY; n and a 95% interval are shown. All cost figures are estimates from unverified prices. "
         "Dev numbers (docs/PROMPT_LOG.md) never count here: the dev cases were used to tune the prompts.\n",
         f"Prompt hashes frozen (analyst/counterfactual/requester/baselines): " + ", ".join(f"{k} {v[:12]}" for k, v in ph.items()) + f". Site data generated {meta['generated_at']}.\n",
         "## 1. What the numbers mean\n",
         "Positive class = attack. **Accuracy** counts ABSTAIN as wrong. **Attack recall** = ALERT on attacks / attacks. **False BENIGN** = BENIGN said on an attack / attacks (an abstention is neither). "
         "**False ALERT** = ALERT said on a benign case / benign cases. **Unsupported claims** = claims the plain-code Verifier flagged / claims made. **Request recall / precision** only for systems that can "
         "ask for a record, only where the ground truth defines a needed item (synthetic cases): recall = needed items requested / needed items; precision = needed items requested / items requested. "
         "Intervals: percentile bootstrap (1,000 resamples), synthetic resampled by twin pair. The balanced test set has 50% attacks, so chance accuracy is about 0.50.\n"]
    L += _completeness_section(site)
    L += ["## 3. Results per slice and corruption level (anonymised IPs)\n"]
    L += _main_tables(site)
    L += _beats_section(site)
    L += _claim_section(site)
    L += _factor_section(site)
    L += _raw_section(site)
    L += _cost_section(site)
    L += _posthoc_section(site)
    L += secondary_section(site)
    return "\n".join(L) + "\n"


def results_section_md(site: dict | None) -> str:
    if not site or not has_final_results(site):
        return "## 7. RESULTS\n\n**TBD, filled after final runs.** No LLM result has been measured yet.\n"
    c = site.get("completeness") or {}
    sm = c.get("summary", {})
    L = ["## 7. RESULTS\n",
         "Generated from `results/site_data.json` (real model, test split, anonymised IPs). Full tables, intervals, rule baselines, the claim test and the cost: `docs/FINAL_REPORT.md`. "
         "Real and synthetic are never merged. Costs are estimates from unverified prices.\n"]
    if sm and sm.get("done") != c.get("total_jobs"):
        L.append("> **PARTIAL INTERIM EXPORT: the final run is not finished; cells with fewer than 60 cases are partial. No final conclusion.**\n")
    L.append("**Real total from AI Studio: Rs ____ (to be filled by the project owner).** All cost figures in this project are estimated; prices unverified.\n")
    if sm:
        L.append(f"Jobs planned {c['total_jobs']}, done {sm['done']}, failed to run {sm['failed_infra'] + sm['failed_format'] + sm['failed_safety']}, pending {sm['pending']}.\n")
    L.append("| slice | corruption | system | n | accuracy | abstain rate | attack recall |\n|---|---:|---|---:|---:|---:|---:|")
    for key, title, set_, subset, wh in SLICES:
        for lv in LEVELS:
            for s in ("baseline_single", "baseline_conf", "evicf"):
                m = _llm(site, s, set_, subset, lv, wh)
                if m:
                    L.append(f"| {key} | {int(lv * 100)}% | {LABEL[s]} | {m['n']} | {_f(m['accuracy'])} | {_f(m['abstain_rate'])} | {_f(m.get('recall'))} |")
    ct = site.get("claim_test")
    if ct:
        L.append("\nHeadline claim (EviCF degrades more gracefully than single-prompt, with fewer unsupported claims at comparable recall): "
                 + "; ".join(f"{k} = {e['verdict']}" for k, e in ct.items()) + ". Rule and definitions: `docs/FINAL_REPORT.md` section 5.\n")
    L += _posthoc_section(site, short=True)
    L += secondary_section(site, short=True)
    return "\n".join(L) + "\n"
