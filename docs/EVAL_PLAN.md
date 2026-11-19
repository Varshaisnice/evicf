# Evaluation plan

Nothing in this plan has produced a result yet. **Status:** metric code and the rule baselines are BUILT (Phase B); the LLM runs are
PLANNED. Mock-backend numbers are never results (D23).

## 1. What each benchmark is for

- **Real traffic:** does the system work on realistic traffic, and how does it degrade as logs degrade? Compared with the baselines
  *and* with the trivial shortcut rules (destination port alone scores about F1 0.87 on this data, so 0.5 is the wrong yardstick).
- **Synthetic twin pairs:** does the system **read the paperwork correctly, notice when a field it needs is missing or blurred, and
  request the right record?** It does **not** test whether an LLM beats a rule on clean data (a mechanical checklist reaches 1.000
  there by construction), and we never claim LLM superiority on clean synthetic accuracy (D16).
- Real and synthetic are **never merged** into one number; every table states the set, the split and `n`.

## 2. Metrics (plain definitions)

Positive class = malicious. A verdict of ABSTAIN is never counted as correct and never as an alarm.

| Metric | Definition |
|---|---|
| **Accuracy** | share of cases whose verdict equals the expected decision (ABSTAIN = wrong). The chance level on a 50/50 set is 0.5. |
| **Accuracy on answered / coverage** | accuracy among cases not abstained on; coverage = share not abstained on. |
| **Precision** | of the ALERTs raised, the share that were real attacks. |
| **Recall** | of the real attacks, the share answered ALERT. |
| **F1** | 2 x precision x recall / (precision + recall). Misleading on a 50/50 set alone ("flag everything" scores 0.667), so always read it next to accuracy. |
| **False-positive rate (FPR)** | of the benign cases, the share answered ALERT. |
| **Unsupported-claim rate** | claims the Verifier flagged / claims made (per claim), and the share of cases with at least one (per case). A claim is unsupported if it cites a non-existent event, field or context key, states a value that does not match what the agent was shown, or states a precise value for a field that was missing or blurred. Computed for **every** system (baselines cite evidence too). |
| **Abstention quality (risk-coverage)** | error rate among answered cases (risk) versus coverage. For the confidence baseline we sweep its threshold to get a curve and report the area under it; EviCF yields one point per condition. Also: abstain rate when the decisive information is missing (should be high) versus when nothing is missing (over-abstention, should be low). |
| **Robustness vs corruption** | each metric at corruption 0, 30 and 50%; we report the drop from 0 to 50% and the curve. This is the headline comparison. |
| **Evidence minimality** | size of `minimal_evidence_event_ids` relative to the number of events (v1 reports the size only; a leave-one-out check is future work). |
| **Counterfactual flip rate** | share of what-if variants whose verdict differs from the Analyst's (v1: model-described, D21), and the share of *plausible* variants that flip (these make the Gate ask for evidence or abstain). |
| **Consistency under irrelevant perturbation** | 1 - flips / perturbations tested. |
| **Evidence requests to resolution** | number of requests until the final non-ABSTAIN verdict, for cases that began with ABSTAIN. |
| **Token cost per scenario** | calls, input tokens, output tokens and cost per case: the method's cost (cache hits count) and the billed cost. **Prices in `config.py` are unverified.** |
| **Request correctness** | whether the system asked for the right thing. "Needed" items for a case: the decisive context key when the context is withheld, and the decisive event field (`timestamp` for the window factor, `dst_port` for the scope factor) when one of its cells was corrupted. We report **recall** (needed item requested), **precision** (requests that were needed) and the mean number of requests. Systems that cannot request (single-prompt and confidence baselines) are marked n/a. |

**Intervals.** Percentile bootstrap, 1,000 resamples, 95%. Synthetic results are resampled **by pair** (twins are not independent).
Per-family real test sets are about 15-16 scenarios: report overall numbers, per-family only as indications.

## 3. What is compared with what

| Group | Systems / rules | Kind |
|---|---|---|
| LLM systems | `baseline_single`, `baseline_conf`, `evicf` (+ one or two ablations, for example without counterfactuals) | AI |
| Shortcut rules (real and synthetic) | the 12 event-only rules from the shortcut audit: source/destination IP, destination port, IP+port pair, window span, packets, bytes, calendar date (fitted on dev; applied to the corrupted view) | no AI |
| Synthetic rule ladder | `j1` any authorisation entry, `j2` + names `src_host`/`dst_host`, `j3` + required role matches, `j4` + every port in scope, `j5` + time window (= the mechanical verifier) | no AI |
| Synthetic text rules | keyword (`approved`/`authorized` present means benign), context text length | no AI |
| **`j5_abstain`** | the j5 checklist applied to the **corrupted** view. It returns ABSTAIN when a field it *needs* (`timestamp`, `dst_port`, or a context key) is missing or blurred **and could change its answer**, and decides otherwise; it also lists what it would request. "Could change its answer": a missing record type always counts (it might authorise the activity); a hidden cell counts only if some visible record would still authorise the activity were every hidden cell favourable (otherwise the answer is certainly ALERT). | no AI |
| `j5_abstain_strict` | the simpler variant: ABSTAIN whenever any needed cell or record type is hidden (it abstains on almost every case once corruption is 30% or more, so it is a reference, not a competitor) | no AI |

`j5_abstain` is the key reference for the synthetic set (its decisions are provably never wrong: a test checks that whenever it decides under corruption it agrees with the truth): it shows what a purely mechanical, honest checklist achieves under
corruption and withholding. An LLM system is judged on whether it matches that behaviour on the cases where a rule works and does
better elsewhere (for example on real traffic and in ambiguous cases), **not** on clean synthetic accuracy.

Synthetic accuracy is reported **per factor** (missing, other host, wrong window, wrong scope, role mismatch) and **per template**,
each with `n` and a bootstrap interval. Event-only rules sit at accuracy exactly 0.500 by construction (twins share their events).

## 4. Run matrix (proposed; to confirm before the final run)

Final subsets: **60 real test scenarios** (30 malicious in 11 families, 20 random benign, 10 attacker-address benign) and **60
synthetic test scenarios** (30 pairs). Corruption **0, 30, 50%**.

| Block | Systems | Cases | Notes |
|---|---|---|---|
| Main (anonymised view) | baseline_single, baseline_conf, evicf | 120 scenarios x 3 levels = 360 per system | the honest view: no IP shortcut |
| Raw IPs | baseline_single, evicf | 120 x level 0 only | shows the IP shortcut effect |
| Withheld context | all three | 30 synthetic pairs x 2 twins = 60 x level 0 | scores ABSTAIN-then-request |
| Ablation (one or two) | evicf without counterfactuals | 360 | DONE in the final run (`evicf_nocf`); see docs/FINAL_REPORT.md |
| Rules (free) | all rules and `j5_abstain` | same cases, plus the full test splits | plain code, no API |

**Budget guard.** The runner counts calls and estimated cost and stops at a hard limit (maximum calls and maximum USD) before sending
the next call; the limits are set from the dev measurements. Rough call count: baselines 1 call per case; EviCF about 3-5 (up to 8
when two evidence rounds are used). The token and cost estimate is computed from **measured** tokens in the dev check, never guessed
here; with unverified prices it is labelled an estimate.

## 5. Protocol rules for the runs

Fixed before any run: seeds, subsets, corruption levels, metrics, the Gate rule. Tune prompts on **dev** only; freeze them and record
each prompt's hash in every result file (`condition.prompt_hashes`); touch the test split once. Every number in the report and the UI
comes from `site_data.json`, which comes from saved result files. Report real and synthetic separately, with `n`.
