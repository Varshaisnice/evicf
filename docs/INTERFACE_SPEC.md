# Interface specification (single source of truth for the contract)

The pipeline owner implements this; the UI teammate builds against it. If the contract changes, it changes **here first**
(change type D in the UI spec). The models live in `src/evicf/agents/models.py` (pydantic) and are the executable version of this
page; `tests/test_case_models.py` checks that this page and the code agree on the field names.
**Status:** BUILT in Phase B (`run_case`, events, CaseResult, replay files, `site_data.json`), mock backend only.
`schema_version` is **1**. Fields marked *(additive)* were added on top of the UI PDF's section 7; a reader that ignores unknown
fields is unaffected.

## 1. The call

```python
from evicf import run_case

run_case(scenario_id, system, ip_mode, corruption_level,
         context_withheld=False, on_event=None, mode="live"|"replay") -> CaseResult
```

| Argument | Values |
|---|---|
| `scenario_id` | `scn-NNNN` (real traffic) or `syn-NNNN` (synthetic twin case) |
| `system` | `"evicf"` \| `"baseline_single"` \| `"baseline_conf"` |
| `ip_mode` | `"raw"` \| `"anon"` |
| `corruption_level` | `0`, `0.1`, `0.3` or `0.5` (week-1 final runs use 0, 0.3, 0.5) |
| `context_withheld` | `True` hides the decisive context key (synthetic only; a real case raises `ValueError`) |
| `on_event` | `callable(event: dict)`; called **synchronously** while the run proceeds, in order |
| `mode` | `"live"` runs the real pipeline through `LLMClient` (cache first, then the API); `"replay"` loads a saved result |

Extra keyword-only arguments *(additive)*: `client` (an `LLMClient`; default built from settings), `data` (a `CaseData`),
`replay_dir` (default `results/replay`), `seed` (corruption seed, default 42), `max_rounds` (evidence rounds, default 2).

**Live** failure handling: if the API fails and the call is not in the cache, `run_case` falls back to the saved replay result for
the same condition and **says so** (`meta.fallback` holds a plain sentence saying so, and `meta.mode` is `replay`); if there is none it raises `CaseRunError`
with a plain message (the UI shows a banner, never a stack trace). **Replay** loads
`results/replay/<scenario>__<system>__<ip>__c<NN>__w<0|1>.json` and re-emits its saved trace through `on_event`; a missing file
raises `ReplayNotFound` (the UI offers Live).

## 2. Events delivered to `on_event`

Each event is a JSON-able dict with a `type` field.

| `type` | Fields |
|---|---|
| `case_started` | `scenario_id`, `system`, `condition` |
| `call_started` | `agent` (`analyst`, `counterfactual`, `requester`, `baseline_single`, `baseline_conf`) |
| `call_finished` | `agent`, `prompt`, `response`, `in_tokens`, `out_tokens`, `latency_s`, `cache_hit`, `cost_usd`, `cost_usd_total` *(additive)*, `repairs` *(additive: number of JSON repair retries)*, `reasoning_tokens` *(additive: hidden-reasoning part of `out_tokens`; 0 on the mock backend)* |
| `evidence_requested` | `kind` (`field` \| `context`), `name`, `event_id` (null for context), `round`, `returned_value`, `found` *(additive)* |
| `verifier_result` | `ok`, `unsupported_claims` (list of readable strings), `details` *(additive: list of `{claim, reason}`)* |
| `revision` | `round`, `verdict_before`, `verdict_after`, `reason` |
| `final` | `verdict` |

`cost_usd` is what the call cost in this run (0 for a cache hit or the mock backend); `cost_usd_total` is what it would cost at list
price, so cache hits still show the method's cost. **Prices in `config.py` are unverified.** `evidence_requested.round` is the
evidence round (1 or 2). `revision` is emitted after each evidence round, even when the verdict does not change.

## 3. CaseResult (JSON)

| Field | Contents |
|---|---|
| `schema_version` | `1` |
| `scenario_id`, `system` | identifiers |
| `condition` | `ip_mode`, `corruption_level`, `time_mode` (`"relative"`), `context_withheld`, `prompt_hashes` (`{agent: sha256}` of the prompt files actually used) |
| `view` | `events` (list of event dicts exactly as presented: `event_id`, `timestamp` (offset), `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `duration_us`, `fwd_pkts`, `bwd_pkts`, `fwd_bytes`, `bwd_bytes`, `notes`) and `context` (as presented, after withholding) |
| `final` | `verdict` (`ALERT`\|`BENIGN`\|`ABSTAIN`), `rationale`, `minimal_evidence_event_ids[]`, `counterfactuals[{factor, changed_to, verdict, flipped}]`, `stability{perturbations_tested, flips}`, `requested_evidence[{kind, name, event_id, round, returned_value, found}]`, `rounds` (number of analysis passes = 1 + evidence rounds used), `revision_history[{round, verdict_before, verdict_after, reason}]`, `unsupported_claims[]`, plus *(additive)* `analyst_verdict` (what the model said before the gate), `gate_reasons[]` (why the gate decided), `confidence` (confidence baseline only), `claims_made` (citations the Verifier checked; the denominator of the unsupported-claim rate) |
| `trace` | the ordered events of section 2 (so Replay can re-animate a Live run) |
| `usage` | `calls`, `in_tokens`, `out_tokens`, `reasoning_tokens` *(additive)*, `cost_usd`, `cost_usd_total` *(additive)*, `cache_hits`, `latency_s` |
| `ground_truth` | `label`, `family`, `expected_decision`, `decisive_context_keys`, `twin_id`, `differs_in`; *(additive)* `source`, `template`, `decisive_event_fields`, `corrupted_cells[{event_id, field, mode}]`. **Hidden in the UI until the reveal toggle.** |
| `correct` | `true` when `final.verdict == ground_truth.expected_decision` (an ABSTAIN is never correct; abstentions are counted separately) |
| `meta` *(additive)* | `mode` (`live`\|`replay`), `backend` (`mock`\|`gemini`\|`ollama`), `model`, `run_date`, `seed`, `fallback` (null or a sentence) |

`flipped` is computed by the system: a counterfactual's verdict differs from the Analyst's verdict. In v1 the Counterfactual call
*describes* what each variant would conclude; it does not re-run the model on an edited case (DECISIONS D21). For real traffic
`expected_decision` is `ALERT` for a malicious window and `BENIGN` otherwise; `family` is null for benign windows.

The view contains **only** what the agent saw. In `anon` mode no real IP appears anywhere, including the prompts in the trace.

## 4. Replay files and the index

`results/replay/*.json` hold one CaseResult each. `results/replay/index.json` is a list of
`{file, scenario_id, case_label, set (real|synthetic), system, ip_mode, corruption_level, context_withheld, verdict, correct, backend}`.
`case_label` is neutral (for example `"Case 17, real traffic"`): no family, template or expected answer.

## 5. Aggregate file: `results/site_data.json`

Produced by `scripts/export_results.py`. The UI reads every number from it (never from code).

| Key | Contents |
|---|---|
| `meta` | `generated_at`, `schema_version`, `seed`, dataset hashes, `prompt_hashes`, `llm_backend_note` (states when LLM rows come from the mock backend) |
| `dataset` | flows, windows, attack shares, per-family counts, protocol counts (real and synthetic) |
| `shortcut_audit` | `real` (rule x raw/anon x with/without stratum, P/R/F1/FPR/accuracy) and `synthetic` (rule x fit x condition) |
| `rules` | rule baselines measured on corrupted views: one row per `{system, set, subset, ip_mode, corruption, context_withheld, n, accuracy, ci_low, ci_high, precision, recall, f1, fpr, abstain_rate, coverage, ...}` |
| `llm` | the same row shape for `evicf`, `baseline_single`, `baseline_conf`, computed from `results/replay/*.json`; every row has `backend` (`mock` rows are **not results**) |
| `per_factor`, `per_template` | synthetic accuracy per factor / template with `n` and a bootstrap interval (resampling by pair) |
| `request_correctness` | per system and condition: cases needing a request, requested the decisive item, precision, mean number of requests |
| `scenario_index` | one entry per scenario: `{scenario_id, set, split, week1}` (ground truth is **not** in the index) |
| `replay_index` | a copy of `results/replay/index.json` |

## 6. Mock mode

`EVICF_BACKEND=mock` (the default for development and tests) runs the whole flow offline at zero cost with scripted "agents"
(`src/evicf/agents/mock.py`). Mock replies are plausible and deterministic, but **they are scripted, not evidence**: nothing measured
on the mock backend is a result. `scripts/make_replay_sample.py` writes the sample (12 cases across real and synthetic, 3 corruption
levels, both systems) to `results/replay/`.
