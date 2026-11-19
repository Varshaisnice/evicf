# Architecture

Status words: **BUILT** / **IN PROGRESS** / **PLANNED**. The module table at the end is **generated from the files that exist**
(`python scripts/make_fact_sheet.py`), so it cannot claim more than the repo contains.

## 1. The conceptual pipeline (9 stages)

LLM agents plus one deterministic verifier:

| # | Stage | Job | Kind |
|---|---|---|---|
| 1 | Event Narrator | turn the 8 events into a short story of what happened | LLM |
| 2 | Hypothesis Agent | state the competing benign and malicious explanations | LLM |
| 3 | Gap Analyst | list missing, blurred or conflicting details that matter | LLM |
| 4 | Counterfactual Generator | propose what-if variants of the missing or ambiguous details | LLM |
| 5 | Minimal-Evidence Extractor | leave-one-out: which events does the verdict really depend on | LLM |
| 6 | Sensitivity Tester | perturb irrelevant details and check the verdict does not change | LLM |
| 7 | Evidence Requester | ask the simulated log store for the single most useful record | LLM + store |
| 8 | Verifier | check every cited event id and field exists and was not missing or blurred | plain code |
| 9 | Decision Gate | turn everything into ALERT, BENIGN or ABSTAIN | plain code |

Loop 7 -> 2 at most 2-3 rounds; every revision is logged.

## 2. The week-1 version (v1) condenses it to about 5 calls per case

| Week-1 stage | Covers conceptual stages | Notes |
|---|---|---|
| **Analyst** call | 1, 2, 3 | one structured reply: story, competing hypotheses, verdict candidate, citations, gaps |
| **Counterfactual** call | 4, 5, 6 | what-if variants (with a "plausible" flag), minimal evidence, irrelevant perturbations |
| **Evidence Requester** call | 7 | the most useful record to ask for; the system queries the EvidenceStore |
| **Verifier** (code) | 8 | cited ids/fields exist; claims about missing or blurred fields are flagged |
| **Decision Gate** (code) | 9 | rule in `DECISIONS.md` D20 |

At most **2 evidence rounds**. After each round the Analyst (and Counterfactual) run again on the updated view. Baselines use one
call: **single-prompt** (verdict + citations) and **confidence-only** (verdict + confidence, abstain below a threshold). An ablation
without the Counterfactual call (`evicf_nocf`) was run in the final matrix and showed no accuracy benefit from the Counterfactual step. Counterfactual flips in v1 are *described by the model*, not re-executed (D21); they are a model-reported explanation feature, and their predicted flips were no better than a trivial baseline (post-hoc twin analysis, docs/FINAL_REPORT.md section 9).

## 3. Data flow

```
CIC-IDS2017 CSVs (8 files)
   | loader: parse dates + 12-hour clock, sort, standardise labels      [flows.pkl cache]
   v
flows -> 8-flow windows per source host -> sampling protocol (pure windows, span rule, benign cap, seed)
   |                                           |
   |                                           +--> real scenarios  (manifest.csv = ground truth, never shown)
   +--> synthetic builder (real windows as events + generated context) --> twin scenarios (manifest_synth.csv)
   v
scenarios in the AGENT FRAME: relative time;  raw set  and  anon set (host-A, host-B ...)
   |                          each set has its own EvidenceStore holding the FULL, uncorrupted truth
   v
run_case(scenario, system, ip_mode, corruption_level, context_withheld)
   1. build the view:  corrupt events (drop/blur/conflict, nested, records saved)  -> withhold decisive context (optional)
   2. [LLM calls via LLMClient: SQLite cache first, then the API; every call logged with tokens, latency, cache hit]
   3. Analyst -> Counterfactual -> Verifier -> Decision Gate
        |__ if the gate needs evidence: Evidence Requester -> EvidenceStore (returns the original value) -> patch the view -> repeat (max 2)
   4. CaseResult (view, final, trace of events, usage, ground truth hidden for the UI) -> results/replay/*.json
   v
eval: metrics, bootstrap intervals, rule baselines on the same corrupted views -> results/site_data.json -> Streamlit app
```

Where the pieces fit:

- **EvidenceStore** (`data/store.py`): the simulated log store. It answers in the same frame the agent sees (raw/anon, relative
  time). Agents can reach it only through the Evidence Requester; the run records every request in its trace.
- **Cache** (`llm/cache.py`): every LLM reply is cached by (backend, model, prompt, settings). A repeated call is instant and free.
  This is also how Live mode stays fast on the demo laptop once the cache is warm.
- **Call log** (`llm/cache.py` `call_log` table, plus the in-memory trace): one row per call with tokens, latency and hit/miss; it
  feeds the cost-per-case metric (the cost of the *method* counts cache hits too; the *billed* cost counts only live calls).
- **Ground truth** lives only in the manifests and in `CaseResult.ground_truth`. It is never passed to a prompt (tested).

## 4. Folder structure

```
configs/            protocol.json, protocol_synth.json        parameters, seeds, counts, hashes     BUILT
data/raw/           the 8 CIC CSVs (git-ignored)
data/processed/     flows cache, scenario sets, stores, manifests, corruption records (git-ignored)
docs/               this documentation
src/evicf/          the package (module table below)
scripts/            build_*, validate_*, audit_*, export_results, make_replay_sample, run_dev_check, make_fact_sheet
tests/              offline unit tests (no API key needed)
results/replay/     saved CaseResults + index.json            (UI input)
results/site_data.json                                       (UI input)
app/                the Streamlit demo (UI teammate)
```

## 5. Module status (generated)

<!-- BEGIN module_status -->
| Module / file | Status | What it is |
|---|---|---|
| `src/evicf/config.py` | BUILT | settings from environment variables (backend, model, prices, paths) |
| `src/evicf/schemas.py` | BUILT | Event, Scenario (with hidden ground truth), relative-time helpers |
| `src/evicf/data/loader.py` | BUILT | CIC-IDS2017 CSVs -> flows -> 8-flow windows -> scenarios |
| `src/evicf/data/protocol.py` | BUILT | sampling protocol, dev/test split, week-1 real subset |
| `src/evicf/data/anonymise.py` | BUILT | IP anonymisation (host-A, host-B, ...) |
| `src/evicf/data/corruption.py` | BUILT | nested drop / blur / conflict injector + saved records |
| `src/evicf/data/store.py` | BUILT | EvidenceStore: the simulated log store the Evidence Requester asks |
| `src/evicf/data/shortcuts.py` | BUILT | trivial-rule shortcut audit (real data) |
| `src/evicf/data/audit.py` | BUILT | per-family data audit |
| `src/evicf/data/synth.py` | BUILT | synthetic twin scenarios, oracle, withheld variant, render_view |
| `src/evicf/data/synth_validate.py` | BUILT | 11 validation checks for the synthetic set |
| `src/evicf/data/synth_audit.py` | BUILT | shortcut audit for the synthetic set (rule ladder j1..j5) |
| `src/evicf/llm/cache.py` | BUILT | SQLite response cache + per-call usage log |
| `src/evicf/llm/backends.py` | BUILT | Gemini / Ollama / Mock adapters |
| `src/evicf/llm/client.py` | BUILT | cache + retry + pacing + JSON repair |
| `src/evicf/agents/models.py` | BUILT | pydantic models: agent outputs, trace events, CaseResult |
| `src/evicf/agents/prompts` | BUILT | versioned prompt files (hashed) |
| `src/evicf/agents/pipeline.py` | BUILT | run_case(): baselines and EviCF v1 with on_event |
| `src/evicf/agents/verifier.py` | BUILT | deterministic Verifier |
| `src/evicf/agents/gate.py` | BUILT | deterministic Decision Gate v1 |
| `src/evicf/agents/mock.py` | BUILT | scripted offline 'agents' behind the Mock backend |
| `src/evicf/agents/data_access.py` | BUILT | loads scenarios/stores for a case and builds the agent's view |
| `src/evicf/eval/baselines.py` | BUILT | rule baselines incl. j5_abstain and request-correctness |
| `src/evicf/eval/metrics.py` | BUILT | metrics, bootstrap intervals, per-factor/template tables |
| `src/evicf/eval/rule_eval.py` | BUILT | evaluates the rule baselines on corrupted views |
| `scripts/export_results.py` | BUILT | writes results/site_data.json |
| `scripts/make_replay_sample.py` | BUILT | writes the mock replay sample in results/replay/ |
| `scripts/run_dev_check.py` | BUILT | runs baseline + EviCF v1 on DEV scenarios with a real key |
| `results/replay/index.json` | BUILT | replay index for the UI |
| `results/site_data.json` | BUILT | aggregate numbers for the UI dashboards |
| `app/main.py` | BUILT | Streamlit demo application (UI teammate) |
<!-- END module_status -->
