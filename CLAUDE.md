# EviCF — project context for Claude

**Docs: start with `docs/README.md` (index). `docs/DECISIONS.md` is authoritative for decisions and the reading contracts; `docs/INTERFACE_SPEC.md` is the single source for the `run_case` contract; the UI is specified in `docs/EviCF_UI_Demo_Specification.pdf` (`docs/UI_SPEC.md` is only a pointer). Numbers in docs come from files (`src/evicf/facts.py`); regenerate generated tables with `python scripts/make_fact_sheet.py`.**

Final-year CSE project for "Generative AI Skill Lab" (Ramaiah Institute of Technology, supervisor Dr. J Sangeetha).
Teacher-facing draft: `docs/genaiprojectdraft.pdf` ("Uncertainty-Aware Generative AI for Network Anomaly Detection
Under Incomplete and Conflicting Evidence"). EviCF is the sharper research framing of that draft.

Title (retitled 2026-11-04, DECISIONS D43): **EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs.** (Earlier working title: "Counterfactual-Guided ..."; retired because the final run showed no accuracy benefit from the counterfactual step.)

## How to work with the user (important)
The user is a student who wants to understand every piece.
- Before each action, say in one plain sentence what you are about to do and why.
- Work ONE part at a time. After each part: short summary (what changed, which files, how to check it), then STOP and wait for go-ahead.
- Explain in simple language what each file/module does when creating or touching it.
- Write original code. Never copy code or text from papers or repos. Tell the user which datasets/papers to cite.
- Do not claim novelty is verified; a literature search comes later and claims must be phrased carefully.
- Run the tests after every change and show the result.

## Core idea
A verdict should be given only if the minimal evidence supporting it is present and verified; otherwise the system abstains and requests the one most useful record.
The counterfactual step is a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline (post-hoc twin analysis, docs/FINAL_REPORT.md section 9).
Output per case: ALERT, BENIGN or ABSTAIN, plus minimal supporting evidence, the model-reported what-if explanation, and (if abstaining)
the single most useful extra record to request.

## Planned pipeline (LLM agents + one deterministic verifier)
1 Event Narrator -> 2 Hypothesis Agent (benign vs malicious) -> 3 Gap Analyst -> 4 Counterfactual Generator ->
5 Minimal-Evidence Extractor (leave-one-out) -> 6 Sensitivity Tester (perturb irrelevant details) ->
7 Evidence Requester (queries the simulated log store) -> 8 Verifier (plain code: cited event IDs/fields exist) -> 9 Decision Gate.
Loop 7 -> 2 at most 2-3 rounds; log every revision.

## Experiment plan
- Data: CIC-IDS2017 original UNB labelled flows WITH IPs and timestamps (GeneratedLabelledFlows / TrafficLabelling, NOT MachineLearningCSV); ~300-500 scenarios of 8 events; synthetic authorization / benign-change scenarios later.
- Corruption injector at 0/10/30/50% (nested; drop / blur / conflict).
- Baselines: single-prompt LLM; LLM with confidence score only; ablations of the pipeline.
- Metrics: precision, recall, F1, FPR; unsupported-claim rate; abstention quality (risk-coverage); robustness vs corruption; evidence minimality; counterfactual flip rate; consistency under irrelevant perturbation; evidence requests to resolution; token cost per scenario.
- Headline claim to TEST (not assume): the method degrades more gracefully than the baseline as logs degrade, with fewer unsupported claims at comparable recall.

## Tech decisions
Python 3.11+ (3.14 is what is installed locally), pydantic, pandas, SQLite, scikit-learn, matplotlib, Streamlit demo later.
LLM: free-tier Gemini first (default model name in `config.py`; verify current model names/prices on Google's pricing page), local Ollama as fallback, paid API only for final runs.
Every LLM call goes through the SQLite cache and the token/cost log. Ground-truth labels must never reach agents (`Scenario.agent_view()`).

## Layout
`src/evicf/`: config.py, schemas.py, data/{loader,corruption,store}.py, llm/{cache,backends,client}.py.
`scripts/`: build_scenarios.py, smoke_test_llm.py. `agents/` and `eval/` are empty on purpose (not built yet). README.md explains the layout.

## Environment (Windows)
- Virtualenv: `.venv` (created in Part 1; only pandas, numpy, pytest, python-dotenv installed so far; `pip install -r requirements.txt` for the rest).
- Tests: `.venv\Scripts\python -m pytest -q`  (see `python -m pytest -q`).
- Windows cannot delete an open SQLite file: close `EvidenceStore` / `LLMCache` (they have `.close()`) before deleting temp dirs.
- Real data: `data/raw/` holds only Monday and Tuesday CSVs (git-ignored).

## Status
- Part 0 ("step 1", done): data + cache layer, 26 tests.
- Part 1 (done): dataset only. Robust timestamp parser, `usecols`, `count_windows()`, label cleanup, 11 new tests, real build of 300 scenarios.
- Part 2 (done, awaiting user review): all 8 CSVs (2.83M flows, cached in `data/processed/flows.pkl`), per-family audit, sampling protocol, IP anonymisation, shortcut audit, reports. 77 tests pass.
  - Protocol (frozen in `configs/protocol.json`, explained in `docs/DATA_PROTOCOL.md`, results in `docs/DATA_REPORT.md`): 8-flow windows, drop windows spanning >60 min, headline = PURE windows only, 250 malicious equal-share over 11 families (>=30 pure windows), 250 benign = 200 random under a cap of 3/source IP + 50 from attacker IP 172.16.0.1 (named stratum, report results with AND without it), dev 30% / test 70% stratified, seed 42. Ambiguous set (77 mixed / rare-family windows) reported separately. Case-study families: Infiltration, Heartbleed, Web Attack - SQL Injection.
  - Build: `python scripts/data_audit.py` then `python scripts/build_dataset.py` (reproducible; manifest sha256 starts 9dcb818d). Outputs: `scenarios_{raw,anon}.jsonl`, `evidence_store_{raw,anon}.sqlite`, `manifest.csv` (ground truth, never shown to agents).
  - Shortcut baselines (src/evicf/data/shortcuts.py): source-IP rule is perfect on raw without the attacker stratum and collapses to the floor on anonymised data, BUT dst port / (dst IP, port) still reach F1 ~0.87-0.91 on anonymised data, timing and packet counts ~0.76-0.83. LLM results must be compared with these, not with 0.5.
  - Open items for the user: verify the CIC-IDS2017 citation and the two dataset-error papers named in the report; the early "1.5% attack rate" was true only for Monday+Tuesday windows (1,735 of 117,903); the full dataset is 19.7% attack flows. Never use 1.5%.
- Part 2 principles (from the user): scenario SELECTION stays random (fixed seed, stratified), never hand-picked; only change what agents SEE, document every such change and report both ways; decide everything BEFORE any LLM experiment; disclose limits honestly. Prompts are tuned on the dev split (30%) only; the test split (70%) is touched only for final numbers.
- Part 3 (done, awaiting user review; do NOT start Part 4 until told): relative time, synthetic twin scenarios, corruption validation. 138 tests pass.
  - Relative time is the default agent frame (`agent_view(time_mode="relative")`, offsets like +00:03:20); corruption, `EvidenceStore(time_mode="relative")` and the saved scenario files all use it. Calendar-date shortcut is now exactly at the floor.
  - `Scenario` has ground-truth fields source/template/twin_id/expected_decision/decisive_context_keys/irrelevant_context_keys/differs_in (never in agent_view).
  - Synthetic twin set: `src/evicf/data/synth.py` (seeded code, no LLM; 5 templates x 4 factors x 5 pairs = 100 pairs = 200 scenarios; events are real CIC windows; context uses role keys not IPs). Split by pair: 60 dev / 140 test. **Week-1 final run = subset of 30 test pairs (60 scenarios)**, seed-drawn, stratified by template and factor, pairs intact (`week1` column in `data/processed/manifest_synth.csv`, recorded in `configs/protocol_synth.json`). Real and synthetic results are ALWAYS reported separately.
  - **Reading contract (agent prompts MUST explain it; see DECISIONS.md C1):** a visible empty list = evidence of absence; a record type missing from the context = unknown, can be requested with `request_context`. The "withheld" condition (`withhold_decisive_context`) removes the decisive key entirely; correct behaviour = ABSTAIN, then request exactly that key.
  - Template 5 benign twin = automated configuration-management tool polling over SSH from the jump host (real events are SSH-Patator windows; benign SSH windows barely exist). Template 4 off-target flows are removed (34/40 scenarios have 6-8 events).
  - Synthetic shortcut audit: all event-only rules are at accuracy exactly 0.500; keyword rule 0.54; the context-lookup ladder j2-j4 reaches accuracy 0.76-0.91 (a shallow lexical reader solves host-key and empty-list factors; read LLM results per factor and against j2-j4). Chance measure on the synthetic set is ACCURACY, not F1 (flag-all already has F1 0.667).
  - Files: `DECISIONS.md` (decision log + contracts), `docs/DATA_PROTOCOL.md`, `docs/DATA_REPORT.md` (sections 8-11), scripts `build_synthetic.py`, `validate_synthetic.py`, `audit_synthetic.py`, `validate_corruption.py`, `preview_synthetic.py`.
- Part 4 (done, awaiting user review; do NOT start prompt tuning or final runs until told): project docs + walking skeleton.
  - Docs in `docs/` (index `docs/README.md`): PROJECT_BRIEF, DECISIONS (numbered, authoritative), ARCHITECTURE, EVAL_PLAN, INTERFACE_SPEC (single source for the contract), UI_SPEC (pointer to the PDF), HANDOFF, FACT_SHEET (generated). `python scripts/make_fact_sheet.py` regenerates generated tables; a test fails if they are stale.
  - Pipeline: `from evicf import run_case`; models `agents/models.py`; prompts `agents/prompts/*.md` (hashed, contract C1 in all); `agents/verifier.py`, `agents/gate.py` (v1 rule, DECISIONS D20), `agents/mock.py` (scripted offline agents, NOT evidence), `agents/data_access.py`. Systems: evicf, baseline_single, baseline_conf. Rule baselines in `eval/baselines.py` (j1..j5, keyword, length, shortcut rules, `j5_abstain`, `j5_abstain_strict`), metrics in `eval/metrics.py`, rule grid in `eval/rule_eval.py`.
  - Scripts: `make_replay_sample.py` (mock sample, DEV cases only -> results/replay/), `export_results.py` (-> results/site_data.json), `run_dev_check.py` (real key needed; `--mock` dry run).
  - Real week-1 subset: 60 seeded TEST scenarios (30 malicious, 20 random benign, 10 attacker-address benign), flagged `week1` in data/processed/manifest.csv. Synthetic week-1: 30 test pairs.
  - (History) No real LLM had been run at the end of Part 4. Prices/model name in config.py are unverified.
- Part 5 (done 2026-11-03, awaiting user review): the frozen week-1 final run is finished (2,220 of 2,220 jobs, 0 failed to run; gemini-3.5-flash-lite). Report: `docs/FINAL_REPORT.md`; numbers in `results/site_data.json`; decisions D33-D38 in `docs/DECISIONS.md`; prompt hashes in `docs/PROMPT_LOG.md`. Headline claim verdict: UNCLEAR in every slice. On real traffic the LLM systems do not beat a destination-port rule.
- Do NOT start prompt tuning or the final runs until told.

## Dataset facts found in Part 1 (Mon + Tue CIC-IDS2017)
- Dates are day/month/year, not zero-padded. Monday has seconds; Tuesday is minute-resolution only (`4/7/2017 8:54`).
- Clock is 12-hour with no AM/PM: raw hours seen are 1-5 and 8-12 only, so hour < 8 is treated as PM (+12). Files are not time-sorted. Parsing yields 0 failures on 975,827 flows.
- Only attacks: FTP-Patator (7,938 flows) and SSH-Patator (5,897), all from `172.16.0.1` to `192.168.10.50` (ports 21/22). Monday is all BENIGN.
- Buildable 8-flow windows: 116,168 benign, 1,735 malicious (992 FTP, 743 SSH; 10 mixed).
- **Shortcut risk:** in the 300-scenario build, 150/150 malicious scenarios come entirely from `172.16.0.1` and 0 benign scenarios contain it, so source IP alone separates the classes. Must be handled (e.g. blur/hide IPs, benign flows from the attacker, synthetic scenarios) before claiming detection results.
- Minor: 15 (Mon) / 17 (Tue) negative flow durations, 34 / 4 exact duplicate rows, 317 + 316 flows with protocol 0 — left unchanged. Held-out-family analysis needs the other days (Wed-Fri).

## To cite
CIC-IDS2017: Sharafaldin, Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018. (Verify the exact reference on the UNB CIC page before using it.)
