# Handoff: for a person who is new to this project

*EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs.* Written 4 November 2026, after the frozen final run and the wrap-up.
Read this page first, then [`../README.md`](../README.md) (folder map, commands), then the page for your job in section 2.

## 1. The project in plain words

Network logs are often incomplete or damaged. The question: can an AI pipeline decline to guess, name the one record it needs, and can we *measure* honestly whether that is better than a single prompt?
We built the pipeline (three AI calls plus a plain-code Verifier and Decision Gate), a real-traffic test set (CIC-IDS2017 windows of 8 flows), a synthetic "twin" test set (two cases with identical events and opposite truth decided only by the paperwork),
a corruption injector (drop, blur, conflict at 0, 30, 50% of cells), simple rule baselines, and ran a frozen, pre-registered final run: **2,220 jobs, all done, none failed to run**.

**What was found (full numbers and caveats in [`FINAL_REPORT.md`](FINAL_REPORT.md); allowed wording in [`CLAIMS.md`](CLAIMS.md)).**
The headline claim, "EviCF degrades more gracefully than a single prompt as logs get worse, with fewer unsupported claims at comparable recall", came out **UNCLEAR** in every slice. On real traffic a one-field destination-port rule beat every AI system,
and under corruption the AI systems mostly abstained. The clear advantage is the synthetic test where the decisive record is withheld: EviCF abstains, asks for it, and answers. The counterfactual step is a model-reported explanation feature;
no accuracy benefit was shown. These are results from 60 scenarios per cell, one model, one run: treat them as a careful negative-to-mixed result, not a success story.

## 2. Pick your path

| You are | Read, in order | You need | Do not touch |
|---|---|---|---|
| **UI team** (build the Streamlit demo) | `docs/UI_SPEC_DELTA.md`, the UI PDF (v1.1, the copy in Downloads; the repo copy is v1.0), `docs/INTERFACE_SPEC.md`, `docs/DEMO_SCRIPT.md`, `docs/CLAIMS.md` | `results/replay_final/`, `results/site_data.json`, `app/` (empty, yours), mock backend | `src/`, `configs/`, `results/final/`, `results/replay/`, generated docs |
| **Report / slide writers** | `docs/FINAL_REPORT.md`, `docs/FACT_SHEET.md`, `docs/CLAIMS.md`, `docs/DEMO_SCRIPT.md`, `docs/REFERENCES.md` | nothing to install | every number comes from the generated files; never retype a number |
| **Anyone continuing the research** | `docs/CLOSEOUT.md`, `docs/DECISIONS.md`, `docs/EVAL_PLAN.md`, `docs/PROMPT_LOG.md`, `docs/FINAL_REPORT.md` section 9 and 10 | the whole repo and the cache | frozen files (section 5) |

## 3. Set up and run

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt           # exact versions used for the final run: requirements-lock.txt
pip install -e .
python -m pytest -q                        # offline, no key; all tests should pass
```

| Mode | How | Cost |
|---|---|---|
| mock (default) | `EVICF_BACKEND=mock` (or unset). Scripted agents. **Never evidence.** | free |
| replay | `run_case(id, system, ip_mode, level, withheld, mode="replay", replay_dir="results/replay_final")` | free |
| live | `.env` with `EVICF_BACKEND=gemini`, `GEMINI_API_KEY=...`; calls go through `cache/llm_cache.sqlite` | money (estimated; prices unverified) |

Live mode needs a key you must keep out of the repo (`.env` is git-ignored; `python scripts/scan_secrets.py` checks). The five demo cases in `docs/DEMO_SCRIPT.md` run live **for free** only if the original `cache/llm_cache.sqlite` is present.

## 4. Where the final results are, and how to rebuild them (no API)

| What | Where |
|---|---|
| the 2,220 raw results | `results/final/cases/` (never edit) and the copies in `results/replay_final/` |
| all numbers | `results/site_data.json` (built from the copies) |
| report, fact sheet, claims, demo script, UI delta, cost and health docs | `docs/FINAL_REPORT.md`, `FACT_SHEET.md`, `CLAIMS.md`, `DEMO_SCRIPT.md`, `UI_SPEC_DELTA.md`, `COST_ESTIMATE.md`, `RUN_HEALTH.md` (all generated) |
| post-hoc analyses | `results/posthoc/*.json`; `FINAL_REPORT.md` sections 9 and 10 |

One command rebuilds all of it: `python scripts/regenerate_all.py`. Individual commands: `export_final.py` (export, post-hoc, report, fact sheet), `make_claims.py`, `select_demo_cases.py` then `make_demo_script.py`, `make_ui_delta.py`,
`make_cost_and_health_docs.py`, `validate_contract.py` (replay files and site_data against `INTERFACE_SPEC.md`), `check_docs_vs_data.py` (recomputes accuracy cells from the raw files), `audit_final.py` (every planned job accounted for).
Tests fail if a generated document is out of date; the fix is always "run the generator".

## 5. What is frozen and must not change

`configs/frozen_week1.json`; the five prompt files and their hashes; `gate.py` (version 2), `verifier.py`, `promptlib.py`, `data/corruption.py`; the confidence threshold 0.7; the 60 + 60 test scenario ids and manifests;
everything in `results/final/` and `results/replay/`. Prove it with `python scripts/hash_frozen.py before` / `after`. If you want to change a prompt or the gate, that is a **new experiment**: new files, a new freeze, fresh cases, a new DECISIONS entry,
and the old results stay as they are.

## 6. Cost, cache, and the guards

Each call is looked up in the SQLite cache first (key = backend, model, system prompt, prompt, temperature, JSON mode, sample id). Live calls go through a per-attempt counter, a spend line (`configs/billing.json`, recalibrated in D38),
a circuit breaker (waits 5 minutes and continues in `run_final.py`), 429 back-off, and an attempt log (`results/attempt_log.jsonl`). Money figures are **estimated; prices unverified**; the real total from AI Studio is a placeholder
(`Rs ____`) for the project owner to fill in. Never run the final matrix again without re-reading `docs/COST_ESTIMATE.md`.

## 7. Known limitations (say these out loud)

60 scenarios per cell (synthetic: 30 twin pairs) so intervals are wide; one model, one temperature, one run; prompts tuned on 18 dev cases then frozen; synthetic set built by code from five templates (simple lexical rules solve parts of it);
corruption injected by code; counterfactual flips described by the model, never re-run; post-hoc analyses peek at the test set and are labelled; prices and references unverified; no novelty claim; the diagnostic gate replay is not a result.

## 8. Not built yet

The **Streamlit demo app** (`app/` is empty; the UI team builds it). Also not built: re-execution of counterfactuals on edited cases, live use of the five demo cases without the original cache, any run on a second model or dataset.

## 9. Prioritised future work

1. Over-abstention and gate calibration on **fresh** cases (the Analyst's own ABSTAIN is where most abstentions start).
2. Anonymisation cost, measured paired and with more cases.
3. Unsupported claims: which claims, which conditions.
4. Re-run counterfactuals on edited cases.
5. A larger test set.
6. A hybrid rule + LLM system.
7. A stronger-model check.
8. Verify prices, references and the model name; fill the real bill; rotate the API key.

## 10. Human items still open

Real bill number (AI Studio); the three dataset references (`REFERENCES.md`); a price check on Google's pricing page; API key rotation; replacing the repo's v1.0 UI PDF with v1.1 (or the next version); decide whether to ship `cache/llm_cache.sqlite` to the demo laptop.
