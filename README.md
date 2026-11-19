# EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs

A final-year project ("Generative AI Skill Lab", Ramaiah Institute of Technology). It asks one question: **when network logs are incomplete or damaged,
can a generative-AI pipeline say "I cannot decide yet, here is the one record I need" instead of guessing, and can we measure honestly whether that helps?**

*Plain words.* A network log line (a "flow") says who talked to whom, when, for how long and how much, not what was said. A careful analyst who sees a smudged
or missing line asks for it. EviCF is a small pipeline of AI calls (Analyst, Counterfactual, Evidence Requester) plus two pieces of plain code (a Verifier that
checks every cited fact exists in the case file, and a Decision Gate) that ends each case in **ALERT**, **BENIGN** or **ABSTAIN** and, if it abstains, names the record it wants.
The counterfactual step ("what if this one detail were different?") is a model-reported explanation feature; no accuracy benefit was shown, and its predicted flips were no better than a trivial baseline (post-hoc twin analysis).

## Where things stand (4 November 2026)

- **Built and finished:** data pipeline (CIC-IDS2017 plus a synthetic "twin" set), corruption injector, the pipeline and its baselines, rule baselines, evaluation code,
  the frozen week-1 final run (2,220 jobs on the test split, all done, none failed to run), the generated report, fact sheet, claims register, demo script, and the offline replay files.
- **Result in one sentence:** the headline question (does EviCF degrade more gracefully than a single prompt as logs get worse?) is **UNCLEAR** in every slice; on real traffic a one-field destination-port rule beat
  all the AI systems; the clear advantage is the synthetic "decisive record withheld" test, where EviCF asks for the right record. Numbers, intervals and caveats: [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md); what may and may not be claimed: [`docs/CLAIMS.md`](docs/CLAIMS.md).
- **Not built yet:** the **Streamlit demo app** (`app/` is empty on purpose; the UI team builds it from [`docs/UI_SPEC_DELTA.md`](docs/UI_SPEC_DELTA.md) and the UI PDF).
- **Open items that need a person:** the real bill from AI Studio (placeholder in the docs), checking the three dataset references ([`docs/REFERENCES.md`](docs/REFERENCES.md)), checking model name and prices, rotating the API key.

## Folder map

| Path | What is in it |
|---|---|
| `src/evicf/` | the package: `agents/` (run_case, prompts, verifier, gate, mock agents), `llm/` (cache, backends, client, limits, run-health, spend ledger), `data/` (loader, corruption, anonymisation, synthetic set), `eval/` (metrics, rule baselines, claim test, post-hoc analyses), report generators |
| `scripts/` | everything you run: build, export, report, audit, validators (see below) |
| `tests/` | unit tests; they run offline with no key |
| `configs/` | `frozen_week1.json` (the freeze), `protocol*.json`, `billing.json`, `model_selection_rule.json` |
| `data/processed/` | scenarios, manifests and evidence stores (the evaluation cases; `flows.pkl` is a rebuildable cache); `data/raw/` holds the raw CIC-IDS2017 CSVs and is git-ignored |
| `results/final/` | **the frozen final run**: `cases/` (2,220 result files), `jobs.json`, `status.json`, `audit.json`, logs, `hashes_before.json` / `hashes_after.json` |
| `results/replay_final/` | copies of the real final results plus `index.json`: **use this for replay** |
| `results/replay/` | frozen older folder: scripted mock samples and dev traces only |
| `results/site_data.json` | every number the UI and the reports show |
| `results/posthoc/`, `results/demo/` | raw numbers of the post-hoc analyses; the five demo cases and their checks |
| `docs/` | start at [`docs/README.md`](docs/README.md) |
| `cache/` | the LLM response cache (generated; not packaged) |
| `app/` | reserved for the UI team |

## How to run

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt          # exact versions used: requirements-lock.txt
pip install -e .
python -m pytest -q                      # offline, no key
```

| Mode | What it does | Needs |
|---|---|---|
| **mock** (default) | scripted offline agents; for development and tests; **mock output is never a result** | nothing |
| **replay** | `run_case(..., mode="replay", replay_dir="results/replay_final")` loads a saved final result and re-emits its trace | the saved files |
| **live** | `EVICF_BACKEND=gemini` in `.env`: calls the model through the cache | a Google AI Studio key and money (below) |

```python
from evicf import run_case
res = run_case("syn-0002", "evicf", "anon", 0.0, context_withheld=True, mode="replay", replay_dir="results/replay_final")
print(res.final.verdict, res.correct)
```

## Rebuild every export and report from the saved raw results (one command, no API)

```
python scripts/regenerate_all.py          # add --no-tests to skip the test run
```

It rebuilds `results/site_data.json`, the post-hoc analyses, `docs/FINAL_REPORT.md`, `docs/FACT_SHEET.md`, `docs/CLAIMS.md`, `docs/DEMO_SCRIPT.md`, `docs/UI_SPEC_DELTA.md`, the cost and run-health documents, then runs the contract validation, the
docs-vs-data check and the tests. It forces the mock backend and removes the key from its environment. Generated documents say so in their first lines; do not edit them by hand.

## What is frozen and must not be changed

`configs/frozen_week1.json` (model, prompt hashes, gate version, threshold, seed, the 60 + 60 test scenario ids), the prompt files in `src/evicf/agents/prompts/`, `agents/gate.py`, `agents/verifier.py`,
`agents/promptlib.py`, `data/corruption.py`, `data/processed/manifest*.csv`, everything under `results/final/` and `results/replay/`. `python scripts/hash_frozen.py before|after` proves nothing changed.
`tests/test_frozen.py` fails if a frozen file changes. New analyses go in new files, are labelled "post-hoc / exploratory, defined after the main results", and never change the headline verdict.

## What live mode costs and how the cache works

Every model call goes through a SQLite cache keyed on (backend, model, system prompt, prompt, temperature, JSON mode); an identical call is answered from the cache for free and instantly.
The final run used prepaid billing; prices in `config.py` (USD 0.30 in / 2.50 out per 1M tokens) are **unverified**, so every cost figure is *estimated; prices unverified*. The real total is a placeholder
to be filled by the project owner from AI Studio. The run is guarded: a per-attempt call counter, a spend line in `configs/billing.json`, a circuit breaker and an attempt log. The five demo cases in `docs/DEMO_SCRIPT.md` are
fully cached when the original `cache/llm_cache.sqlite` is present (checked with a guard that raises instead of calling the API); without the cache a live demo would spend money.

## Known limitations (use these words)

Sixty scenarios per cell (synthetic: 30 twin pairs), one model (gemini-3.5-flash-lite), one temperature, one run; prompts were tuned on 18 dev cases and frozen before the test run; the synthetic set is generated by code from five templates and simple rules solve parts of it;
corruption is injected by code; the counterfactual flips are described by the model and were never re-run on edited cases; prices and references are unverified; no novelty claim is made. Full list: [`docs/CLAIMS.md`](docs/CLAIMS.md) section 3.

## Future work, in priority order

1. **Over-abstention and gate calibration on fresh cases.** Under corruption the AI systems mostly abstain; the offline gate replay (a diagnostic) points at the Analyst's own ABSTAIN, not at the gate. Test prompt changes on new, untouched cases.
2. **Anonymisation cost.** Raw IPs helped EviCF on real traffic in one comparison; measure it properly (more cases, paired).
3. **Unsupported claims.** Rates are low for every system but rise with corruption, and EviCF was not shown to have fewer; find out which claims the Verifier flags and why.
4. **Re-run counterfactuals on edited cases** (real what-if tests) instead of trusting the model's description.
5. **A larger test set** (the intervals are wide at n = 60).
6. **Hybrid rule + LLM** (use a cheap rule where it is reliable, the model where it is not).
7. **A stronger-model check** to see whether the picture changes.
8. **Verify prices and references**, fill the real bill, rotate the key.

More: [`docs/HANDOFF.md`](docs/HANDOFF.md) (for a new person), [`docs/CLOSEOUT.md`](docs/CLOSEOUT.md) (checklist, deviations, how to resume).
