# Decision log (authoritative)

Every decision that changes what the experiments mean. Format: **Decision / Why / Status / Date**. Status words: **BUILT** (in code
and tested), **IN PROGRESS**, **PLANNED**, **ACTIVE** (a rule we follow), **OPEN** (needs the owner). If a decision changes, it
changes here first. All dates are 2026-10-29 (the project runs 29 Oct - 2 Nov 2026; deadline Monday 2 Nov).

## Contracts that agents and prompts MUST respect

### C1. A visible empty list means "evidence of absence"; a missing key means "unknown, can be requested"

In the synthetic scenarios the context carries the record types `approved_changes`, `scheduled_jobs`, `access_policy` and
`device_roles`, plus a constant list `record_types_available` naming them.

| What the agent sees | What it means | What the agent should do |
|---|---|---|
| `"approved_changes": []` | The record system was checked and holds **no** entry: evidence that no authorisation exists. | Treat "no approval" as a fact; it supports ALERT unless something else authorises the activity. |
| `"approved_changes"` **absent**, though listed in `record_types_available` | The record was **not provided**: whether an authorisation exists is unknown. | Do not assume absence. If the verdict could change, ABSTAIN and request exactly that key with `request_context`. |
| An entry whose host, role, ports or window do not fit the events | A record exists but does not authorise this activity. | Compare it field by field with the events. |

Agent prompts state this in these words: *"A visible empty list [] means the record system was checked and holds nothing: that is
evidence of absence. A record type that is missing from the context (listed in record_types_available but not shown) was not
provided: it is unknown, and you may request it. Never treat a missing record type as empty, and never treat an empty list as
unknown."* Prompts also explain the three states of an event cell: missing (`null`), blurred (a rounded or masked value such as
`~+5 min`, `well-known (<1024)`, `a.b.c.x`) and conflicting (an event note "sensor-B reports ..."). Enforced by tests
(`test_withheld_key_is_absent_not_empty`, the `empty_vs_missing` check, the prompt-content test).

### C2. Agents never see ground truth
`Scenario.agent_view()` returns only `scenario_id`, `context`, `events`. Labels, family, split, stratum, template, twin id, expected
decision, decisive/irrelevant keys and the differing factor never enter a view or a prompt (tests scan views and every rendered
prompt, raw and anonymised, normal and withheld).

### C3. Time is relative by default
Agents see offsets (`+00:03:20`) from the scenario's first event: no date, weekday or clock time. `time_mode="absolute"` is for
debugging only.

## Log

### D01. Datasets: CIC-IDS2017 only
- **Decision:** use the original UNB labelled flows *with IPs and timestamps* (`TrafficLabelling` / `GeneratedLabelledFlows`), not the
  `MachineLearningCSV` version. UNSW-NB15 is optional later. No mirrors or re-hosted copies.
- **Why:** the ML version has no IPs or timestamps, so windows, hosts and relative time cannot be built.
- **Status:** BUILT (8 CSV files, 2,830,743 flows). UNSW-NB15: PLANNED, optional. **Date:** 2026-10-29.

### D02. Data quirks and how each is handled
- **Decision:** dates are day/month/year, not zero-padded (both readings are tried per row and the one inside 3-7 July 2017 wins);
  the clock is 12-hour with no AM/PM, so hours below 8 are treated as PM (raw hours seen: 1-5 and 8-12); some files have minute
  resolution only; files are not time-sorted (we sort); the Thursday-Morning file ends with 288,602 blank lines (counted and
  dropped); the garbled dash in Thursday labels is repaired and all 15 label names standardised; **115 negative durations, 292
  exact duplicate rows and 1,555 protocol-0 flows are left in place and reported.**
- **Why:** do not silently edit the data; report instead. **Status:** BUILT. **Date:** 2026-10-29.

### D03. Scenario design (real data)
- **Decision:** a scenario is 8 consecutive flows from one source host. The headline set uses **pure** windows only (all 8 flows the
  same class); **mixed windows go to a separate "ambiguous" set excluded from headline metrics** (77 scenarios). Windows spanning more
  than 60 minutes are dropped for both classes. Benign windows are capped at 3 per source IP, plus **50 benign windows from the
  attacker address 172.16.0.1 as a named stratum**, reported with and without it. Malicious scenarios get equal shares across the 11
  families that have at least 30 pure windows. **Case-study families (not in headline tables): Infiltration, Heartbleed, Web Attack -
  SQL Injection.** Dev/test 30/70, stratified, fixed seed 42. Result: 500 headline scenarios (250 + 250; dev 152 / test 348).
- **Why:** a plain random sample is dominated by a few busy hosts (the top 10 hold 73% of benign windows); windows spanning days are
  not realistic investigations; without benign traffic from the attacker address a source-IP rule is perfect.
- **Status:** BUILT. **Date:** 2026-10-29.

### D04. Hidden labels
- **Decision:** agents never see label, family, expected decision, twin id or factor names (contract C2).
- **Why:** a model that sees the answer proves nothing; hidden labels are the base of every metric.
- **Status:** BUILT (views); the prompt-leak test lands with the agents (Phase B). **Date:** 2026-10-29.

### D05. Views: anonymisation, relative time, store frame, corruption
- **Decision:** IP anonymisation (stable aliases `host-A`, `host-B`, ... within a scenario) is built as **separate sets** (raw and
  anon) with their own evidence stores, so the store always matches what the agent sees. Relative time is the default view (C3). The
  EvidenceStore answers in the same frame the agent sees (it remembers its mode and refuses to be reopened in another). Corruption is
  **nested** (drop / blur / conflict) at 0/10/30/50%, deterministic, and the per-cell records are saved so we can later score whether
  the right field was requested. A blurred time is a 5-minute bucket (`~+5 min`).
- **Why:** the calendar date was a shortcut (F1 0.68 on the real set); a store answering in another frame would contradict the view.
- **Status:** BUILT. **Date:** 2026-10-29.

### D06. Synthetic twin set
- **Decision:** generated by deterministic seeded code (**not an LLM**: no circularity, no cost). Real flow windows are reused as
  events. **Twin pairs** have identical events and opposite truth decided only by context. Malicious twins often still contain
  "approved"/"authorized" (expired window, wrong host, wrong scope) so keyword rules cannot win. 2-3 distractor context entries per
  pair (identical in both twins) allow sensitivity testing. **Decisive-context withholding** (`withhold_decisive_context`) removes
  the decisive key so ABSTAIN-then-request can be scored. Reported separately from real data. 5 templates x 4 factors x 5 pairs = 100
  pairs = 200 scenarios, split by pair (60 dev / 140 test).
- **Why:** real data is solvable by shortcuts; twins make the traffic irrelevant so only context reading is tested; generating by code avoids circularity and cost.
- **Status:** BUILT. **Date:** 2026-10-29.

### D07. Reading contract C1 in agent prompts
- **Decision:** every agent and baseline prompt contains the contract C1 wording (above).
- **Why:** an agent that treats a missing record as empty raises false alerts, and one that treats an empty list as unknown wastes requests; these are exactly the mistakes the benchmark measures.
- **Status:** BUILT in Phase B (prompt files carry it; a test checks every prompt for it). **Date:** 2026-10-29.

### D08. Shortcut audit (our own benchmark)
- **Decision:** score trivial rules with no AI, fitted on dev and scored on test, on raw and anonymised sets, with and without the
  attacker-address stratum. **Key finding:** the source-IP rule collapses to the floor once IPs are anonymised, but destination port
  alone still scores about F1 0.87-0.89, so LLM results must be compared with these rules, not with 0.5. The table below is generated
  from the result files.
- **Why:** an AI score means little unless we know what trivial rules already achieve on our own benchmark.
- **Status:** BUILT. **Date:** 2026-10-29.

<!-- BEGIN shortcut_table -->
| Rule (F1 on the real TEST split) | raw IPs, with attacker stratum | anonymised, with | raw, without | anonymised, without |
|---|---|---|---|---|
| always malicious (floor) | 0.664 | 0.664 | 0.712 | 0.712 |
| a. src IP, any-malicious | 0.908 | 0.664 | 1.000 | 0.712 |
| a. src IP, mostly-malicious | 0.908 | 0.664 | 1.000 | 0.712 |
| b. dst IP, any-malicious | 0.830 | 0.664 | 0.836 | 0.712 |
| b. dst IP, mostly-malicious | 0.946 | 0.664 | 0.952 | 0.712 |
| c. dst port, any-malicious | 0.871 | 0.871 | 0.892 | 0.892 |
| c. dst port, mostly-malicious | 0.868 | 0.868 | 0.892 | 0.892 |
| d. (dst IP, dst port) pair, mostly | 0.917 | 0.889 | 0.920 | 0.911 |
| e. window time span | 0.763 | 0.763 | 0.826 | 0.826 |
| f. mean packets per flow | 0.760 | 0.760 | 0.762 | 0.762 |
| f. mean bytes per flow | 0.665 | 0.665 | 0.714 | 0.714 |
| g. calendar date, mostly (extra) | 0.664 | 0.664 | 0.712 | 0.712 |
<!-- END shortcut_table -->

### D09. Honesty rules
- **Decision:** all rules are fixed before any LLM run; **prompts are tuned on dev only**; the **test split is touched once** for final
  numbers; prompts are frozen and **a hash of each prompt is recorded in the results**; the span rule, the benign cap and the
  attacker-address stratum were **chosen after seeing the data audit but before any LLM run** (disclosed everywhere); real and
  synthetic results are reported separately; we say "we study whether", never "first" or "novel".
- **Why:** protects against tuning on the test set and against choices that make numbers look better after the fact.
- **Status:** ACTIVE. **Date:** 2026-10-29.

### D10. Correction: the "1.5% natural attack rate"
- **Decision:** an early "1.5% natural attack rate" was true only for the Monday + Tuesday windows (1,735 malicious of 117,903). For
  the full dataset **attack flows are 19.7% (557,646 of 2,830,743) and attack windows about 20%.** Do not use 1.5% anywhere. Say "real
  traffic is overwhelmingly benign" without a number unless a source is verified.
- **Why:** a wrong base rate would misstate how rare attacks are and mislead readers about precision.
- **Status:** BUILT (docs corrected). **Date:** 2026-10-29.

### D11. References TO VERIFY before citing (all unverified)
- **Decision:** treat every reference below as unverified until the project owner checks it: Sharafaldin, Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP
  2018. Engelen et al., 2021 (errors in CIC-IDS2017). Lanvin et al., 2022 (errors in CIC-IDS2017). Titles, venues and pages come from
  memory and must be checked by the project owner.
- **Why:** citations written from memory can be wrong, and a wrong reference damages credibility.
- **Status:** OPEN. **Date:** 2026-10-29.

### D12. Technology
- **Decision:** Python, pydantic, pandas, SQLite, matplotlib. **Gemini free tier for development; paid with a small spending cap for the
  final runs**; local Ollama as fallback; a Mock backend for tests and UI work. **The model is pinned in D24; the prices in `config.py`
  are unverified: check Google's pricing page before reporting any cost.**
- **Why:** free tier is enough for dev; the cap protects against a runaway loop. **Status:** BUILT (backends); prices OPEN. **Date:** 2026-10-29.

### D13. Scope this week (deadline Monday 2 Nov 2026)
- **Decision:** about 5 LLM calls per case: one structured **Analyst** call (narrate + competing hypotheses + evidence gaps), one
  **Counterfactual** call (variants + minimal evidence + sensitivity check), an **Evidence Requester** call, then the deterministic
  **Verifier** and **Decision Gate**; at most **2 evidence rounds** with a revision log. Baselines: single-prompt LLM and LLM with
  confidence only. One or two ablations (for example no counterfactuals). Final evaluation on **about 120 test scenarios (60 real + 60
  synthetic) at corruption 0/30/50%.** Cut: a 4th corruption level, full-scale runs, local models.
- **Why:** the free tier and four days. **Status:** IN PROGRESS (skeleton built in Phase B; final runs PLANNED). **Date:** 2026-10-29.

### D14. Deliverables
- **Decision:** a dynamic Streamlit app (Replay and Live modes; spec in `docs/EviCF_UI_Demo_Specification.pdf`). Report and slides are
  written by teammates, so we also provide a facts-only `FACT_SHEET.md`. `INTERFACE_SPEC.md` is the single source for the contract.
- **Why:** the examiner should see the system working, and the report writers need numbers they can trust without reading code.
- **Status:** PLANNED (app by the UI teammate; fact sheet BUILT). **Date:** 2026-10-29.

### D15. Do NOT harden the synthetic templates now
- **Decision:** keep the synthetic templates as they are. The three hardening options in `DATA_REPORT.md` section 8.5 (describe hosts
  instead of using keys, give the "other host" the same role, make "missing" a non-empty unrelated list) are **future work**.
- **Why:** time; the dataset hashes are frozen and referenced by the docs and the UI spec; and the set is a **context-reading
  benchmark** in which a mechanical policy check reaches 1.000 on clean data, so hardening would not change what it measures.
- **Status:** ACTIVE. **Date:** 2026-10-29.

### D16. What the synthetic set tests (and does not)
- **Decision:** it tests whether the system **reads the paperwork correctly, notices when a field it needs is missing or blurred, and
  requests the right record.** It does **not** test whether an LLM beats a rule on clean data. We never claim LLM superiority on clean
  synthetic accuracy. The honest comparison is per factor, under corruption and with withheld context, against the rule ladder and
  `j5_abstain`.
- **Why:** a rule solves clean synthetic cases by design, so only behaviour under missing, blurred or withheld information is informative.
- **Status:** ACTIVE. **Date:** 2026-10-29.

### D17. Template 5 and template 4 edits
- **Decision:** template 5's benign twin is an **automated configuration-management tool polling over SSH from the jump host** (the
  real events are SSH-Patator windows because benign SSH windows barely exist; only 1 usable pure benign window has all 8 flows on
  port 22). Template 4 drops flows to hosts other than the main destination, so 34 of its 40 scenarios have 6-8 events instead of 8.
- **Why:** match the story to the wire pattern; remove an ambiguous truth. **Status:** BUILT. **Date:** 2026-10-29.

### D18. Week-1 final subsets
- **Decision:** synthetic: **30 test pairs (60 scenarios)**, seeded, stratified by template and factor, pairs intact. Real: a seeded
  **60-scenario subset of the real TEST split**, stratified by family and label (30 malicious across 11 families, 30 benign) and
  **including the attacker-address stratum, oversampled on purpose to 10 of the 30 benign** (35 of 175 in the full test split) so the
  with/without comparison has enough cases. Final runs use corruption 0, 30 and 50%. Both subsets are recorded in `configs/` and
  flagged `week1` in the manifests.
- **Why:** the free tier and four days cannot run every scenario at three corruption levels; seeded subsets keep the final run affordable and unbiased, and oversampling the attacker stratum gives the with/without comparison enough cases.
- **Status:** BUILT. **Date:** 2026-10-29.

### D19. Chance measure and the rule ladder
- **Decision:** on the synthetic set the chance measure is **accuracy** (0.5), not F1 ("flag everything" already has F1 0.667). Named
  baselines: the ladder **j1..j5** (j5 = the mechanical verifier), a **keyword rule**, a **context-length rule**, the 12 event-only
  shortcut rules, and **`j5_abstain`** (the j5 checklist applied to the *corrupted* view; it abstains when a field it needs is
  missing or blurred *and could change its answer*; a certainly-ALERT case is decided; `j5_abstain_strict` abstains on any hidden needed cell). Accuracy is reported **per factor and per template with n and bootstrap intervals**, and **request
  correctness** (does the system ask for the decisive event field or the decisive context key) is reported for every system that can
  request.
- **Why:** F1 on a 50/50 set rewards flagging everything; per-factor numbers show which reasoning steps work; request correctness tests the central idea (ask for the right record); an abstaining rule is the fair mechanical reference.
- **Status:** BUILT (rules, in Phase B); LLM numbers PLANNED. **Date:** 2026-10-29.

### D20. Decision Gate v1 and verification
- **Decision:** the **Verifier** is plain code: every cited event id and field must exist, the cited value must match what the agent was
  shown, a claim that states a value for a *missing or blurred* field is unsupported, and a cited context key must exist in the visible
  context. The **Decision Gate** is plain code: **ALERT only if the cited evidence verifies and the verdict survives counterfactual and
  irrelevant-detail perturbation. ABSTAIN if the evidence is insufficient, the hypotheses are unresolved after at most 2 rounds, or the
  verdict flips under an irrelevant perturbation. Otherwise BENIGN.** Details: a decisive verdict needs at least one verified citation;
  the gate's reasons are R1 flips under an irrelevant perturbation, R2 unsupported claim, R3 blocking gap or an Analyst ABSTAIN, R4 a *plausible*
  what-if that flips the verdict, R5 a decisive verdict without citations. R2 (when fixable), R3 and R4 make the gate ask for evidence while rounds
  remain; R1 and R5 cannot be fixed by evidence; after the last round an unresolved case is ABSTAIN. The evidence request is a single record per
  round, and the Analyst/Counterfactual calls run again on the updated view (calls per case: 2 to 8, typically 2 to 5).
- **Why:** the verdict must not rest on a model's own confidence; a plain-code gate is auditable and repeatable.
- **Status:** BUILT in Phase B (v1, mock-tested; may change while tuning on dev, frozen before the test run). **Date:** 2026-10-29.

### D21. Counterfactual flips in v1 are model-described, not re-executed
- **Decision:** in v1 the Counterfactual call *describes* what each variant would conclude; the system does not re-run the model on an
  edited case. The flip counts are therefore "self-reported what-ifs". A re-execution variant is future work.
- **Why:** call budget (about 5 per case). **Status:** BUILT (limitation ACTIVE). **Date:** 2026-10-29.

### D22. Baseline abstention rule
- **Decision:** the single-prompt baseline may answer ALERT, BENIGN or ABSTAIN; the confidence baseline answers ALERT or BENIGN with a
  confidence and abstains below a fixed threshold of 0.7. The threshold is set before any test run and may be changed only from dev.
- **Why:** a fixed rule keeps the baseline honest and comparable; tuning it on the test split would favour it.
- **Status:** BUILT (threshold OPEN until tuned on dev). **Date:** 2026-10-29.

### D23. Housekeeping
- **Decision:** the obsolete Part 1 files (`scenarios.jsonl`, `evidence_store.sqlite`) were moved to `data/processed/obsolete/`, not
  deleted. Mock-backend numbers are never reported as results: files and `site_data.json` rows carry a `backend` field.
- **Why:** stale files could be mistaken for current data, and mock numbers must never be mistaken for results.
- **Status:** BUILT. **Date:** 2026-10-29.

### D24. Model choice by a bake-off, with the rule fixed in advance
- **Decision:** the model for Part 5 and the final run is chosen by a bake-off of `gemini-3.5-flash-lite`, `gemma-4-26b-a4b-it` and
  `gemma-4-31b-it` on 5 dev cases (3 real, 2 synthetic twin cases with the decisive context withheld), corruption 0, using the real prompts with
  separate system instructions. The selection rule is in **`configs/model_selection_rule.json`** (written 2026-10-30 20:51 local time, BEFORE the
  bake-off; sha256 `05aad0cf19008b12...`) and is applied mechanically by `scripts/model_bakeoff.py`: (1) JSON validity (first reply parses and
  validates with no repair) at least 90%; (2) median latency at most 20 s; (3) the week-1 matrix fits without billing, meaning at most 10 hours of
  wall-clock at 85% of the requests-per-minute and tokens-per-minute limits and at most 2 days of daily allowance; then (4) the best EviCF accuracy on the
  5 cases, ties going to the larger model; (5) if none qualifies, stop and tell the owner. The exact model name is then pinned in `config.py` (never a
  "-latest" alias, never a preview model). Until then `gemini-3.5-flash-lite` is only the provisional default.
- **Why:** measured by the owner (free tier, tiny prompts): `gemini-3.5-flash-lite` about 2-8 s per call; `gemini-3.8-flash` about 195 s per call
  (about 350 s on a second, probably including SDK retries); `gemini-2.5-flash-lite` returns 404 for new users; `gemma-4-26b-a4b-it` about 2-3 s per
  call in JSON mode but about 77 hidden reasoning tokens even for a trivial prompt; system instructions and realistic prompts were NOT yet tested on
  Gemma. Our own measurement on 3 realistic Analyst prompts with `gemini-3.5-flash-lite`: 8.9 s per call on average (7.2 / 8.0 / 11.5 s), about
  2,680 input and 445 output tokens per call, 0 reported reasoning tokens. Choosing in advance by a written rule avoids picking the model that
  happens to look best on 5 cases afterwards.
- **Cost:** the prices in `config.py` were for Flash, not Flash-Lite or Gemma, and are **unverified**; every cost figure in the project is
  "estimated from unverified prices". On the free tier the real cost is $0.
- **Outcome (2026-10-30 21:41, `results/bakeoff.json`, run 2 after run 1 hung 17 minutes and was archived):** **no model qualified, so by criterion 5 we stop and ask the owner.**
  `gemini-3.5-flash-lite`: JSON valid first time 100% of 21 calls, median 1.8 s, 0% reasoning tokens; fails only criterion 3 (matrix of about 1,872 calls
  needs 4.2 days of the 450/day allowance, limit 2). `gemma-4-26b-a4b-it`: JSON valid 46% of 11, median 50 s, 80% of output tokens hidden reasoning,
  6 of 10 cases failed with server errors (500 INTERNAL / 504 DEADLINE_EXCEEDED from the API); fails criteria 1 and 2. `gemma-4-31b-it`: never evaluated,
  its first request (the system-instruction probe) got a 500 INTERNAL, so it counts as unavailable under the rule (a service error, not evidence about the
  model). EviCF accuracy on the 5 cases was 0/5 for flash-lite (not used: no model qualified); the causes are prompt and gate issues, listed in PROMPT_LOG.md.
  No Part 5 step beyond the bake-off has been run. `gemini-3.5-flash-lite` stays the provisional default only.
- **Status:** OPEN (owner decision needed: retry gemma-4-31b-it, and/or accept flash-lite with a reduced free-tier matrix or a paid tier). **Date:** 2026-10-30.

### D25. Free-tier guard rails: per-model limits, token budget, daily counter, controlled parallelism
- **Decision:** the limits of each candidate model are stored in `config.py` (from the owner's AI Studio dashboard: `gemini-3.5-flash-lite` 15 requests/min,
  250K tokens/min, 500 requests/day; `gemma-4-26b-a4b-it` and `gemma-4-31b-it` 30 requests/min, 16K tokens/min, 14.4K requests/day; daily reset around
  midnight Pacific time). One shared limiter keeps **all workers together at 85% of the requests-per-minute AND of the tokens-per-minute limit**; tokens
  are estimated before a call (input text plus an expected output) and corrected with the real usage afterwards, and the real count includes hidden
  reasoning tokens. A **persistent daily counter per model** (`cache/daily_calls__<model>.json`, resets at the Pacific-time midnight) **fails loudly at
  90% of the model's daily limit** (`DailyQuotaExhausted`, never retried, never replaced by a saved result) instead of retrying into 429 errors, and prints
  calls used and remaining. Every API attempt counts (retries included); cache hits are free. A 429 is classified (per-minute, per-minute tokens,
  per-day) and recorded. A pool of about 4 workers hides latency; **parallelism cannot beat these limits**.
- **Why:** a throttled run wastes the day's quota; for Gemma the 16K tokens/minute (about 4-5 of our calls per minute) is the binding limit, not the
  request count. An earlier single shared counter mixed two models' calls (found in Part 5). **Status:** BUILT (per-model limits and the token budget in
  Part 5, next). **Date:** 2026-10-30.

### D26. Safety rules for real-model runs (Part 5)
- **Decision:** the runner **refuses any scenario that is not in the dev split** (`TestSplitBlocked`; `allow_test` is off by default and is not used in
  Part 5). A saved result may stand in for a failed live run **only if it came from the same backend** (a scripted mock result must never replace a failed
  real run). Prompt tuning is limited to **3 rounds on the same 10 dev cases**; every prompt change gets a new version file, a new hash, and an entry in
  `docs/PROMPT_LOG.md` with dev metrics before and after. The API key is never printed or logged. Hard budget cap for Part 5: $5 estimated (the free tier is $0).
- **Why:** the test split must stay untouched until the single final run (D09). **Status:** ACTIVE. **Date:** 2026-10-30.

### D27. Model for dev and final runs: gemini-3.5-flash-lite (a recorded deviation from the pre-registered rule)
- **Decision:** the model for dev and final runs is **`gemini-3.5-flash-lite`** (pinned exact name). Gemma is out. **This is a deviation from
  `configs/model_selection_rule.json`**, which found no qualifying model (D24): flash-lite passed JSON validity (100% of 21 calls) and latency (median
  1.8 s) and failed only criterion 3 ("fits without billing": about 1,872 calls need 4.2 days of its free allowance, limit 2). The rule file was NOT edited
  (its sha256 `05aad0cf...` is unchanged). `gemma-4-26b-a4b-it` failed validity (46%) and latency (50 s, 80% hidden reasoning, many 500/504 server errors);
  `gemma-4-31b-it` was never evaluated (a 500 on its first request).
- **Why:** it is the only candidate that passed the two quality criteria; the allowance problem is a billing question, not a quality one (D28).
  **Status:** ACTIVE (owner decision). **Date:** 2026-10-31.

### D28. Free tier for development, paid tier only for the final run (decided later)
- **Decision:** the dev run is on the free tier (limit 500 requests/day; we cap at 90% = 450 per Pacific day, per model, with a persistent counter).
  A paid tier is considered only for the final run, and **billing is never enabled without the owner's explicit approval**. The dashboard, not our counter,
  is the number to trust (other callers on the same key are invisible to our counter).
- **Why:** development fits the free allowance; the full week-1 matrix does not (D27). **Status:** ACTIVE. **Date:** 2026-10-31.

### D29. Error handling and the run-health record
- **Decision:** every failed or degraded call is classified and logged to `results/run_health.jsonl` (one row per event: timestamp, scenario, system, agent,
  class, http status, raw error up to 300 characters, attempt, retry delay, recovered, wasted tokens). Classes: `rate_limit_429`, `quota_daily`, `server_500`,
  `server_503`, `deadline_504`, `timeout`, `empty_response`, `safety_block`, `invalid_json_repaired`, `invalid_json_failed`, `schema_mismatch`, `other`.
  Handling: a per-minute 429 waits (honouring any retry-after) and retries, and is never counted as an error; a daily-quota error stops the run cleanly
  (progress saved, calls used vs limit and the reset time in IST printed, never looped); 500/503/504 and timeouts retry up to 3 times with backoff 5, 15, 45 s,
  then the case is marked `failed_infra` and the run continues; invalid JSON gets the existing single repair retry, then `failed_format`; a circuit breaker
  pauses 5 minutes after 5 consecutive failed calls and stops the run after 3 failed trips in a row. **A failed case is never counted as a wrong or a correct
  answer: it is reported as "failed to run", separately from ABSTAIN, and excluded from accuracy with the count shown.** Runs are resumable (completed cases
  are skipped using the saved results and a progress file; the response cache also makes repeats free). A run-health report is written at the end
  (`docs/RUN_HEALTH.md`).
- **Why:** the final run must not silently lose or mislabel cases, and the owner needs to know what a paid tier would and would not fix (a 500 from Google's
  side is not fixed by paying). **Status:** BUILT (Part 5). **Date:** 2026-10-31.

### D30. Verifier fix: a faithful quotation of part of a record is not an unsupported claim
- **Decision:** the Verifier compares a quoted context value STRUCTURALLY with the real record: every quoted key must exist and be a faithful quotation of the
  real value (quoting 2 of 4 entries is fine; a changed value, an invented key or an invented field is still flagged). The v1 check searched for the quotation as
  literal text inside the whole record's text, which can never match a quoted subset, so it flagged TRUE claims. Short text such as an id may still be quoted from
  anywhere inside the record. The old behaviour stays available behind `verifier.LEGACY_TEXT_MATCH` only to reproduce the "before" numbers.
- **Why:** found in the dev bake-off, case syn-0010: the model cited `device_roles` with 2 of its 4 entries, both identical to the real ones; the Verifier flagged
  it and the gate abstained on a correct BENIGN verdict. It was a bug in our code, not a hallucination. **Status:** BUILT. **Date:** 2026-10-31.

### D31. Decision Gate v2: R4 cannot override a verdict supported by verified evidence
- **Decision:** replace gate rule R4 as follows.
- **Old rule (gate v1):** R4 = "a plausible what-if would flip the verdict": ABSTAIN, whenever the Counterfactual call listed a plausible variant with another verdict,
  even after the decisive evidence had arrived and the Verifier had accepted every claim.
- **New rule (gate v2):** R4 applies ONLY when the verdict is not supported. A verdict is *supported* when the Verifier accepted every claim, the Analyst cites at least
  one piece of evidence and names no blocking gap. For a supported verdict the plausible what-ifs are still recorded and reported (flip rate, "noted, not blocking"
  in the gate reasons) but cannot override it. R1 (flips under irrelevant changes), R2, R3 and R5 are unchanged.
- **Honest consequence:** counterfactual what-ifs no longer change the final verdict when the evidence is verified; they now inform the Evidence Requester (while
  evidence is missing) and the reported stability metrics. This weakens the "survives counterfactual changes" part of the gate and is a limitation to state.
- **Dev metrics before and after (5 known dev cases, prompt v1, replayed from the cache, zero live calls; EviCF correct):** before 0/5; after D30 alone 0/5; after
  D30 + D31 2/5 (both synthetic withheld-context cases: correct verdict, and each requested exactly `approved_changes`). The 3 real cases stay ABSTAIN until D32.
  These 5 cases are the ones the changes were diagnosed on, so this is a mechanism check, not independent evidence.
- **Why:** gate v1 overrode correct, evidence-supported verdicts. **Status:** BUILT. **Date:** 2026-10-31.

### D32. Prompt v2: the case's context guide lists only the keys the case really has
- **Decision:** the shared reading contract no longer lists `device_roles`, `approved_changes`, `scheduled_jobs` and `access_policy` for every case. A per-case "context
  guide" is built from the case itself: for REAL traffic it says the context holds only a data-source label, there are no authorisation records, nothing to look up or
  request, decide from the events alone (gaps can only be event cells); for SYNTHETIC cases it lists the keys present, the record types that exist, and which of those were
  not provided (unknown, may be requested). Prompts become version 2 (`*_v2.md`, `_c1_contract_v2.md`); version 1 files are kept for the record. The C1 wording is unchanged.
- **Why:** on real traffic the v1 prompt made the model abstain and ask for records that do not exist (3 of 3 real cases wrong in the bake-off). **Status:** IN PROGRESS
  (logged before the run; see `PROMPT_LOG.md`). **Date:** 2026-10-31.

### D33. Call counter fix: reserve every attempt BEFORE sending; spend ledger; attempt log
- **Decision:** (1) `CallGate` (src/evicf/llm/ledger.py) reserves each attempt before it is sent: one reservation per attempt, so retries, format-repair retries and the four parallel
  workers are all counted, and a run-level call limit (`set_run_limit`) is a hard stop inside the client (`CallLimitReached`). (2) `--daily-cap N` now sets the daily counter's own
  limit, so it is checked on every attempt. (3) A spend ledger (cache/spend_ledger.json) adds the real cost of each reply (tokens x unverified prices) and pre-charges calls in
  flight; `SpendCapReached` is raised when settled + in-flight spend would pass the pause line. (4) `results/attempt_log.jsonl` has one line per attempt actually sent (failed ones
  too); `reconcile_day` compares it with the daily counter (they must be equal). Tests: `tests/test_gate.py` (7), including 4 workers against a limit of 10 and retries counted.
- **Why:** on 2026-10-31 a run meant to stop at 250 live calls ended at 258. The daily counter itself was exact (it already reserved per attempt); the overshoot came
  from the runner's `Budget`, which added a case's calls only AFTER the case finished (4 cases in flight, several calls per case, plus 6 repair retries), and from `--daily-cap`
  only trimming the plan instead of limiting the counter. The earlier call log was written after each batch from case traces, so it missed retries (252 rows vs 258 calls).
- **Effect:** limits can no longer be passed by more than 0 attempts. `config.Settings.price_*` changed from 0.75/3.75 to 0.30/2.50 per 1M tokens (figures given by the project
  owner; still UNVERIFIED). Cost figures in earlier result files were computed with the old prices and are not comparable. **Status:** BUILT, 336 tests pass. **Date:** 2026-11-02.

### D34. Billing switched on (prepaid); paid run rules
- **Decision:** the project owner switched billing on on 2026-11-02 (prepaid about USD 5.5 / Rs 500; hard cap USD 10 in AI Studio). Recorded in `configs/billing.json`
  (stated, not verified by the code). The model stays `gemini-3.5-flash-lite`; Gemma is out (no retry of the 31b). With billing on the free-tier 500/day limit no longer applies, so
  the local daily counter is uncapped (`Settings.effective_daily_cap`; `daily_cap()` keeps the free-tier meaning used by the frozen bake-off rule and its tests). The run PAUSES
  (progress saved, nothing trimmed) when estimated spend reaches USD 5.00 (spend counts everything since billing was switched on, dev calls included), on a billing error (HTTP
  402 or a message about balance/billing), when the API reports a daily quota, or after 5 consecutive failures three times in a row. Pace stays at about 12 calls/min with 4 workers.
  All cost figures are labelled "estimated" (unverified prices). Dev results never count as final.
- **Why:** the owner's final directive of 2026-11-02 (complete matrix, no shortcuts, pause rather than trim). **Status:** ACTIVE. **Date:** 2026-11-02.

### D35. Tuning round 2 (analyst_v4, anonymised IPs are not a reason to abstain): measured, REVERTED to v3; dev is closed
- **Decision:** the pre-registered rule (PROMPT_LOG, 2026-11-02) was applied mechanically to EviCF on the same 18 dev cases at corruption 0 and 0.3. Conditions 1-3 held (real abstain at 0.3
  0.80 -> 0.50; attack recall 4/9 -> 5/9; synthetic accuracy 1.00 -> 1.00) but condition 4 failed (corruption-0 accuracy 0.78 -> 0.44), so the Analyst went back to v3 (hash b72c4aaf65ba).
  No further tuning round. The four skipped synthetic 0.3 dev jobs were run first, so the 0.3 dev table covers all 18 cases for all three systems. Request correctness was recomputed from the saved
  results (earlier 0.875 was 7 of 8 items over 6 synthetic cases; v3 over all 8 synthetic cases is 9 of 10 items, recall 0.900, precision 1.000).
- **Why:** the owner's final directive of 2026-11-02 fixed the rule and the "no further tuning, whatever the result" limit. **Status:** BUILT. **Date:** 2026-11-02.

### D36. Freeze for the week-1 final run; the exact matrix; deviations from the written plan
- **Decision:** `configs/frozen_week1.json` (written by `scripts/freeze_week1.py`, checked by `tests/test_frozen.py` and again by `scripts/run_final.py` before every run) records the model
  (gemini-3.5-flash-lite), temperature 0, the five prompt hashes (analyst v3 b72c4aaf65ba, counterfactual v2, requester v2, baseline_single v2, baseline_conf v2) and the SHA-256 of each prompt file and
  of the shared contract, gate v2, the verifier, the corruption code, the confidence threshold 0.7, seed 42, the 60 real + 60 synthetic week-1 TEST scenario ids, the saved job list, and the evidence that
  no test scenario was read by a model during dev (`results/final/no_test_reads.json`: 602 files, 28 distinct dev ids, 0 test ids; limits stated in the file). Nothing frozen changes after this.
  The matrix (2,220 jobs, `results/final/jobs.json`): block A main (60 real + 60 synthetic x corruption 0/0.3/0.5 x single-prompt, confidence-only, EviCF = 1,080), block B context withheld (60 synthetic x 3
  levels x 3 systems = 540), block D ablation `evicf_nocf` (EviCF without the Counterfactual step, 120 x 3 levels = 360), block C raw IPs (single-prompt and EviCF, 120 scenarios, corruption 0 = 240).
- **Deviations / choices (all recorded here and in the final report):** (1) EVAL_PLAN ran the withheld-context block at corruption 0 only; the owner's directive asks for corruption 0/0.3/0.5 with the
  withheld cases included, so block B runs at all three levels. (2) The ablation was marked "only if time allows" in EVAL_PLAN; it is included (new system `evicf_nocf`, a code addition made before the
  freeze: same Analyst, Verifier, Gate and Requester, no Counterfactual call). (3) JOB ORDER: the directive says corruption 0 for all systems first, then 0.3, then 0.5. The whole matrix is estimated above the
  USD 5.00 pause line (docs/COST_ESTIMATE.md), so the run is ordered by importance: phase 1 = blocks A and B at 0, then 0.3, then 0.5 (the headline); phase 2 = the ablation; phase 3 = raw IPs. This keeps
  the level order inside the headline and means a spend pause leaves only extras pending. Nothing is dropped. (4) The ablation's first Analyst call is byte-identical to EviCF's, so it is served from the cache
  (no API call, no cost); this is deterministic at temperature 0 and is stated in the report. (5) Real results are reported with and without the attacker-address stratum (no extra jobs: a subset of the
  60 real scenarios). (6) Rule baselines (free) are scored on the same 120 cases. (7) analyst_v4 was tried and reverted (D35); analyst_v3 is what is frozen.
- **Why:** the owner's final directive of 2026-11-02 (complete matrix, no shortcuts, freeze before the test run). **Status:** ACTIVE. **Date:** 2026-11-02.

### D37. Final results are exported from files only: replay_final, site_data.json, FINAL_REPORT.md, the claim test
- **Decision:** (1) The real results of the frozen run are copied (never moved) to `results/replay_final/` and only that folder feeds `results/site_data.json` (`scripts/export_final.py`); the older
  `results/replay/` (scripted mock samples and dev traces) is left in place and is not used, so no mock row can be mixed in; non-gemini rows are refused. (2) `docs/FINAL_REPORT.md` and the RESULTS
  section of `docs/FACT_SHEET.md` are generated from `site_data.json` only (`src/evicf/final_report.py`); a test fails if they are stale. (3) The headline claim is tested by `src/evicf/eval/claim.py`
  with the rule fixed in code and in the report before the final numbers existed: drop in accuracy from corruption 0 to 50%, paired bootstrap by pair for the gap to single-prompt, unsupported-claim rate,
  recall within 0.05; verdict YES / NO / UNCLEAR, and an incomplete slice is never called. (4) Metrics gained `false_benign_rate` (BENIGN said on attacks / attacks), `attacks` and `benign_cases`; real rule
  and LLM rows also exist for the subset without the attacker-address stratum (`week1_no_attacker_stratum`). (5) `site_data.json` carries `completeness` (planned/done/failed/pending per block, system,
  set and corruption, plus the list of jobs that failed to run), `claim_test` and `usage`.
- **Why:** the owner's final directive of 2026-11-02 (Phase 3: audit, export, test-set report with n and uncertainty, state plainly where EviCF does not beat a baseline, claim test yes/no/unclear). **Status:** BUILT. **Date:** 2026-11-02.

### D38. 2026-11-03 resume after the balance ran out: cost recalibration, new stop rule, wait-and-continue
- **Decision:** (1) The first run stopped on HTTP 402 (prepaid credits depleted) after 1,353 of 2,220 jobs, with my ledger at USD 4.5728 estimated (below the 5.00 line). The owner reports the real cost of those jobs as Rs 435.47, about 6% above my estimate. The estimate is therefore recalibrated with a factor of 1.06 (`calibration_factor` in `configs/billing.json`); prices in `config.py` stay at the frozen unverified USD 0.30 / 2.50 so the frozen-config test is unaffected. Rs 435.47 / (4.5728 x 1.06) = Rs 89.84 per calibrated estimated USD. (2) New stop rule for this resume, per the owner: balance Rs 486.15; stop and save progress when recalibrated ESTIMATED spend since the resume reaches Rs 436 (about Rs 50 margin for Google's billing lag of up to 10 minutes), or on any HTTP 402 / billing error. `pause_spend_usd` is now 9.1513 in uncalibrated ledger units (= 4.5728 baseline + 436 / 89.84 / 1.06). (3) No other pause: no stop after the headline cells; the 2x cost check only logs; a tripped circuit breaker waits 5 minutes and the run continues (`max_trips` raised in `run_final.py`); a daily-quota stop waits 30 minutes and continues automatically; failed jobs are queued and retried up to 3 more times after the main pass, then listed as "failed to run" (never right or wrong). (4) Job order is unchanged (headline first, then withheld 0.5, ablation, raw IPs). (5) `scripts/export_final.py` skips `results/final/cases/progress.json`; the report and the RESULTS section carry a PARTIAL banner while any job is pending. No prompt, rule, gate or matrix change.
- **Outcome (2026-11-03):** the resume ran to the end without a stop: 2,220 of 2,220 jobs done and valid, 0 failed to run, no billing, quota, 5xx or breaker event; estimated spend since the resume about Rs 178 of the Rs 436 budget (recalibrated, ESTIMATED; the real bill is in AI Studio). Two bookkeeping slips found and left as they are, with no effect on results: the attempt log labels the four HTTP 402 replies 'rate_limit_429' (health log: 'other'); `scripts/check_docs_vs_data.py` added (recomputes every main LLM cell from the raw result files: 33 cells, 0 mismatches).
- **Why:** the owner's resume instruction of 2026-11-03 (prepaid balance Rs 486.15, complete matrix, no trimming). All Rs and USD figures are ESTIMATES. **Status:** ACTIVE. **Date:** 2026-11-03.

### D39. Post-hoc secondary analysis: do EviCF's counterfactuals on one twin predict the other twin?
- **Decision:** after the main results were known (2026-11-03) a secondary analysis was added, labelled "post-hoc, defined after the main results" everywhere it appears (`docs/FINAL_REPORT.md` section 9, `docs/FACT_SHEET.md` section 7, `results/posthoc/twin_counterfactual.json`, `site_data.json` key `posthoc_twin_cf`). It reads only the saved synthetic EviCF results (anonymised IPs; full context as primary, withheld as secondary), makes no model calls, and changes nothing frozen. Definitions are in `src/evicf/eval/twin_cf.py` and were fixed from the schema and the `differs_in` names before the counterfactual texts were tallied: 'named the decisive record' (a counterfactual's factor text contains the decisive context key), 'named the decisive factor' (that plus a fixed keyword list per `differs_in`), 'predicted twin verdict' (majority verdict of the counterfactuals naming the record; tie = no prediction), matched against the twin's ground truth and against EviCF's actual verdict on the twin, a trivial reference ('opposite of A's own verdict', right exactly when A is right), and the irrelevant-change flip rate from the Sensitivity step. Intervals: bootstrap over whole pairs, 1,000 resamples, seed 42. The keyword lists are a judgement call; a different list would change the 'named the decisive factor' numbers.
- **Result in one line:** the numbers are weak: over all cases the counterfactual prediction is below the trivial reference at every corruption level, the finer factor is named in about half the cases, and the irrelevant-change test recorded 0 flips in 1,026 changes (a test that never fires). Details and intervals: `docs/FINAL_REPORT.md` section 9.
- **Why:** the owner's request of 2026-11-03 (secondary analysis, no API calls, nothing frozen changed, say plainly if weak). **Status:** ACTIVE (secondary; does not change the headline-claim verdict D37). **Date:** 2026-11-03.

### D40. Wrap-up B1: an HTTP 402 is a billing stop, not a rate limit (attempt-log label fix)
- **Decision:** `classify_error` (src/evicf/llm/health.py) now returns the class `billing_error` for HTTP 402 or a "prepayment credits are depleted" message (the same test as `is_billing_error`, so the plain phrase "billing details" in ordinary 429 texts still counts as a rate limit). The attempt log therefore labels such rows `billing_error`; the health log keeps writing class `other` for them, as documented in `docs/RUN_HEALTH.md`. The four rows of `results/attempt_log.jsonl` that had been written as `rate_limit_429` (the 402 replies of 2026-11-02 20:16 UTC) were relabelled `billing_error` by `scripts/fix_attempt_log_labels.py` (it matches them to the health log by scenario, system and second); the row count (4,019) and every other row are unchanged, and a copy of the old file is kept as `results/attempt_log.jsonl.before_relabel`. Tests: `tests/test_gate.py` (classification, client logging, relabelling keeps the count).
- **Why:** the owner's wrap-up request of 2026-11-04, B1. The slip had no effect on any result. **Status:** BUILT. **Date:** 2026-11-04.

### D41. Wrap-up Part A: secondary analyses A1 to A3 (post-hoc / exploratory, defined after the main results)
- **Decision:** `src/evicf/eval/secondary.py`, `scripts/posthoc_secondary.py`, report section 10 (`src/evicf/final_report_secondary.py`) and a compact copy in the fact sheet; raw numbers in `results/posthoc/{selective_prediction,abstention_audit,gate_sensitivity}.json` and in `site_data.json` (`posthoc_selective`, `posthoc_abstention`, `posthoc_gate`). Every table is labelled "post-hoc / exploratory, defined after the main results"; the gate tables also say "diagnostic; test-set peeking by design; do not cite as performance". The main metric (accuracy with abstentions counted wrong) is unchanged everywhere and the headline verdict (UNCLEAR) is not touched. A1 selective prediction: coverage, accuracy on answered cases, main accuracy and a threshold sweep for the confidence-only baseline, with pair-resampled bootstrap intervals (the main-metric interval is computed by the same function as in sections 3 to 7). A2 abstention audit: for synthetic cases abstaining is justified when the decisive record is withheld or a corrupted cell lies in the case's decisive event field(s); for real traffic justification is undefined (rates only); top-5 reasons come from the gate reasons and from the Analyst's last-round blocking gaps. A3 gate sensitivity: the frozen gate is replayed offline over the saved final-round Analyst, Counterfactual and Verifier outputs with each rule R1 to R5 switched off (and all five off); the replay is checked first and reproduces all 900 saved EviCF and ablation verdicts. Main finding (computed): nearly all abstentions come from cases where the Analyst itself answered ABSTAIN, and the gate adds almost none, so no single gate rule is the cause of the over-abstention; the replay cannot show what different agent replies would have been.
- **Why:** the owner's wrap-up request, A1 to A4. **Status:** BUILT (secondary; does not change D37 or the freeze). **Date:** 2026-11-04.

### D42. Wrap-up B3 to B5: cost honesty, references and the claims register
- **Decision:** (B3) every cost figure is labelled "estimated; prices unverified"; the report, the cost document, the claims register and the fact sheet carry the line "Real total from AI Studio: Rs ____ (to be filled by the project owner)" and no real total; the owner-reported Rs 435.47 for the first 1,353 jobs lives in `configs/billing.json` and is quoted only as owner-reported in `COST_ESTIMATE.md`. (B4) `docs/REFERENCES.md` lists the three dataset references as UNVERIFIED with the claim each supports and nothing beyond what the repo stores (no title is stored for Engelen et al. or Lanvin et al.). (B5) `docs/CLAIMS.md`, generated by `scripts/make_claims.py` from `site_data.json`, has three tables: claims we can make (numbers, source, slice, n), claims we must not make (with the evidence), and required limitation wording. While building it a wording error was caught and fixed: EviCF's pooled unsupported-claim rate on real traffic is 25/1,422, slightly LOWER than the single prompt's 8/398, and higher on the synthetic slices, so the register says "no system is shown to have fewer", not "EviCF has more".
- **Why:** the owner's wrap-up request, B3 to B5. **Status:** BUILT. **Date:** 2026-11-04.

### D43. Wrap-up B2: retitle and softer counterfactual wording
- **Decision:** the title is now "EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs". Changed: README, CLAUDE.md, docs/PROJECT_BRIEF.md, docs/ARCHITECTURE.md, docs/EVAL_PLAN.md, the fact sheet header and counterfactual note (via `src/evicf/factdocs.py`), the report and claims headers, the `site_data.json` meta (`project_title`, `counterfactual_note`, `cost_note`), the package docstring and the pyproject description. Not renamed: the code package, files, schema, scripts. The counterfactual step is described as "a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline (post-hoc twin analysis)", and wording that says counterfactuals make the system more robust or accurate was removed or replaced. NOT done, by conflict with the freeze: the headers inside the five prompt files and the docstring of `gate.py` still use the older wording, because the prompt files are hashed and frozen (changing a header changes the hash) and the owner's hard rule is that prompt files, hashes and gate rules stay untouched; that text is descriptive only and does not enter any report. The historical entries of this log (for example D20) keep their original wording because they record what was decided at the time. The UI PDF cannot be edited here; `docs/UI_SPEC_DELTA.md` lists the places to change.
- **Why:** the owner's wrap-up request, B2. **Status:** BUILT with the stated exception. **Date:** 2026-11-04.

### D44. Wrap-up Part C: demo support, contract validation, UI delta
- **Decision:** five demo cases are chosen from the saved results by fixed, tested rules (`src/evicf/demo.py`, `scripts/select_demo_cases.py`; no hand-picking) and documented in the generated `docs/DEMO_SCRIPT.md` with a five-minute talk track that quotes only saved numbers. Because `results/replay/` is frozen and holds only scripted mock samples and dev traces, the demo files are the ones in `results/replay_final/` (same file names). All five load through `run_case(mode="replay")` and re-emit their full trace; all five run in Live mode from the cache alone with a guard that raises instead of calling the API (0 attempts), on a copy of the cache. `scripts/validate_contract.py` (`src/evicf/contract_check.py`, tests/test_contract.py) validates replay files and `site_data.json` against `docs/INTERFACE_SPEC.md`: required fields and types, schema version, trace order, backend labels, no mock row in `results/replay_final` or `site_data.json`, neutral case labels, no real IP in anonymised views and traces. Result: no violation in the saved data. While testing, the validator's own view-IP check was found to be vacuous (the events are dicts) and was fixed; an IPv4-looking text the model invented in a what-if (192.168.1.50, not an address of the data) is not counted as a leak. `results/replay/` contains 174 mock rows by design (labelled), so nothing needed fixing in the exporter. `docs/UI_SPEC_DELTA.md` (generated by `scripts/make_ui_delta.py`) compares the repo with UI specification v1.1, which was read from the Downloads copies (the repo's PDF is v1.0).
- **Why:** the owner's wrap-up request, C1 to C4. **Status:** BUILT. **Date:** 2026-11-04.

### D45. Wrap-up Part D: handoff package, requirements, secrets scan, one-command rebuild
- **Decision:** `scripts/scan_secrets.py` scans the repo tree and zip contents for the .env values and generic key patterns without printing any secret; result on the repo: clean (the key exists only in the git-ignored .env, which is not tracked and is not packaged). `requirements.txt` now lists only what the code imports (pandas, numpy, pydantic, python-dotenv, pytest, google-genai for live mode); scikit-learn and matplotlib were removed because nothing imports them; `requirements-ui.txt` adds streamlit for the UI team; `requirements-lock.txt` records the exact installed versions (Python 3.14.0, Windows 11). `scripts/regenerate_all.py` rebuilds every export and generated document from the saved raw results in one command, with the key removed and the mock backend forced. README.md, docs/HANDOFF.md and docs/CLOSEOUT.md were rewritten for a new person. LIMITATION: the fresh-setup test with `pip install` from PyPI (D2 of the request) was NOT run, because it reaches the network and the owner's hard rule is to stop and report in that case; what was done instead is recorded in docs/CLOSEOUT.md. The UI zip also contains `results/replay_final/`, `results/posthoc/` and `results/demo/` (the request named `results/replay` only, which holds no final result), and `data/processed/` without the 238 MB `flows.pkl` cache; caches (`cache/`) are excluded as requested.
- **Why:** the owner's wrap-up request, D1 to D5. **Status:** BUILT with the stated limitation. **Date:** 2026-11-04.

### D46. Wrap-up Part E: integrity rules and final checks
- **Decision:** the wrap-up ran under hard rules: no model calls, no key (GEMINI_API_KEY removed from every shell, EVICF_BACKEND=mock, `scripts/regenerate_all.py` enforces both), nothing frozen changed, every added analysis labelled "post-hoc / exploratory, defined after the main results" and never used to change the headline verdict (UNCLEAR). `scripts/hash_frozen.py` wrote SHA-256 hashes of 4,774 files (everything under `results/final/`, `results/replay/`, `results/replay_final/`, `configs/frozen_week1.json`, `configs/protocol*.json`, the prompt files, `gate.py`, `verifier.py`, `promptlib.py`, `data/corruption.py`, `data/processed/manifest*.csv`) to `results/final/hashes_before.json` before the first change and to `hashes_after.json` at the end; they are identical. Final checks: the full test suite, `scripts/check_docs_vs_data.py` (recomputes every main LLM cell from the raw result files), `scripts/validate_contract.py`, the generated-document freshness tests, `scripts/regenerate_all.py`, a clean-copy run of the UI zip (empty directory, no cache, no raw data, no `flows.pkl`: all tests pass, contract OK, a replay loads in mock mode from the copy's own `src`), and the secrets scan of the repo tree and of both zips (clean). Not done, by the rule "stop and report if a step would reach the network": a brand-new virtual environment with `pip install` from PyPI (see D45); the versions actually used are in `requirements-lock.txt`.
- **Why:** the owner's wrap-up request, E1 to E3. **Status:** BUILT. **Date:** 2026-11-04.

## Open items
- Verify the three references (D11) and the model name and prices (D12).
- Choose the final run matrix (which IP view and how many conditions, `EVAL_PLAN.md` section 4) and the spending cap.
- Decide, after dev runs, whether the confidence threshold (D22) and prompts need changes; then freeze and record prompt hashes.
