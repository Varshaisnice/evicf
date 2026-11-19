# EviCF documentation: start here

EviCF studies whether an AI system can give trustworthy verdicts on network logs when those logs are incomplete: it must cite the
minimal evidence, survive "what if" changes, and request the one record it needs (or abstain). All project documents are in this
folder. If two documents disagree, the one marked **authoritative** wins, and data files beat every document.

| Document | What it is | Read it if you are ... |
|---|---|---|
| [`PROJECT_BRIEF.md`](PROJECT_BRIEF.md) | what EviCF is and why, in plain words, with a glossary | **everyone, first** |
| [`DECISIONS.md`](DECISIONS.md) | numbered decision log and the reading contracts (**authoritative** for scientific content) | the project owner; anyone writing claims |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | the 9-stage pipeline, the week-1 version, data flow, module status (generated) | developers; examiners |
| [`EVAL_PLAN.md`](EVAL_PLAN.md) | metrics, what is compared with what, the run matrix, budget guard | the pipeline owner; report writers |
| [`INTERFACE_SPEC.md`](INTERFACE_SPEC.md) | the contract: `run_case`, events, `CaseResult`, `site_data.json` (**authoritative** for the contract) | the UI teammate; the pipeline owner |
| [`UI_SPEC.md`](UI_SPEC.md) | a pointer to the UI specification PDF | the UI teammate |
| [`EviCF_UI_Demo_Specification.pdf`](EviCF_UI_Demo_Specification.pdf) | the full demo-app specification (screens, requirements, schedule) | the UI teammate |
| [`EviCF_UI_Demo_Specification_v1.1.pdf`](EviCF_UI_Demo_Specification_v1.1.pdf) | UI specification **v1.1** (30 October 2026), copied from the Downloads copies; the file above is v1.0. The differences from the final data are in `UI_SPEC_DELTA.md` | the UI teammate |
| [`HANDOFF.md`](HANDOFF.md) | setup, what to build, files not to touch, day-by-day plan, risks | the UI teammate |
| [`FACT_SHEET.md`](FACT_SHEET.md) | facts-only handout, **generated** from the data files | report and slide writers |
| [`PROMPT_LOG.md`](PROMPT_LOG.md) | every prompt change: date, what, why, dev metrics before and after, hashes (Part 5) | the pipeline owner; examiners |
| [`COST_ESTIMATE.md`](COST_ESTIMATE.md) | measured tokens/calls per agent and system; projected cost of the final matrix (prices UNVERIFIED); **generated** by `scripts/make_cost_and_health_docs.py` | planning the final run |
| [`RUN_HEALTH.md`](RUN_HEALTH.md) | every failed or degraded live call, throughput, risks, free-vs-paid recommendation; **generated** by the same script | planning the final run |
| [`FINAL_REPORT.md`](FINAL_REPORT.md) | the final-run report on the test split (real and synthetic separate, claim test, costs); **generated** by `scripts/make_final_report.py`; marked PARTIAL until all 2,220 jobs are done | everyone reading results |
| [`CLAIMS.md`](CLAIMS.md) | the claims register: what we can say (with the number, source, slice, n), what we must not say, required limitation wording; **generated** by `scripts/make_claims.py` | everyone who writes or presents results |
| [`DEMO_SCRIPT.md`](DEMO_SCRIPT.md) | five demo cases from the saved results, their replay and cache-only checks, and a five-minute talk track; **generated** | presenters; the UI team |
| [`REFERENCES.md`](REFERENCES.md) | the three dataset references, all UNVERIFIED, with the claim each supports and how to check it | report writers |
| [`UI_SPEC_DELTA.md`](UI_SPEC_DELTA.md) | every difference between the saved final data and UI specification v1.1; **generated** by `scripts/make_ui_delta.py` | the UI team; whoever updates the UI PDF |
| [`CLOSEOUT.md`](CLOSEOUT.md) | checklist of what was done, every decision and deviation, open problems, how to resume, files per audience; **generated** by `scripts/make_closeout.py` | anyone continuing the project |
| [`DATA_PROTOCOL.md`](DATA_PROTOCOL.md) | the sampling rules (real and synthetic) and the reproduction commands | anyone reproducing the data |
| [`DATA_REPORT.md`](DATA_REPORT.md) | the numbers behind the data: quirks, counts, shortcut audit, limitations | report writers; examiners |
| [`genaiprojectdraft.pdf`](genaiprojectdraft.pdf) | the original proposal sent to the supervisor | background only |

## Where do numbers come from?

Every number in these documents is read from a file in the repo (`configs/`, `results/`, `data/processed/manifest*.csv`), never
typed from memory. Tables that could drift are **generated**: `python scripts/make_fact_sheet.py` rewrites `FACT_SHEET.md` and the
marked tables in `DECISIONS.md` and `ARCHITECTURE.md`; a test fails when they are out of date.

## Status words

**BUILT** (code exists and is tested) · **IN PROGRESS** · **PLANNED** · **ACTIVE** (a rule we follow) · **OPEN** (needs the owner).
The week-1 final run on the test split finished on 2026-11-03 (2,220 of 2,220 jobs); its results are in `FINAL_REPORT.md` and `FACT_SHEET.md` section 7, generated from `results/site_data.json`.
