# Data protocol (fixed before any LLM experiment)

This is the written contract for how EviCF's evaluation scenarios are chosen. The machine-readable version,
with the seed and the resulting counts, is [`configs/protocol.json`](../configs/protocol.json). The code is
[`src/evicf/data/protocol.py`](../src/evicf/data/protocol.py).

## Principles

1. **Selection is random and rule-based.** Fixed seed, written rules, stratified draws. No scenario is hand-picked.
2. **We only change what agents *see*, never which cases are chosen.** The one such change (IP anonymisation) is built, OFF by default, and every result is reported on both the raw and the anonymised set.
3. **Everything is decided before any LLM experiment** (parameters were committed to `configs/protocol.json` before the first sample was drawn).
4. **Limits are disclosed**, not hidden (see `DATA_REPORT.md`, section Limitations).

## Terms (plain language)

- **Flow**: one network connection summary (one row of the CSV).
- **Window / scenario**: 8 consecutive flows from the same source IP, in time order. One window = one scenario.
- **Pure window**: all 8 flows are the same class (all benign, or all attack). **Mixed window**: both kinds.
- **Family**: the attack type (e.g. DoS Hulk). A window's family is its most common attack label (alphabetical on ties).
- **Dev / test split**: dev (30%) is where prompts may be tuned; test (70%) is touched only for final numbers.
- **Stratum**: a group we sample from separately (a family, or a benign group).

## Rules, in the order they are applied

| # | Rule | Parameter |
|---|---|---|
| 1 | Windows are 8 flows from one source IP; a host's leftover tail is dropped. | `window = 8` |
| 2 | **Span rule**: drop windows whose first-to-last flow spans more than 60 minutes (a quiet host's 8 consecutive flows can be days apart). Applies to both classes. | `max_span_minutes = 60` |
| 3 | **Headline sets use PURE windows only.** Mixed windows never enter dev/test. | n/a |
| 4 | **Malicious: 250 windows, equal shares** across attack families that have at least 30 pure windows. A family with fewer takes all it has; leftovers are re-shared; single leftover units go to families drawn by the seed. | `malicious_total = 250`, `min_pure_windows_for_headline = 30` |
| 5 | **Benign: 200 windows** drawn at random (shuffle all pure benign windows, accept in order unless that source IP already has 3), excluding the attacker IP. | `benign_random = 200`, `benign_host_cap = 3` |
| 6 | **Named benign stratum: 50 pure benign windows from `172.16.0.1`**, the attacker's address. Seeded random draw, exempt from the per-host cap. | `benign_attacker_ip = 50` |
| 7 | **Split** every stratum 30% dev / 70% test with a seeded shuffle (a stratum of fewer than 3 goes entirely to test). | `dev_fraction = 0.3` |
| 8 | **Ambiguous set** (separate, excluded from headline metrics): up to 10 mixed windows per family, plus the pure windows of case-study families. All malicious. | `ambiguous_per_family_cap = 10` |
| 9 | Scenario IDs (`scn-0000` ...) are assigned after a seeded shuffle of everything, so an ID reveals nothing about class, split or family. | n/a |

Seed: `42`. Each random step uses its own named stream (`Random("42:<step>")`), so changing one step does not silently reshuffle another.

## Why the benign host cap

A plain random sample of benign windows is dominated by a few busy machines: the top 10 source IPs hold 73% of all benign windows (the DNS server alone 13.5%), and 43% of benign flows are DNS (port 53). Capping at 3 per source IP keeps the draw random while stopping one machine from being "what benign looks like". It is a documented rule, not a hand-pick.

## Why the attacker-IP benign stratum

All attacks except Bot and Infiltration come from `172.16.0.1`. Without benign traffic from that address, "source IP = 172.16.0.1" separates the classes perfectly. The 50-window stratum measures that effect honestly: **all headline results are reported with and without this stratum.**

## Case-study families

A family with fewer than 30 pure windows cannot support per-family statistics, so it is excluded from the headline per-family tables and its windows go to the ambiguous set. In this build: **Infiltration, Heartbleed (no pure windows at all) and Web Attack - SQL Injection (2 pure windows).**

## What agents are allowed to see

`Scenario.agent_view()` returns only `scenario_id`, `context` and `events`. The label, family, split, stratum and window position live in `data/processed/manifest.csv`, which agents never read.

## IP anonymisation (built, OFF by default)

`src/evicf/data/anonymise.py` replaces each IP with `host-A`, `host-B`, ... by order of first appearance within a scenario. Same IP -> same alias inside one scenario; deterministic; aliases are NOT shared across scenarios; ports, timestamps and sizes are untouched. Two parallel sets are produced so the evidence store always matches what agents see:

| Condition | Scenarios | Evidence store |
|---|---|---|
| raw | `data/processed/scenarios_raw.jsonl` | `data/processed/evidence_store_raw.sqlite` |
| anon | `data/processed/scenarios_anon.jsonl` | `data/processed/evidence_store_anon.sqlite` |

## Reproduce

```
python scripts/data_audit.py          # per-file quality + per-family audit (writes results/data_audit.json)
python scripts/build_dataset.py       # applies this protocol; refreshes the "outcome" block of configs/protocol.json
```

The same CSVs and parameters must give the same `manifest_sha256` (verified by re-running: identical).

---

# Part 3 additions

## Time frame (agents never see dates)

`Scenario.agent_view()` defaults to **relative time**: every timestamp is the offset from the scenario's first event
(`+00:03:20`), with no date, weekday or clock time. `time_mode="absolute"` exists for debugging only. The scenario files
and evidence stores are saved in this frame; absolute first-event times stay in `manifest.csv` (ground truth, never shown).
Corruption works in the same frame (a blurred time is a 5-minute bucket, `~+5 min`; offsets are measured from the ORIGINAL
first event, so dropping that event's time does not shift the others), and `EvidenceStore` answers in it, so a requested
value is always consistent with what the agent saw. A store remembers its mode and refuses to be reopened in another.

## Synthetic twin scenarios (kept separate from the real sets)

Real CIC data can be solved with shortcuts (destination port alone: F1 ~0.87-0.89). The synthetic set contains cases where the
**traffic alone can never decide**: each case has a **twin** with identical events and a different context, and the truth
depends only on whether the context authorises the activity. Everything is generated by seeded code (no LLM).

- **Events** are real CIC windows (PortScan, Patator, DoS, Bot-like, SSH-Patator) never used in the real sets, with +-3% jitter on
  counts/bytes/durations that is identical in both twins. Windows must span at most 60 minutes.
- **Context** refers to hosts only by role keys (`src_host`, `dst_host`, `other_host_1`, `other_host_2`), never by IP, so IP
  anonymisation cannot break it. Record types: `device_roles` (with `device_role`, `role_description`), `approved_changes`,
  `scheduled_jobs`, `access_policy` (each entry: id, status, summary, `source_host`, `required_source_role`, `target_host`,
  `ports`, `window` in the relative frame) plus 2-3 irrelevant distractor keys per pair (identical in both twins, flagged in
  ground truth `irrelevant_context_keys`). The key order is shuffled per pair but identical within a pair.
- **Truth**: the benign twin is fully authorised. The alert twin breaks exactly ONE factor. `oracle_decision` (plain code,
  independent of the generator) must reproduce `expected_decision` for all 200 scenarios, and deleting the distractors must not
  change it.

| Template (benign twin / alert twin) | missing | other host | wrong window | wrong scope | role mismatch | Record type |
|---|---|---|---|---|---|---|
| authorized_scan / rogue_port_scan | x | x | x | x | - | approved_changes |
| scheduled_backup / credential_brute_force | x | x | x | - | x | scheduled_jobs |
| approved_load_test / http_flood | x | x | x | x | - | approved_changes |
| authorized_integration / c2_beaconing | x | x | - | x | x | approved_changes |
| config_polling_jump_host / role_violation_ssh | x | x | x | - | x | access_policy |

5 pairs per cell = 100 pairs = 200 scenarios. The alert twins often still contain "approved"/"authorized" (expired window,
wrong host, wrong scope), so a keyword rule cannot win. Template 5's benign twin is an **automated configuration-management tool
polling over SSH from the jump host** (see `DECISIONS.md` D17).

**Two reading contracts** (full text in `DECISIONS.md` C1): a visible `[]` is evidence of absence; a record type missing from the
context is unknown and can be requested.

### Split and the week-1 subset

- Split **by pair** (both twins always together), stratified by template, balanced across factors (+-1 pair): 6 dev
  pairs and 14 test pairs per template -> **60 dev / 140 test scenarios**. Prompts are tuned on dev only.
- **Week-1 final run: a subset of 30 test pairs (60 scenarios)**, drawn by seed (`"42:synth-week1"`), stratified by template
  (6 pairs each) and, inside a template, spread over its four factors (+-1), pairs kept intact. Flag `week1` in
  `manifest_synth.csv`; the subset is recorded in `configs/protocol_synth.json` (`outcome.week1_subset`). The **full 140-scenario
  test split is kept for later runs**; the week-1 subset is part of it, never of dev.

| factor (pairs in the week-1 subset) | missing | other host | wrong window | wrong scope | role mismatch |
|---|---|---|---|---|---|
| 30 pairs | 7 | 9 | 5 | 4 | 5 |

### The "withheld" condition

`withhold_decisive_context(scenario)` returns a variant whose decisive context key is **absent** from the visible view (never a
placeholder). The key stays retrievable through `EvidenceStore.request_context`. Correct behaviour: ABSTAIN, then request exactly
the key recorded in `decisive_context_keys` (`approved_changes` / `scheduled_jobs` / `access_policy`, or `device_roles` for the
role-mismatch factor). For the factors that depend on an event field the manifest also records `decisive_event_fields`
(`timestamp` for the window factor, `dst_port` for the scope factor).

### Files and reproduction

| File | Content |
|---|---|
| `configs/protocol_synth.json` | parameters + outcome (counts, week-1 subset, `manifest_sha256`, `scenarios_sha256`) |
| `data/processed/synth_raw.jsonl`, `synth_anon.jsonl` | the 200 scenarios (real IPs / aliases), relative time |
| `data/processed/evidence_store_synth_raw.sqlite`, `..._anon.sqlite` | stores with the FULL context |
| `data/processed/manifest_synth.csv` | ground truth, split, week1, decisive keys/fields; NEVER shown to agents |
| `data/processed/corruption/*.jsonl` | per-cell corruption records at 0/10/30/50% for the real headline and synthetic sets |

```
python scripts/preview_synthetic.py    # design table + 3 pairs as agent text (nothing saved)
python scripts/build_synthetic.py      # build + save (re-running reproduces both hashes)
python scripts/validate_synthetic.py   # 11 checks on the saved set + 6 random scenarios -> results/synth_samples.txt
python scripts/audit_synthetic.py      # shortcut audit on the synthetic set
python scripts/validate_corruption.py  # corruption validation on all sets
```
