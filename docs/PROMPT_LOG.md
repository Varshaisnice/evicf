# Prompt log

Every change to a prompt file changes its hash. Each change is logged here: date, what changed, why, and the dev metrics before and after
(**dev scenarios only; the test split is never used**). Prompt files: `src/evicf/agents/prompts/` (versioned `<agent>_vN.md`; the shared
reading contract is `_c1_contract.md`, part of every hash). Tuning is limited to 3 rounds on the same 10 dev cases (DECISIONS D26).

## Baseline: version 1 (hashes recorded at the first real run, 2026-10-30)

<!-- PROMPT_HASHES -->
| agent | file | sha256 |
|---|---|---|
| analyst | `analyst_v1.md` | `606ac49ae05a7ec99df03c38331e333c46a2dfb376e0d8a8451c9ea0a0b187d3` |
| counterfactual | `counterfactual_v1.md` | `b004e775849c5eab9ef8cb87fc6dbf55d4456cccddd3c23a86fe025fc83f6c27` |
| requester | `requester_v1.md` | `df885e91d2ecb88db8ce5203706b9896857ed5c36759ca2f7614ddcf6c22b339` |
| baseline_single | `baseline_single_v1.md` | `2234bf6a3835dcfc1a7d78880a00b43130c669acd54cc3926f264d52b4a6c38a` |
| baseline_conf | `baseline_conf_v1.md` | `4f187fe3a3b906a4d463388f766f5a46f2531732904f0fb1e6fa12053b137021` |

(hash = SHA-256 of the system text, including the shared contract `_c1_contract.md`, plus the user template; recorded 2026-10-30 before any tuning)
<!-- /PROMPT_HASHES -->

## Entries

### 2026-10-31 (planned before the run): v1 -> v2, context guide per case (DECISIONS D32)
- **What changes:** `_c1_contract.md` -> `_c1_contract_v2.md`, with a per-case `{{CONTEXT_GUIDE}}`; all five prompts `*_v1.md` -> `*_v2.md`. The shared C1 reading-contract
  wording is unchanged. The authorisation-rule bullet moved out of the shared contract into the synthetic-only guide (real prompts never mention it).
- **v2 hashes (final, recorded 2026-10-31 21:15 IST, before the first live v2 call):** analyst 9386ea9b6d1b, counterfactual 21aee9618163, requester 9264eb20b785,
  baseline_single 2773ba144b5f, baseline_conf 62eff608a02e (first 12 hex of the SHA-256; the hash covers the contract, not the per-case guide text).
- **Why:** v1 told the model that every case has device_roles / approved_changes / scheduled_jobs / access_policy; real traffic has none, so it abstained and asked
  for records that do not exist (EviCF 0/3 and single-prompt 0/3 on the real dev cases).
- **Dev metrics before (flash-lite, prompt v1, 5 known dev cases, gate v1 + legacy Verifier as in the bake-off):** EviCF 0/5 correct, single-prompt 1/5.
- **Dev metrics after (live, flash-lite, prompt v2 + Verifier D30 + gate v2, same 5 dev cases, 2026-10-31 21:20 IST, 24 live calls, 0 failures):** EviCF 2/5 correct
  (both synthetic withheld cases right; all 3 real cases ABSTAIN, the Analyst itself abstained citing "payload_analysis", which is not an event field);
  single-prompt 3/5; confidence baseline 2/5. Small n: this is a first look, not a result.

### 2026-10-31 (logged BEFORE the rerun): Analyst v2 -> v3, rule for when to abstain (tuning round 1, one change)
- **What changes:** only `analyst_v3.md` (copy of v2 plus one paragraph "When to abstain"): ABSTAIN only if a specific gap that would change the verdict can be named (a missing,
  blurred or conflicting cell of a shown event, or a record type not provided); "I cannot be sure / payload inspection would help / it could be either" are not gaps;
  otherwise choose ALERT or BENIGN from the visible events. Nothing else changes (other four prompts, contract, Verifier, gate stay as they were). `promptlib` change: the shared
  contract file is the newest `_c1_contract_vN.md` not newer than the prompt (so analyst_v3 still uses contract v2; no wording of the contract changed).
- **Why:** on 18 dev cases (10 real, 8 synthetic withheld, corruption 0) EviCF abstained on 6/10 real cases (4/5 benign, 2/5 attacks), the Analyst itself citing gaps that are not event fields
  (for example "payload_analysis").
- **New hash:** analyst b72c4aaf65ba (was 9386ea9b6d1b). Other four unchanged.
- **Dev metrics before (v2 + D30 + gate v2, 18 cases, corruption 0):** see the table in the next entry once the rerun is done (saved in results/dev_runs/round_1_before_snapshot).
- **Dev metrics before -> after (EviCF, 18 dev cases, corruption 0, live flash-lite, 50 extra live calls, 0 failures; n = 10 real, 8 synthetic withheld):**
  accuracy all 0.44 -> 0.78 (real 0.20 -> 0.70, synthetic 0.75 -> 0.88); abstain rate 0.39 -> 0.00 (real 0.60 -> 0.00); attack recall 5/9 -> 8/9 (real 2/5 -> 4/5);
  false-BENIGN on attacks 1/9 -> 1/9 (unchanged); false-ALERT on benign 2/9 -> 3/9 (real benign 1/5 -> 2/5); unsupported claims 0/152 -> 0/198; request recall 0.875 -> 0.875 (n=8).
  Over-abstention is gone (EviCF now never abstains at corruption 0, including on the 8 synthetic withheld cases where it ended in a verdict after requesting the record).
  Baselines (unchanged): single-prompt accuracy 0.22, recall 0/9, false-BENIGN 5/9; confidence baseline accuracy 0.50, recall 2/9, false-BENIGN 6/9. Tiny n: a first look only.
- **CAUTION (optimistic numbers):** the same 18 dev cases that exposed the over-abstention were used to design and check analyst_v3, so the "after" numbers are optimistic (tuned on what they are measured on). The held-out test split is the real measure. v3 is frozen for now: no further prompt or rule change without the user's approval.

### 2026-11-02 (logged BEFORE the rerun): Analyst v3 -> v4, anonymised IP addresses are not a reason to abstain (tuning round 2, the last one, EviCF only)
- **What changes:** only `analyst_v4.md` (copy of v3 plus ONE paragraph "About IP addresses"): the IP addresses in the view are anonymised aliases, carry no information about
  whether the traffic is malicious, so a missing or blurred IP is never by itself a reason to abstain; abstain only for a missing, blurred or conflicting field that could change
  the verdict. The other four prompts, the contract, the Verifier and the gate (v2) are unchanged.
- **Hashes:** analyst v3 b72c4aaf65ba -> v4 638e069e3866 (counterfactual 21aee9618163, requester 9264eb20b785, baseline_single 2773ba144b5f, baseline_conf 62eff608a02e unchanged).
- **Why:** at corruption 0.3 EviCF (v3) abstained on 8 of 10 real dev cases, and in 7 of those 8 it asked for src_ip and/or dst_ip (see the request lists in the 0.3 report). The data protocol
  anonymises IPs (shortcut audit: source-IP rule at the floor), so those requests cannot help.
- **Automatic decision rule (fixed before running; no further tuning round whatever the result):** KEEP v4 only if ALL four hold, measured on the same dev cases, EviCF only:
  (1) real-set abstain rate at corruption 0.3 drops; (2) attack recall at 0.3 does not drop; (3) synthetic accuracy at 0.3 does not drop; (4) corruption-0 accuracy does not drop.
  Otherwise REVERT to v3 (CURRENT back to analyst_v3). Baselines are unchanged and are reused from the cache/saved results.
- **Before (v3, 18 dev cases: 10 real + 8 synthetic withheld; saved in results/dev_runs/round_2_v3_snapshot and round_3_v3_snapshot):** see the table in the result entry below.
- **CAUTION (dev numbers are optimistic):** the dev cases were used to tune v3 and now v4; the test split is the only real measure.
- **RESULT, 2026-11-02 (EviCF only, same 18 dev cases per level: 10 real + 8 synthetic withheld; 135 live calls, 0 failures; v3 files kept in results/dev_runs/round_2_v3_snapshot and round_3_v3_snapshot, v4 in round_4):**

| measure (EviCF) | v3 (before) | v4 (after) | rule says |
|---|---|---|---|
| 0.3: real-set abstain rate | 0.80 | 0.50 | improved (condition 1 holds) |
| 0.3: attack recall, all (real / synthetic) | 4/9 (0/5, 4/4) | 5/9 (1/5, 4/4) | not lower (condition 2 holds) |
| 0.3: synthetic accuracy | 1.00 (8/8) | 1.00 (8/8) | not lower (condition 3 holds) |
| **0: accuracy, all 18 (real / synthetic)** | **0.78** (0.70 / 0.88) | **0.44** (0.20 / 0.75) | **LOWER: condition 4 FAILS** |
| 0: attack recall (all) / false BENIGN | 8/9 / 1/9 | 5/9 / 3/9 | worse (not part of the rule) |
| 0: real abstain rate | 0.00 | 0.30 | worse |
| 0.3: accuracy all / false BENIGN / false ALERT | 0.50 / 0/9 / 1/9 | 0.61 / 1/9 / 1/9 | |
| 0.3: unsupported claims | 0/118 | 4/119 | worse (4 claims, all in real cases) |
| 0.3: request recall (synthetic, 8 cases needing a request) | 0.900 (9/10 items) | 0.800 (8/10 items) | precision 1.000 both |

- **DECISION (automatic): REVERT to analyst_v3.** `CURRENT["analyst"]` is analyst_v3 again (hash b72c4aaf65ba). `analyst_v4.md` stays in the folder for the record and is not used.
  No further tuning round, whatever the result. Request recall figures above are recomputed from the saved results; the earlier "0.875 of 6" was 7 of 8 needed items over only
  6 of the 8 synthetic cases (the 2 others had not been run yet) and said nothing about real cases (the ground truth defines no needed item for them); the corrected figure for v3 is 9 of 10 items (0.900).
- **Honest reading:** v4 traded corruption-0 accuracy (and attack recall at 0) for fewer abstentions at 0.3. The dev set is tiny (n=18, 9 attacks), results at temperature 0 can still differ between prompts for reasons unrelated to the paragraph, so this is a measured result for these cases, not a general statement about the paragraph.
- **CAUTION (dev numbers are optimistic):** these dev cases were used to tune v3 and to test v4; dev numbers never count as final.

### 2026-10-31 (code, not a prompt): Verifier D30 and Gate v2 D31
- Measured one at a time on the same 5 dev cases with prompt v1, replayed from the cache (zero live calls): EviCF correct before 0/5; after the Verifier fix 0/5;
  after the Verifier fix and gate v2 2/5 (single-prompt 1/5 throughout). See DECISIONS D30 and D31 for the old and new rule.


### 2026-11-03: FROZEN prompts of the final run (nothing changed after the freeze)
- The final run (2,220 jobs, finished 2026-11-03) used exactly the hashes in `configs/frozen_week1.json`, checked by `scripts/run_final.py` before every start and again per result file by `scripts/audit_final.py`
  (0 invalid files): analyst_v3 b72c4aaf65ba, counterfactual_v2 21aee9618163, requester_v2 9264eb20b785, baseline_single_v2 2773ba144b5f, baseline_conf_v2 62eff608a02e; gate v2, confidence threshold 0.7.
  analyst_v4 (tried and reverted, see above) was not used. No prompt, rule or threshold changed between the freeze and the end of the run; the resume of 2026-11-03 changed only billing and run-control settings (DECISIONS D38).
