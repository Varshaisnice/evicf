# Data report (Part 2)

Numbers here come from `results/data_audit.json`, `configs/protocol.json` (outcome block), `data/processed/manifest.csv`
and `results/shortcut_audit.json`. The rules are in [`DATA_PROTOCOL.md`](DATA_PROTOCOL.md).

## 1. Dataset and citation

**CIC-IDS2017**, the original UNB labelled flows *with* IP addresses and timestamps (`TrafficLabelling` / `GeneratedLabelledFlows`, 8 CSV files, 3-7 July 2017; Monday has no attacks).

> I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," *Proc. 4th International Conference on Information Systems Security and Privacy (ICISSP)*, 2018.

**TO VERIFY by the author:** check the exact reference (pages, DOI) on the UNB CIC dataset page before submitting. Two papers that discuss errors in this dataset are listed in the Limitations section; they are also **to be verified**.

## 2. What the files contain and how each quirk was handled

2,830,743 flows kept from 3,119,345 raw lines (288,602 were blank lines, see below).

| Quirk (found in) | Handling |
|---|---|
| Dates are day/month/year, not zero-padded (`4/7/2017`) - all 8 files | Per row, both readings (day/month and month/day) are built and the one inside 3-7 July 2017 is kept. Every row of every file resolved day-first; 0 parse failures. |
| 12-hour clock with no AM/PM - all files | Raw hours are 1-5 and 8-12 only (never 0, 6, 7), so an hour below 8 is treated as PM (+12). After correction every file lies in 08:00-17:59 on its own day. Verified per file (`pm_inferred_rows`: 0 for the two morning files, every row for the three afternoon-only files). |
| Tuesday (and other files) have minute resolution only (`8:54`) | Seconds set to 0; stable sort keeps original file order inside a minute. Order *within* a minute is therefore not meaningful. |
| Files are not time-sorted | All flows are sorted by corrected time. |
| `Thursday-Morning-WebAttacks`: last 288,602 lines are blank (commas only) | Counted as `blank_rows`, dropped, reported separately from real parse failures. |
| Thursday labels contain a garbled dash (`Web Attack \x96 XSS`) | Non-ASCII characters become `-`; all 15 label names are mapped to one canonical spelling. Result: `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - SQL Injection`. |
| 115 negative flow durations, 292 exact duplicate rows, 1,555 flows with protocol 0 | Reported, **left unchanged**. |

Per file (rows kept / negative durations / duplicates / protocol 0):
Friday-Afternoon-DDos 225,745 / 2 / 2 / 54; Friday-Afternoon-PortScan 286,467 / 36 / 3 / 101; Friday-Morning 191,033 / 9 / 3 / 152;
Monday 529,918 / 15 / 61 / 317; Thursday-Afternoon-Infilteration 288,602 / 4 / 143 / 285; Thursday-Morning-WebAttacks 170,366 / 11 / 3 / 0;
Tuesday 445,909 / 17 / 56 / 316; Wednesday 692,703 / 21 / 21 / 330.

## 3. Per-family audit (8-flow windows)

All windows: 347,462 (277,191 benign, 70,271 malicious of which 788 mixed).
"Single source / victim" = at least 90% from one source IP / to one victim IP.

| Family | Attack flows | Windows | Mixed | Source | Victim |
|---|---|---|---|---|---|
| DoS Hulk | 231,073 | 28,890 | 12 | 172.16.0.1 (100%) | 192.168.10.50:80 |
| PortScan | 158,930 | 19,867 | 2 | 172.16.0.1 | 192.168.10.50, many ports |
| DDoS | 128,027 | 16,005 | 3 | 172.16.0.1 (99.99%) | 192.168.10.50:80 |
| DoS GoldenEye | 10,293 | 1,295 | 26 | 172.16.0.1 | 192.168.10.50:80 |
| FTP-Patator | 7,938 | 992 | 1 | 172.16.0.1 | 192.168.10.50:21 |
| SSH-Patator | 5,897 | 743 | 9 | 172.16.0.1 | 192.168.10.50:22 |
| DoS slowloris | 5,796 | 736 | 26 | 172.16.0.1 | 192.168.10.50:80 |
| Bot | 1,966 | 729 | **639** | 192.168.10.x (many) | 205.174.165.73:8080 (64%) |
| DoS Slowhttptest | 5,499 | 705 | 33 | 172.16.0.1 | 192.168.10.50:80 |
| Web Attack - Brute Force | 1,507 | 188 | 0 | 172.16.0.1 | 192.168.10.50:80 |
| Web Attack - XSS | 652 | 82 | 0 | 172.16.0.1 | 192.168.10.50:80 |
| Infiltration | 36 | 34 | **34** | 192.168.10.8 | 205.174.165.73:444 |
| Web Attack - SQL Injection | 21 | **3** | 1 | 172.16.0.1 | 192.168.10.50:80 |
| Heartbleed | 11 | **2** | 2 | 172.16.0.1 | 192.168.10.51:444 |

12 of 14 families come 100% from `172.16.0.1` to one victim. Only Bot has many sources; Infiltration is one internal host to one external IP.
Windows from the whole week are built per source IP, so some windows used to span days; the span rule (below) handles that.

## 4. Protocol outcome

Span rule removed 16,412 benign and 5 malicious windows. Benign draw: 2,547 distinct hosts and room for 5,178 windows under the cap of 3, so 200 was easily reachable; the 200 chosen come from **146 distinct hosts**, max 3 each, the busiest host holds 1.5% of them. The attacker-IP pool had 395 pure benign windows (50 drawn).

**Final scenario counts (577 scenarios).** Headline set = 500 (250 benign + 250 malicious, pure windows only).

Malicious, per family (headline):

| Family | dev | test | total |
|---|---|---|---|
| Bot | 7 | 16 | 23 |
| DDoS | 7 | 16 | 23 |
| DoS GoldenEye | 7 | 16 | 23 |
| DoS Hulk | 7 | 16 | 23 |
| DoS Slowhttptest | 7 | 16 | 23 |
| DoS slowloris | 7 | 16 | 23 |
| FTP-Patator | 7 | 15 | 22 |
| PortScan | 7 | 16 | 23 |
| SSH-Patator | 7 | 15 | 22 |
| Web Attack - Brute Force | 7 | 15 | 22 |
| Web Attack - XSS | 7 | 16 | 23 |
| **Total malicious** | **77** | **173** | **250** |

Benign (headline): random draw under the cap 60 dev / 140 test; attacker-IP stratum 15 dev / 35 test. **Total benign 75 dev / 175 test = 250.**
Headline dev = 152 scenarios, test = 348.

**Case-study families (not in per-family headline tables):** Infiltration (0 pure windows, all 34 mixed), Heartbleed (0 pure, 1 mixed within the span rule), Web Attack - SQL Injection (2 pure, 1 mixed). The families whose pure windows are few but still above the threshold: Bot has only 90 pure windows (638 mixed).

**Ambiguous set (77 scenarios, all malicious, reported separately):** Bot 10, DoS GoldenEye 10, DoS Hulk 10, DoS Slowhttptest 10, DoS slowloris 10, Infiltration 10, SSH-Patator 9, DDoS 3, Web SQL Injection 3 (1 mixed + 2 rare-family pure), PortScan 1, Heartbleed 1.

Main malicious windows containing more than one attack label: 0. Calendar spread of the headline set: benign Mon 72, Tue 41, Wed 61, Thu 47, Fri 29; malicious Tue 44, Wed 92, Thu 45, Fri 69.

Reproducibility: re-running `scripts/build_dataset.py` gives the identical `manifest_sha256` (`9dcb818d...`). The anonymised files contain 0 IP addresses.

## 5. Shortcut audit (trivial non-AI rules)

Rules are fitted on **dev** and scored on **test**. P = precision, R = recall, F1, FPR = false-positive rate; "malicious" is the positive class. The floor row ("always malicious") shows what doing nothing scores. The two IP rules in mode "any-malicious" are exactly the literal rule requested; "mostly-malicious" is a stronger variant (a value counts only if it appears in more malicious than benign dev scenarios). Rule (d) is a (dst IP, dst port) pair. Extra rule (g) uses the calendar date.

**With the attacker-IP benign stratum (headline condition)**

| rule | raw P | raw R | raw F1 | raw FPR | anon P | anon R | anon F1 | anon FPR |
|---|---|---|---|---|---|---|---|---|
| always malicious (floor) | 0.497 | 1.0 | 0.664 | 1.0 | 0.497 | 1.0 | 0.664 | 1.0 |
| a. src IP, any-malicious | 0.832 | 1.0 | 0.908 | 0.2 | 0.497 | 1.0 | 0.664 | 1.0 |
| a. src IP, mostly-malicious | 0.832 | 1.0 | 0.908 | 0.2 | 0.497 | 1.0 | 0.664 | 1.0 |
| b. dst IP, any-malicious | 0.709 | 1.0 | 0.83 | 0.406 | 0.497 | 1.0 | 0.664 | 1.0 |
| b. dst IP, mostly-malicious | 0.987 | 0.908 | 0.946 | 0.011 | 0.497 | 1.0 | 0.664 | 1.0 |
| c. dst port, any-malicious | 0.882 | 0.861 | 0.871 | 0.114 | 0.882 | 0.861 | 0.871 | 0.114 |
| c. dst port, mostly-malicious | 0.881 | 0.855 | 0.868 | 0.114 | 0.881 | 0.855 | 0.868 | 0.114 |
| d. (dst IP, dst port) pair, mostly | 0.98 | 0.861 | 0.917 | 0.017 | 0.925 | 0.855 | 0.889 | 0.069 |
| e. window time span (<= 0 min) | 0.682 | 0.867 | 0.763 | 0.4 | 0.682 | 0.867 | 0.763 | 0.4 |
| f. mean packets per flow (>= 3.5) | 0.78 | 0.74 | 0.76 | 0.206 | 0.78 | 0.74 | 0.76 | 0.206 |
| f. mean bytes per flow (<= 29085) | 0.5 | 0.994 | 0.665 | 0.983 | 0.5 | 0.994 | 0.665 | 0.983 |
| g. calendar date, mostly (extra) | 0.579 | 0.827 | 0.681 | 0.594 | 0.579 | 0.827 | 0.681 | 0.594 |

**Without the attacker-IP stratum**

| rule | raw P | raw R | raw F1 | raw FPR | anon P | anon R | anon F1 | anon FPR |
|---|---|---|---|---|---|---|---|---|
| always malicious (floor) | 0.553 | 1.0 | 0.712 | 1.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| a. src IP, any-malicious | 1.0 | 1.0 | 1.0 | 0.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| a. src IP, mostly-malicious | 1.0 | 1.0 | 1.0 | 0.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| b. dst IP, any-malicious | 0.718 | 1.0 | 0.836 | 0.486 | 0.553 | 1.0 | 0.712 | 1.0 |
| b. dst IP, mostly-malicious | 1.0 | 0.908 | 0.952 | 0.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| c. dst port, any-malicious | 0.925 | 0.861 | 0.892 | 0.086 | 0.925 | 0.861 | 0.892 | 0.086 |
| c. dst port, mostly-malicious | 0.925 | 0.861 | 0.892 | 0.086 | 0.925 | 0.861 | 0.892 | 0.086 |
| d. (dst IP, dst port) pair, mostly | 0.987 | 0.861 | 0.92 | 0.014 | 0.968 | 0.861 | 0.911 | 0.036 |
| e. window time span | 0.789 | 0.867 | 0.826 | 0.286 | 0.789 | 0.867 | 0.826 | 0.286 |
| f. mean packets per flow | 0.785 | 0.74 | 0.762 | 0.25 | 0.785 | 0.74 | 0.762 | 0.25 |
| f. mean bytes per flow | 0.557 | 0.994 | 0.714 | 0.979 | 0.557 | 0.994 | 0.714 | 0.979 |
| g. calendar date, mostly (extra) | 0.675 | 0.827 | 0.743 | 0.493 | 0.675 | 0.827 | 0.743 | 0.493 |

(The "without" condition re-fits every rule on dev without the stratum; the test set there has 140 + 173 = 313 scenarios.)

**How to read this**

- The source-IP rule is perfect on raw data without the stratum (F1 1.0) and drops to the floor once IPs are anonymised. With the stratum it falls to F1 0.908 on raw data (FPR 0.2: the 35 test-set benign windows from the attacker's address). This is the expected behaviour and shows why both conditions must be reported.
- **Anonymisation does not make the task hard.** After it, simple rules still reach F1 0.87-0.89 (dst port; dst-IP-alias + port pair). Any LLM result has to be compared with these numbers, not with 0.5. Rule (d) on anonymised data is mostly the port rule: the alias of the destination is almost always `host-B`.
- Timing (all 8 flows within the same minute), packet counts and even the calendar date carry real signal (F1 0.68-0.83). Malicious windows are bursts; Monday has no attacks, so a benign window from Monday is trivially "not an attack day". These are legitimate flow signals, but the date is an artefact of the capture schedule. **Update (Part 3): agents now see relative time only (`+00:03:20`, no date or clock time), and the tables above are the Part-2 numbers with absolute time.** Re-running the audit in the relative frame (section 9.1) puts the date rule exactly on the floor; every other rule is unchanged.
- Mean bytes per flow is not useful (about the floor).
- Recall on the ambiguous set (malicious only) is reported in `results/shortcut_audit.json`; e.g. the raw source-IP rule catches only 72.7% of the ambiguous windows (Bot and Infiltration do not come from `172.16.0.1`) and the port rule 83.1%.

## 6. Limitations

1. **One victim, one attacker address.** 12 of 14 families go from `172.16.0.1` to `192.168.10.50`. Real attackers are not one IP; this is how the testbed was built (and `172.16.0.1` is a NAT/firewall address). "Which IP" is an artefact. Held-out-family experiments are weakened because families differ in tool and port, but not in who attacks whom.
2. **NAT effects.** Source/destination addresses are translated by the testbed firewall, so addresses are not independent identities.
3. **Brute-force- and DoS-heavy.** Of the 11 headline families, 4 are DoS variants plus DDoS, 2 are Patator brute force, 1 web brute force, 1 port scan; only Bot and XSS are of a different character. High detection accuracy on such traffic is expected from simple features.
4. **Flow-extraction and labelling issues in this dataset.** Published work reports errors in CIC-IDS2017 (flow construction and labelling problems, e.g. Engelen et al., IEEE S&P Workshops 2021; Lanvin et al., CRiSIS 2022). **Both references are from my memory and must be verified.** We use flow labels as given; "pure" means every flow carries the same label, so a labelling error can make a window wrongly pure. Also: Source IP can be the server in a reply flow, so a window grouped by source IP may contain reply-direction flows.
5. **Time information is weak.** Several files have minute resolution only, and AM/PM is inferred (hours 1-7 as PM); order inside a minute is arbitrary.
6. **Mixed windows are excluded from headline metrics.** This removes most Bot (638 of 728 windows) and all Infiltration, so the headline set under-represents stealthy, low-and-slow behaviour. They are kept in the separate ambiguous set.
7. **Balanced sampling.** The headline set is 50% malicious by design. In the full data 19.7% of flows (557,646 of 2,830,743) and 20.2% of windows are attacks, and real networks are much lower than that. **Correction: an early "about 1.5% natural attack rate" was true only for the Monday + Tuesday windows (1,735 malicious of 117,903 windows = 1.5%); it must not be used for the full dataset, where attack flows are 19.7%.** Say "real traffic is overwhelmingly benign" without a number unless a source is verified. Precision and FPR measured at 50% malicious will not carry over to a low-prevalence setting; recall and abstention behaviour transfer better.
8. **Hosts shared across dev and test.** The benign cap limits repeats to 3 per host, but the same host can appear in both splits. Adjacent windows of one flood (e.g. DoS Hulk) are statistically similar.
9. **Small per-family test sets** (15-16 scenarios each): per-family numbers have wide uncertainty and must be reported with intervals.
10. **Anonymisation removes internal/external information**, which is a legitimate security signal; that is why it is optional and every result is reported on both sets.
11. **Selection rules were set after looking at the audit** (the span rule, the benign cap and the attacker-IP stratum were chosen because of what the audit showed). They were fixed before any LLM run, but this is a design choice we state openly, not a blind protocol.

## 7. Reproduce (real data)

```
python -m pytest -q                      # all tests (138 after Part 3)
python scripts/data_audit.py             # Step 1-2 report -> results/data_audit.json
python scripts/build_dataset.py          # Step 3-5: sets, stores, manifest, shortcut audit
```


---

# Part 3: relative time and synthetic twin scenarios

Real and synthetic results are **always reported separately**. The protocol is in `DATA_PROTOCOL.md`, the decisions in
`DECISIONS.md`.

## 8. The synthetic set

### 8.1 What it is and why

CIC-IDS2017 can be solved with shortcuts (destination port alone: F1 ~0.87-0.89 on anonymised data). We therefore built **200 twin
scenarios (100 pairs)** where an innocent event *looks like* an attack and the truth depends only on **context**: who is authorised,
for what, where and when. Each pair has identical events and different contexts, so the traffic itself can never decide.
Events are real CIC windows (never used in the real sets); contexts are generated by seeded code (no LLM, so no circularity and no
cost) and refer to hosts only by role keys, so IP anonymisation cannot break them.

### 8.2 Counts

Pairs per template: 20 (5 per factor). Scenarios: 200 = 60 dev + 140 test (split by pair, stratified by template).

| Template | scenarios | dev | test | week-1 subset (scenarios) | real windows available* | events per scenario |
|---|---|---|---|---|---|---|
| authorized_scan / rogue_port_scan | 40 | 12 | 28 | 12 | 19,842 | 8 |
| scheduled_backup / credential_brute_force | 40 | 12 | 28 | 12 | 1,680 | 8 |
| approved_load_test / http_flood | 40 | 12 | 28 | 12 | 31,437 | 8 |
| authorized_integration / c2_beaconing | 40 | 12 | 28 | 12 | **31** | 6-8 |
| config_polling_jump_host / role_violation_ssh | 40 | 12 | 28 | 12 | 711 | 8 |
| **total** | **200** | **60** | **140** | **60** | | |

\*unused windows within the 60-minute span rule of the matching kind. Template 4 uses 20 of its 31.

Alert twins per factor (and per split): missing 25 (7 dev / 18 test), other host 25 (6 / 19), wrong window 20 (7 / 13), wrong scope 15
(6 / 9), role mismatch 15 (4 / 11). The **week-1 subset** (30 test pairs = 60 scenarios, 6 pairs per template) has missing 7, other
host 9, wrong window 5, wrong scope 4, role mismatch 5 pairs.

### 8.3 Reading contract: empty list vs missing key

A visible `[]` is **evidence of absence**; a record type that is missing from the context is **unknown and can be requested**.
The "withheld" condition removes the decisive key (never a placeholder). Full text and the required wording for future agent
prompts: `DECISIONS.md`, contract C1.

### 8.4 Validation (Step 5; `scripts/validate_synthetic.py`, saved files, both conditions and both stores)

| Check | Result |
|---|---|
| each pair = one BENIGN + one ALERT twin, same template/factor/split | pass (100/100) |
| identical events apart from event ids | pass (100/100) |
| exactly one top-level context key differs, equal to the declared decisive key; same key order | pass |
| independent oracle reproduces `expected_decision` (raw and anonymised) | pass (0 of 200 disagreements) |
| distractors never decisive; deleting them does not change the verdict | pass |
| no hidden field or value in any view (raw, anon, withheld, anon+withheld) | pass |
| no IP address in any context, any anonymised view or the anonymised store | pass |
| every decisive key exists, is hidden when withheld, and `request_context` returns it (both stores) | pass |
| empty list visible vs withheld key absent | pass |
| store answers equal the agent's view | pass |
| deterministic rebuild: `manifest_sha256` 2a097c7b..., `scenarios_sha256` 5bd7ec86... identical on every rebuild | pass |

The unit tests also **break each property on purpose** (changed event, extra context key, flipped verdict, leaked template name, IP in
context, bad decisive key, distractor that is decisive, twins in different splits) to prove every check can fail. Six random
scenarios (fixed seed, mixed conditions) are in `results/synth_samples.txt`.

### 8.5 Shortcut audit on the synthetic set (Step 6)

Chance on a 50/50 set is **accuracy 0.5**. F1 of the malicious class is misleading here: "flag everything" already scores 0.667.
Rules are fitted on real dev **and** on synthetic dev; scoring is on synthetic test (140). Full tables (raw and anon, test and
week-1): `results/shortcut_audit_synthetic.md`.

| Rule family | Result (accuracy, test / week-1) | Reading |
|---|---|---|
| all 12 event-only rules (IPs, ports, time span, packets, bytes, date), both fits, both conditions | **exactly 0.500 / 0.500** | Twins share events, so such a rule predicts the same for both twins and is right for exactly one of them. |
| keyword "approved/authorized" present -> benign | 0.543 / 0.533 | near chance, by design (the word is in 74% of benign and 66% of alert twins) |
| context text length (cut fitted on dev) | 0.471 / 0.483 | at or below chance (it flags almost everything) |
| j1 lookup: any authorisation entry | 0.629 / 0.617 (precision 1.0, recall 0.26) | catches only "missing" |
| j2 + entry names `src_host` and `dst_host` | **0.764 / 0.767** (F1 0.692) | catches "missing" and "other host" |
| j3 + required role matches | **0.843 / 0.850** (F1 0.814) | + "role mismatch" |
| j4 + every port in scope | **0.907 / 0.917** (F1 0.898) | + "wrong scope" |
| j5 + time window = the verifier | 1.000 / 1.000 | by construction: the cases are solvable from the context |

**Rules above ~0.6 F1, as requested.** Every event-only rule that shows F1 0.58-0.67 is the "flag everything" floor (accuracy 0.5),
not signal. The only rules that really beat chance are the context-reading ladder j2-j4. They are not event shortcuts (each rung
needs the context), but they show how much of the benchmark a **shallow, lexical reader** solves: j2 alone reaches accuracy 0.76
just by noticing that the entry names `other_host_1` instead of `dst_host`, or is an empty list. If this is judged too easy, three
ways to harden the templates (**not done; recorded as future work in DECISIONS D15**):
1. Refer to hosts inside authorisations by a **description** (for example "the file server in building 2") instead of the same key
   used in the legend, so a string comparison no longer works and the agent must resolve the host through `device_roles`.
2. Give `other_host_1` the **same role as `dst_host`** in the "other host" factor, so role text cannot tell them apart; only the
   host keys do.
3. Mix, in the "missing" factor, a **non-empty** record list whose entries concern unrelated changes, so "empty list" is not a
   one-line detector.
Whatever is decided, LLM results should be read **per factor** and against j2-j4, not only against 0.5.

## 9. Relative time and corruption

### 9.1 Calendar-date shortcut removed (Step 1)

Real headline set, test split, raw condition (F1 / accuracy):

| Rule | Before (absolute time) | After (relative time) | Floor |
|---|---|---|---|
| calendar date, with attacker stratum | 0.681 / 0.615 | 0.664 / 0.497 | 0.664 / 0.497 |
| calendar date, without attacker stratum | 0.743 / 0.684 | 0.712 / 0.553 | 0.712 / 0.553 |

Every other rule is unchanged (the time-span rule keeps F1 0.763 on purpose: offsets preserve the span). The sampling is unchanged
(`manifest_sha256` of the real set identical).

### 9.2 Corruption validation (Step 7; `scripts/validate_corruption.py`)

Cells = populated (event, field) cells. A level is a fraction of cells, rounded per scenario (so the real "10%" is 10.2%).
Corruption is deterministic, **nested** (everything hit at a lower level is hit identically at the higher ones; checked, no
violations), leaves the context untouched, and its per-cell records are saved in `data/processed/corruption/` (scenario, event,
field, mode, original value as the store would return it, what the agent sees). Record `original` values equal the store's answers
(about 400 sampled per set, all equal); the anonymised copy corrupts exactly the same cells.

| Set | Level | cells | corrupted | drop | blur | conflict |
|---|---|---|---|---|---|---|
| real headline (500 scenarios) | 0% | 44,000 | 0 | 0 | 0 | 0 |
| | 10% | 44,000 | 4,500 (10.2%) | 2,994 | 1,066 | 440 |
| | 30% | 44,000 | 13,000 (29.5%) | 8,613 | 3,094 | 1,293 |
| | 50% | 44,000 | 22,000 (50.0%) | 14,592 | 5,243 | 2,165 |
| synthetic (200 scenarios) | 0% | 16,962 | 0 | 0 | 0 | 0 |
| | 10% | 16,962 | 1,742 (10.3%) | 1,146 | 418 | 178 |
| | 30% | 16,962 | 5,026 (29.6%) | 3,306 | 1,225 | 495 |
| | 50% | 16,962 | 8,476 (50.0%) | 5,565 | 2,087 | 824 |

On the synthetic set, of the 70 scenarios whose verdict depends on an event field (window factor: `timestamp`; scope factor:
`dst_port`), a cell of that field is corrupted in 43 at 10%, 69 at 30% and 70 at 50% (any of the eight events counts; a stricter
"verdict becomes undeterminable" measure can be computed later from the records).

**Context withholding** (all 200 synthetic scenarios): the decisive key is hidden in the withheld view (200/200); the catalogue
`record_types_available` stays visible (200/200); the key stays hidden after 30% event corruption (200/200); `request_context`
returns it and logs the request (200/200); other context keys are unchanged (200/200).

## 10. Limitations of the synthetic set

1. **Templated and written by us.** It tests reasoning on **designed** cases, not real-world coverage. The vocabulary is small (3
   wordings per template, a handful of roles), and an LLM may recognise the pattern. Results must be presented as "performance on
   designed twin cases" and never as detection performance on real networks.
2. **Events are real, interpretation is not.** The events come from real *attack-labelled* flows (PortScan, Patator, DoS, Bot,
   SSH-Patator); the benign twin reinterprets the same traffic as authorised. The twins are indistinguishable by traffic **by design**,
   which is also why a good score cannot come from the events.
3. **Template 5 and the scarcity of real benign SSH.** CIC-IDS2017 has almost no pure benign SSH windows (only 1 unused window with
   all 8 flows on port 22), so the events are real SSH-Patator windows (bursts of short connections). The benign twin is therefore
   written as an automated configuration-management tool polling over SSH from the jump host (`DECISIONS.md` D17), which matches that
   wire pattern; it is not a record of real administrator behaviour.
4. **Template 4 is thin and edited.** Only 31 usable Bot-like windows exist (20 used). Flows to hosts other than the main destination
   were removed to keep the truth unambiguous, so 34 of 40 template-4 scenarios have 6-8 events instead of 8. The windows come from
   very few hosts.
5. **Partly detectable by lexical reading.** A plain check for an empty list or a different host key solves two of the five factors
   (section 8.5). Factors are not equally hard and not equally frequent (missing 25, other host 25, window 20, scope 15, role 15).
6. **One benign reading per context.** Truth is defined by the oracle in `synth.py` (all of: actor, target, role, ports, window).
   A human analyst might treat an out-of-window but plausible job differently; the benchmark deliberately has one defined answer.
7. **Distractors are generic.** They are identical in both twins and cannot change the verdict by construction; they test robustness
   to irrelevant text, not robustness to adversarial text.
8. **Event cells are corrupted, context is not.** Corruption only degrades events; the withheld condition is the only degradation of
   context. Real logs can have both, and conflicting context is not modelled.
9. **Small test set.** 140 test scenarios (70 pairs); the week-1 run uses 60 (30 pairs), so per-factor and per-template numbers
   (as few as 4 pairs for the scope factor) need intervals and should be read as indications.
10. **Relative time removes information.** Time of day can no longer be used even when it is legitimately informative (for example a
    backup at night); windows are expressed relative to the first event instead.

## 11. Reproduce (Part 3)

```
python -m pytest -q                       # 138 tests
python scripts/build_dataset.py           # real sets in the relative frame + before/after date audit
python scripts/build_synthetic.py         # synthetic set (hashes must repeat)
python scripts/validate_synthetic.py      # 11 checks + 6 random scenarios (results/synth_samples.txt)
python scripts/audit_synthetic.py         # shortcut audit on the synthetic set
python scripts/validate_corruption.py     # corruption validation on all sets
```
