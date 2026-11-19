# EviCF: Evidence-Sufficiency Reasoning for Explainable Network Anomaly Detection Under Incomplete Logs

**Read this first.** It explains what the project is and why, in plain words. Status words used in all docs: **BUILT** (code exists
and is tested), **IN PROGRESS**, **PLANNED**. Terms in *italics* are explained in the glossary at the end.

## 1. The problem in one picture

Imagine a doctor reading a patient chart where the key lab result is missing or smudged. A careless doctor guesses and sounds
sure. A careful doctor says: *"I cannot decide yet. The missing result decides between two diagnoses, so please send me that one
test."*

Network security analysts have the same problem. A *flow* log says "computer A talked to computer B on port 22 eight times in a
second". That could be an attacker guessing passwords (a *brute force*), or a backup job doing its nightly work. The traffic alone
cannot tell; the **paperwork** (was this job approved, for this machine, in this time window?) decides. Real logs are also
incomplete: fields go missing, values get rounded, two sensors disagree.

A typical AI assistant given such a log gives one confident answer, cannot say which pieces of evidence the answer rests on, and
does not know what to ask for next.

## 2. The idea

> A verdict should be given only if the **minimal evidence** supporting it is present and verified; otherwise the system should abstain and ask for the one record it needs.
> The Counterfactual call adds a model-reported *what-if* explanation. The counterfactual step is a model-reported explanation feature; no accuracy benefit was shown; its predicted flips were no better than a trivial baseline (post-hoc twin analysis, docs/FINAL_REPORT.md section 9).

EviCF combines two course topics:

- **Topic 9: uncertainty-aware detection under incomplete or conflicting evidence.** Find the gaps, request targeted evidence,
  revise, and *abstain* instead of guessing.
- **Topic 10: counterfactual, explainable detection.** Ask "what if this one detail were different?", find the smallest set of
  events the verdict really depends on, and check that irrelevant details do not change the answer.

Each case ends in one of three outputs, together with the minimal evidence, what the model reported when asked "what if this detail were different?" (an explanation feature, not a proven robustness check), and,
when abstaining, the single most useful extra record to request:

| Output | Meaning in plain words |
|---|---|
| **ALERT** | The cited evidence checks out (plain-code Verifier) and the model's own what-if answers did not contradict it. |
| **BENIGN** | The innocent explanation is supported and no verified evidence points to an attack. |
| **ABSTAIN** | Not enough reliable evidence. Here is the one record I would ask for. |

## 3. How it works (week-1 version)

1. An **Analyst** AI call reads the case, writes a short story of what happened, lists the competing benign and malicious
   explanations, cites evidence, and lists *gaps* (what it cannot see).
2. A **Counterfactual** AI call tries what-if variants of the missing or ambiguous details, names the minimal evidence, and checks
   whether irrelevant details change the answer.
3. An **Evidence Requester** AI call picks the most useful record to ask for. The system asks a simulated log store (the
   *EvidenceStore*) and the case is re-examined (at most 2 evidence rounds; every revision is logged).
4. A **Verifier** (plain code, no AI) checks that every cited event and field really exists and was not missing or blurred.
5. A **Decision Gate** (plain code) turns all of this into ALERT, BENIGN or ABSTAIN.

The full 9-stage design and how week 1 condenses it are in `ARCHITECTURE.md`.

## 4. What we claim, and what we do NOT claim

**Headline claim TO TEST (not assumed):** EviCF degrades more gracefully than a single-prompt LLM as logs degrade, with fewer
unsupported claims at comparable recall. We *study whether* this holds; we make no claim of novelty, and the week-1 final run is finished; its verdict on this claim is in
`FINAL_REPORT.md` section 5 (result: UNCLEAR in every slice; see the report for the numbers).

We also test our **own benchmark**. Simple rules with no AI score high on the real data (destination port alone: F1 about 0.87), so
an AI result is only meaningful next to those rules, not next to 50%. That is the *shortcut audit*.

## 5. Two benchmarks, always reported separately

- **Real traffic (CIC-IDS2017).** About 2.8 million flows cut into cases of 8 events. Good for "does it work on realistic
  traffic", limited by one victim host, NAT effects and a brute-force and DoS heavy attack mix.
- **Synthetic twin pairs (written by us, by seeded code).** Two cases with *identical events* and *different paperwork*, so only the
  context decides the truth. It tests whether the system **reads the paperwork correctly, notices when a field it needs is missing
  or blurred, and requests the right record.** It does **not** test whether an AI beats a rule on clean data: a mechanical
  checklist reaches 1.000 on clean data by construction, and we never claim AI superiority on clean synthetic accuracy.

## 6. Honesty rules (short)

All evaluation rules are fixed before any AI run; prompts are tuned on the dev split only and then frozen (hash recorded); the
test split is touched once; real and synthetic results are never merged; choices made after seeing the data audit are disclosed.
Details: `DECISIONS.md`.

## Glossary

| Term | Plain meaning |
|---|---|
| **Flow** | One summary line for one conversation between two computers (who, to whom, when, how long, how much). Like one line in a phone-call log, not the recording. |
| **Packet** | One small chunk of data sent in a conversation; a flow counts how many were sent each way. |
| **Port** | The numbered door on a computer where a service listens (22 remote login, 21 file transfer, 80/443 websites, 53 name lookups). |
| **Brute force** | Trying many password guesses against a login. **FTP-Patator** and **SSH-Patator** are tools that do this to FTP (file transfer) and SSH (remote login). |
| **NAT** | Address translation at a firewall. Many attackers appear as one address (172.16.0.1), so "which IP" is partly an artefact of the testbed. |
| **Benign / malicious** | Harmless / attack traffic (the dataset's own labels). |
| **Scenario** | One case file: 8 events plus context, with the true answer sealed away from the AI. |
| **Twin pair** | Two scenarios with identical events and different context, so only the paperwork decides which is an attack. |
| **Context** | Records about the environment: device roles, approved changes, scheduled jobs, access policy. |
| **Corruption** | Deliberate damage to the logs: *drop* (field missing), *blur* (rounded or masked), *conflict* (a second sensor disagrees). Nested: what is hit at 10% is also hit at 30% and 50%. |
| **Abstain** | Choose not to decide yet, and say which extra record is needed. |
| **Counterfactual** | A what-if version of the case with one factor changed (for example a different approval) to see whether the verdict flips. |
| **Minimal evidence** | The smallest set of events the verdict really depends on. |
| **Unsupported claim** | The AI states something about a field that the log does not actually show (missing, blurred or non-existent). |
| **Shortcut audit** | Scoring trivial rules with no AI to see how easy our benchmark is. |
| **Precision / recall / F1** | Precision: of the alarms raised, how many were real attacks. Recall: of the real attacks, how many were caught. F1: one score from 0 to 1 combining both. |
| **Cache hit** | The AI reply was reused from an earlier identical call: instant and free. |
