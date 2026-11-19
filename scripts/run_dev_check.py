"""Real-model run on DEV scenarios only (never the test split), with the free-tier guard rails and the run-health record (DECISIONS D26-D29).

  python scripts/run_dev_check.py --plan known5     --round 1    # the 5 known dev cases (3 real, 2 synthetic with withheld context)
  python scripts/run_dev_check.py --plan expand_c0  --round 1    # ~24 dev cases (12 real + 12 synthetic) at corruption 0 (+ withheld variants)
  python scripts/run_dev_check.py --plan expand_c30 --round 1    # the same cases at corruption 0.3
  python scripts/run_dev_check.py --plan known5 --dry-run        # print what it WOULD do and the call estimate, make no call
  python scripts/run_dev_check.py --plan known5 --mock           # dry run of this script on the offline mock backend

Before each batch it prints the calls it expects to make and compares them with today's remaining allowance (cap = 90% of the daily limit, per model); if the batch would
pass the cap it is trimmed to fit and the rest is listed for tomorrow (resume = run the same command again after the reset: completed cases are skipped).
Results go to results/dev_runs/round_<N>/ (one CaseResult per case + progress.json), every model call is appended to results/call_log.jsonl, every failed or degraded call to
results/run_health.jsonl. Real traces are also saved to results/replay/ with source = the backend ("gemini"). The API key is never printed.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.agents.mock import mock_client
from evicf.agents.pipeline import case_filename, write_replay_index
from evicf.agents.promptlib import prompt_hashes
from evicf.config import ROOT, Settings
from evicf.eval.metrics import row_from_case_result, summarise
from evicf.eval.triage import CATEGORIES, triage_case, triage_table
from evicf.llm.cache import LLMCache
from evicf.llm.client import make_client
from evicf.runner import Budget, Job, pick_dev_ids, run_jobs
from evicf.trace_text import format_trace

# Expected live model calls per case (before any measurement; replaced by measured means in docs/COST_ESTIMATE.md)
PRIOR_CALLS = {"evicf_nocf": {"clean": 2.0, "damaged": 4.0}, "evicf": {"clean": 3.0, "damaged": 5.0}, "baseline_single": {"clean": 1.0, "damaged": 1.0}, "baseline_conf": {"clean": 1.0, "damaged": 1.0}}
SYSTEMS = ("evicf", "baseline_single", "baseline_conf", "evicf_nocf")


def known5(s: Settings):
    real, syn = pick_dev_ids(s, 3, 1)
    return real, syn


def expanded(s: Settings, n_real: int = 12, n_syn: int = 12):
    """The 5 known cases plus seeded extra dev cases (real: half malicious / half benign without the attacker stratum; synthetic: whole twin pairs)."""
    real0, syn0 = known5(s)
    rng = random.Random("42:dev-expand")
    man = pd.read_csv(s.manifest_path)
    man = man[(man["split"] == "dev") & (man["stratum"] != "benign_attacker_ip") & ~man["scenario_id"].isin(real0)]
    need = n_real - len(real0)
    mal = rng.sample(sorted(man[man["label"] == "malicious"]["scenario_id"]), need // 2 + need % 2)
    ben = rng.sample(sorted(man[man["label"] == "benign"]["scenario_id"]), need // 2)
    syn = pd.read_csv(s.manifest_synth_path)
    syn = syn[(syn["split"] == "dev") & ~syn["scenario_id"].isin(syn0)]
    pairs_needed = (n_syn - len(syn0)) // 2
    pairs = rng.sample(sorted(syn["twin_id"].unique()), pairs_needed)
    return real0 + mal + ben, syn0 + sorted(syn[syn["twin_id"].isin(pairs)]["scenario_id"])


def expanded20(s: Settings):
    """The 5 known cases + 7 more real (4 attacks, 1 random benign, 2 from the attacker-address stratum) + 3 more twin pairs (6 synthetic). Seeded; dev split only."""
    real0, syn0 = known5(s)
    rng = random.Random("42:dev-expand20")
    man = pd.read_csv(s.manifest_path)
    man = man[(man["split"] == "dev") & ~man["scenario_id"].isin(real0)]
    pick = lambda mask, n: rng.sample(sorted(man[mask]["scenario_id"]), n)
    mal = pick(man["label"] == "malicious", 4)
    ben = pick(man["stratum"] == "benign_random", 1)
    att = pick(man["stratum"] == "benign_attacker_ip", 2)
    syn = pd.read_csv(s.manifest_synth_path)
    syn = syn[(syn["split"] == "dev") & ~syn["scenario_id"].isin(syn0)]
    pairs = rng.sample(sorted(syn["twin_id"].unique()), 3)
    return real0 + mal + ben + att, syn0 + sorted(syn[syn["twin_id"].isin(pairs)]["scenario_id"])


def plan_jobs(name: str, s: Settings, systems: tuple[str, ...]) -> list[Job]:
    jobs: list[Job] = []
    if name == "calib":  # cost calibration only (dev ids): the ablation and EviCF on full-context synthetic cases, which the earlier dev runs never measured
        real, syn = known5(s)
        for lv in (0, 0.3):
            for sid in real + syn:
                jobs.append(Job(sid, "evicf_nocf", "anon", lv, False))
            for sid in sorted(syn + ["syn-0016", "syn-0017"]):
                jobs.append(Job(sid, "evicf", "anon", lv, False))
    elif name == "expand20_c30":  # the SAME 18 cases at corruption 0.3 (synthetic ones keep the decisive record withheld)
        real, syn = expanded20(s)
        for sid in real:
            jobs += [Job(sid, sy, "anon", 0.3, False) for sy in systems]
        for sid in syn:
            jobs += [Job(sid, sy, "anon", 0.3, True) for sy in systems]
    elif name == "expand20":
        real, syn = expanded20(s)
        for sid in real:
            jobs += [Job(sid, sy, "anon", 0, False) for sy in systems]
        for sid in syn:
            jobs += [Job(sid, sy, "anon", 0, True) for sy in systems]
    elif name == "known5":
        real, syn = known5(s)
        for sid in real:
            jobs += [Job(sid, sy, "anon", 0, False) for sy in systems]
        for sid in syn:
            jobs += [Job(sid, sy, "anon", 0, True) for sy in systems]
    elif name in ("expand_c0", "expand_c30"):
        real, syn = expanded(s)
        lv = 0 if name == "expand_c0" else 0.3
        for sid in real + syn:
            jobs += [Job(sid, sy, "anon", lv, False) for sy in systems]
        if lv == 0:  # synthetic cases also with the decisive record withheld (scores abstain-then-request)
            for sid in syn:
                jobs += [Job(sid, sy, "anon", 0, True) for sy in systems]
    else:
        raise SystemExit(f"unknown plan {name!r}")
    return jobs


def expected_calls(job: Job) -> float:
    damaged = "damaged" if (job.context_withheld or job.corruption_level > 0) else "clean"
    return PRIOR_CALLS[job.system][damaged]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True)
    ap.add_argument("--model", default=None)
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--systems", nargs="*", default=["evicf", "baseline_single", "baseline_conf"])
    ap.add_argument("--no-replay", action="store_true", help="do not copy results to results/replay")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--print-traces", action="store_true")
    ap.add_argument("--daily-cap", type=int, default=None, help="override today's cap (default: 90%% of the model's daily limit)")
    args = ap.parse_args()

    s = Settings(**({"model": args.model} if args.model else {}))
    client = mock_client() if args.mock else make_client(s, LLMCache(s.cache_path))
    jobs = plan_jobs(args.plan, s, tuple(args.systems))
    out_dir = ROOT / "results" / "dev_runs" / f"round_{args.round}"
    out_dirs = [out_dir] + ([] if args.no_replay or args.mock else [ROOT / "results" / "replay"])

    # ---- what would be skipped (already done with the same prompts) and what will be attempted
    todo = []
    for j in jobs:
        f = out_dir / case_filename(j.scenario_id, j.system, j.ip_mode, j.corruption_level, j.context_withheld)
        todo.append((j, f.exists()))
    new_jobs = [j for j, done in todo if not done]
    exp = sum(expected_calls(j) for j in new_jobs)
    cap = args.daily_cap or (s.effective_daily_cap() if not args.mock else 10**9)
    if client.counter is not None and args.daily_cap:
        client.counter.limit = args.daily_cap  # D33: a hard stop that every attempt (retries and parallel workers included) is checked against
    used = client.counter.used() if client.counter else 0
    left = max(0, cap - used)
    print(f"model={client.backend.model} backend={client.backend.name} | plan {args.plan} | round {args.round} | prompt hashes {{" + ", ".join(f"{a}:{h[:8]}" for a, h in prompt_hashes().items()) + "}")
    print(f"batch: {len(jobs)} jobs, {len(jobs) - len(new_jobs)} already done (skipped), {len(new_jobs)} to run")
    by = {}
    for j in new_jobs:
        k = (j.system, "withheld" if j.context_withheld else f"c{int(j.corruption_level * 100)}")
        by.setdefault(k, [0, 0.0])
        by[k][0] += 1
        by[k][1] += expected_calls(j)
    for (sy, cond), (n, e) in sorted(by.items()):
        print(f"   {sy:16s} {cond:9s} {n:3d} cases -> about {e:5.0f} calls")
    print(f"EXPECTED LIVE CALLS: about {exp:.0f} (worst case higher: up to 8 per EviCF case). Today's cap {cap}, used {used}, remaining {left}.")
    if client.counter:
        print("   " + client.counter.status_line())
    if exp > left:
        keep, total = [], 0.0
        for j in new_jobs:
            if total + expected_calls(j) <= left:
                keep.append(j)
                total += expected_calls(j)
        print(f"!! This batch would pass today's cap. Trimming to the first {len(keep)} jobs (about {total:.0f} calls); the other {len(new_jobs) - len(keep)} are for after the reset"
              f"{' (' + client.counter.reset_at_ist() + ')' if client.counter else ''}: run the same command again then; finished cases are skipped.")
        new_jobs = keep
    if args.dry_run:
        print("dry run: no call made.")
        return
    if not new_jobs:
        print("nothing to run.")

    t0 = time.time()
    rep = run_jobs(new_jobs, client, s, workers=s.workers, budget=Budget(max_calls=max(1, left)), out_dirs=tuple(out_dirs), progress=lambda m: print("  " + m, flush=True))
    wall = time.time() - t0
    done = rep.done
    if out_dirs[1:]:
        write_replay_index(ROOT / "results" / "replay")

    # ---- per-call log (every model call of this batch)
    clog = ROOT / "results" / "call_log.jsonl"
    with open(clog, "a", encoding="utf-8") as f:
        for r in done:
            n = 0
            for e in r.trace:
                if e["type"] == "call_finished":
                    n += 1
                    f.write(json.dumps({"ts": datetime.now().isoformat(timespec="seconds"), "round": args.round, "plan": args.plan, "model": r.meta.model, "scenario_id": r.scenario_id,
                                        "system": r.system, "agent": e["agent"], "call_no": n, "corruption": r.condition.corruption_level, "withheld": r.condition.context_withheld,
                                        "in_tokens": e["in_tokens"], "out_tokens": e["out_tokens"], "reasoning_tokens": e.get("reasoning_tokens", 0), "latency_s": e["latency_s"],
                                        "cache_hit": e["cache_hit"], "repairs": e.get("repairs", 0)}) + "\n")

    rows = []
    for r in done:
        calls = [e for e in r.trace if e["type"] == "call_finished"]
        rows.append({"case": r.scenario_id, "system": r.system, "corr": int(r.condition.corruption_level * 100), "wh": int(r.condition.context_withheld), "verdict": r.final.verdict,
                     "expected": r.ground_truth.expected_decision, "ok": int(r.correct), "calls": r.usage.calls, "in_tok": r.usage.in_tokens, "out_tok": r.usage.out_tokens,
                     "think": r.usage.reasoning_tokens, "model_s": round(r.usage.latency_s, 1), "cached": r.usage.cache_hits, "repairs": sum(e.get("repairs", 0) for e in calls),
                     "unsup": len(r.final.unsupported_claims), "asked": ",".join(x.name for x in r.final.requested_evidence), "triage": ",".join(triage_case(r))})
    df = pd.DataFrame(rows)
    pd.set_option("display.width", 250)
    pd.set_option("display.max_columns", 30)
    print("\nCALL LOG PER CASE (this batch)")
    print(df.to_string(index=False) if len(df) else "(nothing completed)")
    tt = triage_table(done, rep.failures)
    print("\nTRIAGE (cases per category, this batch):")
    for sysname, c in tt.items():
        print(f"  {sysname:16s} of {c['cases']}: " + (", ".join(f"{k}={c[k]}" for k in CATEGORIES if c[k]) or "none"))
    live = client.stats["live_calls"]
    print(f"\nthis batch: {len(done)} cases completed, {rep.resumed} resumed without calls, FAILED TO RUN {len(rep.failures)} {rep.failed_by_kind or ''}, still to run {rep.skipped}")
    print(f"live calls {live} (+{client.stats['cache_hits']} cache hits) | wall-clock {wall:.0f} s => {wall / max(1, live):.1f} s per live call INCLUDING pacing and parallelism "
          f"(workers {s.workers}) | waited for the rate limiter {client.stats['rate_limit_wait_s']:.0f} s | reasoning tokens {client.stats['reasoning_tokens']} of {client.stats['out_tokens']} output")
    print(f"429 events: {[(q.kind, q.retry_after_s) for q in client.quota_events] or 'none'} | stopped: {rep.stopped or 'no'}")
    for f in rep.failures:
        print("  FAILED TO RUN:", f["job"].scenario_id, f["job"].system, f["kind"], f["error"][:160])
    if client.counter:
        print("\n" + client.counter.status_line() + f"  (reset at {client.counter.reset_at_ist()})")
    for label, pick in (("real", lambda r: r.system == "evicf" and r.scenario_id.startswith("scn-") and not r.condition.corruption_level),
                        ("synthetic_withheld", lambda r: r.system == "evicf" and r.condition.context_withheld),
                        ("corrupted_30", lambda r: r.system == "evicf" and r.condition.corruption_level == 0.3)):
        r = next((x for x in done if pick(x)), None)
        if r is not None:
            tdir = ROOT / "results" / "traces"
            tdir.mkdir(exist_ok=True)
            (tdir / f"round_{args.round}_{label}_{r.scenario_id}.txt").write_text(format_trace(r, include_prompts=True), encoding="utf-8")
            if args.print_traces:
                print(format_trace(r, include_prompts=False))
    (out_dir / "last_batch.json").write_text(json.dumps({"plan": args.plan, "wall_clock_s": round(wall, 1), "live_calls": live, "failed": rep.failed_by_kind, "stopped": rep.stopped,
                                                        "prompt_hashes": prompt_hashes()}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
