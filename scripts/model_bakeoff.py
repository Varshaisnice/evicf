"""Model bake-off on 5 DEV cases (3 real, 2 synthetic twins with the decisive context withheld), corruption 0, anonymised view.

  python scripts/model_bakeoff.py                 # all candidates from configs/model_selection_rule.json
  python scripts/model_bakeoff.py --models gemma-4-31b-it

The selection rule was written down BEFORE the first call (configs/model_selection_rule.json; its sha256 is printed and saved) and is applied
mechanically by evicf.model_select. Real prompts with separate system instructions; EviCF and the single-prompt baseline both run. A private
cache file is used so every latency is a live measurement. Dev scenarios only (the runner refuses anything else). The API key is never printed.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.config import ROOT, Settings
from evicf.llm.cache import LLMCache
from evicf.llm.client import make_client
from evicf.llm.limits import DailyQuotaExhausted
from evicf.model_select import choose, load_rule
from evicf.runner import Budget, Job, pick_dev_ids, run_jobs

SYSTEM_PROBE = 'Reply with exactly this JSON and nothing else: {"ok": true}'


def measure(model: str, rule: dict, cache: LLMCache, max_minutes: float = 25.0) -> dict:
    s = Settings(model=model, backend="gemini")
    out: dict = {"model": model, "available": False}
    try:
        client = make_client(s, cache)
        client.max_retries = 1  # a bake-off call that fails twice is a failed call, not something to keep retrying
    except Exception as e:  # noqa: BLE001
        return {**out, "error": f"{type(e).__name__}: {str(e)[:160]}"}
    print(f"\n=== {model}: caps {s.rpm_cap()} req/min, {s.tpm_cap()} tokens/min, {s.daily_cap()} calls/day | {client.counter.status_line()}")

    # 1. does it accept a separate system instruction?
    t0 = time.time()
    try:
        client.complete("go", system=SYSTEM_PROBE, json_mode=True, tag="bakeoff-system-probe")
    except DailyQuotaExhausted:
        raise
    except Exception as e:  # noqa: BLE001
        return {**out, "error": f"{type(e).__name__}: {str(e)[:200]}"}
    out["available"] = True
    out["system_instruction"] = "native" if getattr(client.backend, "system_mode", "native") == "native" else "NOT supported (system text inlined into the prompt)"
    out["probe_seconds"] = round(time.time() - t0, 1)
    print(f"   system instruction: {out['system_instruction']} (probe {out['probe_seconds']} s)")

    # 2. the real prompts on the same 5 dev cases, both systems
    real, syn = pick_dev_ids(s, rule["bakeoff_cases"]["real"], 1)
    jobs = [Job(i, sy, "anon", 0, False) for i in real for sy in ("evicf", "baseline_single")]
    jobs += [Job(i, sy, "anon", 0, True) for i in syn for sy in ("evicf", "baseline_single")]
    out_dir = ROOT / "results" / "bakeoff" / model
    out_dir.mkdir(parents=True, exist_ok=True)
    for f in out_dir.glob("*.json"):
        f.unlink()
    rep = run_jobs(jobs, client, s, workers=2, budget=Budget(max_calls=100, max_seconds=max_minutes * 60), out_dirs=(out_dir,), progress=lambda m: print("   " + m))
    done = rep.done
    calls = [e for r in done for e in r.trace if e["type"] == "call_finished"]
    invocations = len(calls) + len(rep.failures)  # a failed case = at least one call whose reply stayed invalid after repair
    valid_first = sum(1 for e in calls if e["repairs"] == 0)
    lat = [e["latency_s"] for e in calls if not e["cache_hit"]]
    ev = [r for r in done if r.system == "evicf"]
    acc = lambda sysname: sum(r.correct for r in done if r.system == sysname) / (len(real) + len(syn))  # failed cases count as wrong  # noqa: E731
    out.update({
        "cases": len(real) + len(syn), "cases_completed": len(done), "failures": [str(f["error"])[:160] for f in rep.failures],
        "stopped": rep.stopped, "live_calls_in_run": rep.live_calls, "json_validity": round(valid_first / invocations, 3) if invocations else 0.0,
        "model_calls": len(calls), "repairs": sum(e["repairs"] for e in calls),
        "median_latency_s": round(statistics.median(lat), 2) if lat else 0.0, "mean_latency_s": round(statistics.mean(lat), 2) if lat else 0.0,
        "p90_latency_s": round(sorted(lat)[int(0.9 * (len(lat) - 1))], 2) if lat else 0.0,
        "mean_in_tokens": round(statistics.mean(e["in_tokens"] for e in calls), 0) if calls else 0,
        "mean_out_tokens": round(statistics.mean(e["out_tokens"] for e in calls), 0) if calls else 0,
        "mean_reasoning_tokens": round(statistics.mean(e["reasoning_tokens"] for e in calls), 1) if calls else 0,
        "reasoning_share_of_output": round(sum(e["reasoning_tokens"] for e in calls) / max(1, sum(e["out_tokens"] for e in calls)), 3),
        "tokens_per_call": round(statistics.mean(e["in_tokens"] + e["out_tokens"] for e in calls), 0) if calls else 0,
        "evicf_calls_per_case": round(statistics.mean(r.usage.calls for r in ev), 2) if ev else 0.0,
        "evicf_accuracy": round(acc("evicf"), 3), "baseline_single_accuracy": round(acc("baseline_single"), 3),
        "rate_limit_wait_s": round(client.stats["rate_limit_wait_s"], 1), "quota_events": [(q.kind, q.retry_after_s) for q in client.quota_events],
        "verdicts": [{"case": r.scenario_id, "system": r.system, "withheld": r.condition.context_withheld, "verdict": r.final.verdict,
                      "expected": r.ground_truth.expected_decision, "requested": [x.name for x in r.final.requested_evidence],
                      "decisive_key": r.ground_truth.decisive_context_keys if r.condition.context_withheld else [],
                      "unsupported_claims": len(r.final.unsupported_claims)} for r in done],
        "counter_after": client.counter.status_line(),
    })
    print(f"   JSON valid first time {out['json_validity']:.0%} of {invocations} | median {out['median_latency_s']} s | tokens/call {out['tokens_per_call']:.0f} "
          f"| reasoning {out['reasoning_share_of_output']:.0%} of output | EviCF {out['evicf_accuracy']:.0%} / single {out['baseline_single_accuracy']:.0%} correct")
    print("   " + out["counter_after"])
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="*")
    ap.add_argument("--max-minutes", type=float, default=25.0, help="wall-clock cap per model")
    args = ap.parse_args()
    rule, sha = load_rule()
    print(f"(run 2: hard per-call timeout {Settings().call_timeout_s:.0f} s, one retry, {args.max_minutes:.0f}-minute cap per model; run 1 stalled and is archived)", flush=True)
    print(f"selection rule: configs/model_selection_rule.json, written {rule['written_at_local']}, sha256 {sha[:16]}...  (fixed before this run)")
    models = args.models or rule["candidates"]
    cache = LLMCache(ROOT / "cache" / "bakeoff_cache_run2.sqlite")
    summaries: dict[str, dict] = {}
    for m in models:
        try:
            summaries[m] = measure(m, rule, cache, args.max_minutes)
        except DailyQuotaExhausted as e:
            summaries[m] = {"model": m, "available": False, "error": f"daily quota: {e}"}
            print(f"   STOPPED: {e}")
    decision = choose(rule, summaries)
    result = {"run_at_local": datetime.now().isoformat(timespec="seconds"), "rule_sha256": sha, "rule_written_at_local": rule["written_at_local"],
              "summaries": summaries, "decision": decision}
    (ROOT / "results" / "bakeoff.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print("\n=== DECISION (applied mechanically from the frozen rule) ===")
    for m, e in decision["evaluations"].items():
        p = e["projection"]
        print(f"  {m:24s} qualifies={e['qualifies']!s:5s} " + (f"matrix: {p['calls']} calls, {p['tokens'] / 1e6:.1f}M tokens, {p['hours']} h (binding: {p['binding_limit']}), {p['days_of_allowance_needed']} days of allowance" if p else "") + ("  FAILED: " + "; ".join(e["failed"]) if e["failed"] else ""))
    print("  CHOSEN:", decision["chosen"], "|", decision["reason"])


if __name__ == "__main__":
    main()
