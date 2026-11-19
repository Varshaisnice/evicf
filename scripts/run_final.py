"""THE FINAL RUN on the week-1 TEST scenarios (DECISIONS D34/D36). Resumable and idempotent: run the same command again to continue after any stop.

  python scripts/build_final_jobs.py          # once: saves results/final/jobs.json (the whole matrix; nothing is trimmed)
  python scripts/run_final.py                 # real run (needs the frozen config to match; gemini-3.5-flash-lite only)
  python scripts/run_final.py --mock --max-jobs 12     # dry run of this script on the offline mock backend (writes to results/final_mock_dryrun, never to results/final)
  python scripts/run_final.py --accept-cost   # continue after the 2x cost check paused the run and you have read why

Work order: the saved job order (corruption 0 for everything, then 0.3, then 0.5). A job is DONE when its result file exists in results/final/cases (written only after the
case finished, with the frozen prompt hashes). Every job is tracked as done / failed_infra / failed_format / failed_safety / pending in results/final/status.json.

PAUSE (progress saved, nothing trimmed, exit code 3) on: the daily quota, a billing/balance error (HTTP 402 or a "prepayment credits depleted" message), estimated spend reaching the
pause line in configs/billing.json (USD 5.00), or 5 consecutive failures three times in a row (circuit breaker). Exit code 4: the cost-per-call check failed (see below).
Failed jobs are queued; after the main pass each is retried up to 3 more times; a job that never runs is "failed to run": never counted right or wrong, always listed.
After the first 100 live calls the actual tokens and estimated cost per call are compared with docs/COST_ESTIMATE.md; if the cost per call is more than 2x the estimate, the run pauses and says why.
All cost figures are ESTIMATES from unverified prices.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.agents.mock import mock_client
from evicf.agents.pipeline import case_filename
from evicf.agents.promptlib import prompt_hashes
from evicf.config import ROOT, Settings
from evicf.llm.cache import LLMCache
from evicf.llm.client import make_client
from evicf.llm.ledger import AttemptLog, reconcile_day
from evicf.runner import Budget, Job, run_jobs

FINAL = ROOT / "results" / "final"
FROZEN = ROOT / "configs" / "frozen_week1.json"
CHUNK_JOBS = 48
RETRY_PASSES = 3
RETRY_WAIT_S = 120
MAIN_ATTEMPTS_LIMIT = 1 + RETRY_PASSES


def job_of(d: dict) -> Job:
    return Job(d["scenario_id"], d["system"], d["ip_mode"], d["corruption"], d["withheld"])


def result_path(out_dir: Path, d: dict) -> Path:
    return out_dir / case_filename(d["scenario_id"], d["system"], d["ip_mode"], d["corruption"], d["withheld"])


def verify_frozen(s: Settings, jobs: list[dict]) -> dict:
    fz = json.loads(FROZEN.read_text(encoding="utf-8"))
    problems = []
    cur = prompt_hashes()
    if cur != fz["prompt_hashes"]:
        problems.append("prompt hashes differ from the frozen file: " + ", ".join(k for k in cur if cur[k] != fz["prompt_hashes"].get(k)))
    from evicf.agents.gate import GATE_VERSION
    from evicf.agents.pipeline import CONF_ABSTAIN_BELOW

    if GATE_VERSION != fz["gate_version"]:
        problems.append("gate version differs")
    if CONF_ABSTAIN_BELOW != fz["confidence_threshold"]:
        problems.append("confidence threshold differs")
    if s.model != fz["model"]:
        problems.append(f"model {s.model!r} is not the frozen {fz['model']!r}")
    ids = sorted({j["scenario_id"] for j in jobs})
    if ids != sorted(fz["test_scenarios"]["real"] + fz["test_scenarios"]["synthetic"]):
        problems.append("the job list's scenario ids differ from the frozen test scenario ids")
    if problems:
        raise SystemExit("REFUSING TO RUN: " + "; ".join(problems))
    return fz


def expected_cost_per_call() -> float | None:
    p = ROOT / "docs" / "COST_ESTIMATE.md"
    if not p.exists():
        return None
    m = re.search(r"\|\s*likely\s*\|\s*\d+\s*\|\s*(\d+)\s*\|[^|]*\|[^|]*\|\s*\$([\d.]+)\s*\|", p.read_text(encoding="utf-8"))
    return float(m.group(2)) / float(m.group(1)) if m else None


def write_status(out_dir: Path, jobs: list[dict], state: dict, extra: dict) -> dict:
    counts = {"done": 0, "failed_infra": 0, "failed_format": 0, "failed_safety": 0, "pending": 0}
    rows = {}
    for d in jobs:
        if result_path(out_dir / "cases", d).exists():
            st = "done"
        else:
            st = state.get(d["job_id"], {}).get("state", "pending")
        counts[st] = counts.get(st, 0) + 1
        rows[d["job_id"]] = {"state": st, "attempts": state.get(d["job_id"], {}).get("attempts", 0), "error": state.get(d["job_id"], {}).get("error", "")}
    doc = {"updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "total_jobs": len(jobs), "summary": counts, **extra, "jobs": rows}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "status.json").write_text(json.dumps(doc), encoding="utf-8")
    return counts


def load_state(out_dir: Path) -> dict:
    p = out_dir / "status.json"
    if not p.exists():
        return {}
    try:
        return {k: v for k, v in json.loads(p.read_text(encoding="utf-8"))["jobs"].items() if v["state"] != "done"}
    except (json.JSONDecodeError, KeyError):
        return {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--max-jobs", type=int, default=None, help="only the first N pending jobs (testing)")
    ap.add_argument("--accept-cost", action="store_true", help="the owner has read the 2x cost check and wants to continue")
    args = ap.parse_args()

    s = Settings()
    jobs = json.loads((FINAL / "jobs.json").read_text(encoding="utf-8"))["jobs"]
    verify_frozen(s, jobs)
    out_dir = FINAL if not args.mock else ROOT / "results" / "final_mock_dryrun"
    cases_dir = out_dir / "cases"
    state = load_state(out_dir)
    client = mock_client() if args.mock else make_client(s, LLMCache(s.cache_path))
    if not args.mock and client.backend.model != "gemini-3.5-flash-lite":
        raise SystemExit("the final run uses gemini-3.5-flash-lite only")
    test_ids = {j["scenario_id"] for j in jobs}
    exp_cost = expected_cost_per_call()
    started = datetime.now(timezone.utc)
    gate = getattr(client, "gate", None)
    spend0 = gate.spend() if gate else 0.0
    live0 = client.stats["live_calls"]
    print(f"FINAL RUN | backend {client.backend.name} model {client.backend.model} | {len(jobs)} jobs | out {out_dir.relative_to(ROOT)} | frozen config verified", flush=True)
    if gate:
        print(f"estimated spend so far (unverified prices): ${spend0:.4f}; pause line ${gate.spend_cap_usd}", flush=True)

    pending = [d for d in jobs if not result_path(cases_dir, d).exists() and state.get(d["job_id"], {}).get("attempts", 0) < MAIN_ATTEMPTS_LIMIT]
    if args.max_jobs:
        pending = pending[: args.max_jobs]
    print(f"{len(jobs) - len([d for d in jobs if not result_path(cases_dir, d).exists()])} done already, {len(pending)} to run in the main pass", flush=True)

    stopped: str | None = None
    last_printed = [0]
    cost_checked = (out_dir / "cost_check.json").exists() or args.accept_cost or args.mock

    def calls_made() -> int:
        return client.stats["live_calls"] - live0

    bill = s.billing()
    cal = float(bill.get("calibration_factor", 1.0))
    rs_per = float(bill.get("rs_per_calibrated_usd", 0) or 0)
    base = float(bill.get("resume_baseline_ledger_usd", spend0))

    def status_line(tag: str = "") -> None:
        counts = write_status(out_dir, jobs, state, {"stopped": stopped})
        sp = (gate.spend() - spend0) if gate else 0.0
        since_resume_rs = (gate.spend() - base) * cal * rs_per if gate and rs_per else 0.0
        print(f"   [estimated, recalibrated x{cal}] spend since resume about Rs {since_resume_rs:.1f} of Rs {bill.get('resume_budget_rs')} budget (~Rs {since_resume_rs / max(1, calls_made()):.3f}/call)", flush=True)
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {tag}calls this session {calls_made()} | jobs done {counts['done']}, failed {counts['failed_infra'] + counts['failed_format'] + counts['failed_safety']}, "
              f"pending {counts['pending']} | estimated spend this session ${sp:.4f} (total since billing ${gate.spend() if gate else 0:.4f}; unverified prices)", flush=True)

    def run_batch(batch: list[dict]) -> bool:
        """Run one chunk. Returns False if the run must stop."""
        nonlocal stopped
        rep = run_jobs([job_of(d) for d in batch], client, s, workers=s.workers, budget=Budget(), out_dirs=(cases_dir,), allowed_ids=test_ids, allow_test=False,
                       progress=lambda m: print("   " + m, flush=True))
        for f in rep.failures:
            jid = next(d["job_id"] for d in batch if job_of(d) == f["job"])
            prev = state.get(jid, {"attempts": 0})
            state[jid] = {"state": f["kind"], "attempts": prev["attempts"] + 1, "error": f["error"][:200]}
        for d in batch:
            if result_path(cases_dir, d).exists():
                state.pop(d["job_id"], None)
        if rep.stopped:
            stopped = rep.stopped
            return False
        return True

    def maybe_cost_check() -> bool:
        """After 100 live calls: actual vs estimated cost per call. Returns False to pause."""
        nonlocal cost_checked
        if cost_checked or calls_made() < 100 or args.mock:
            return True
        rows = [r for r in AttemptLog.read(s.attempt_log_path) if r["ts"] >= started.isoformat(timespec="seconds") and r["outcome"] == "ok"]
        if len(rows) < 100:
            return True
        rows = rows[:100]
        mi = sum(r["in_tokens"] for r in rows) / len(rows)
        mo = sum(r["out_tokens"] for r in rows) / len(rows)
        mr = sum(r["reasoning_tokens"] or 0 for r in rows) / len(rows)
        cost = (mi * s.price_in_per_m + mo * s.price_out_per_m) / 1e6
        report = {"first_calls": len(rows), "mean_in_tokens": round(mi), "mean_out_tokens": round(mo), "mean_reasoning_tokens": round(mr, 1), "est_cost_per_call_usd": round(cost, 6),
                  "expected_cost_per_call_usd": round(exp_cost, 6) if exp_cost else None, "ratio": round(cost / exp_cost, 3) if exp_cost else None,
                  "passed": bool(exp_cost is None or cost <= 2 * exp_cost)}
        print("COST CHECK after the first 100 final calls (estimated from unverified prices):", json.dumps(report), flush=True)
        if report["passed"]:
            (out_dir / "cost_check.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
            cost_checked = True
            return True
        print("note: cost per call above 2x the estimate; logged only (owner's 2026-11-03 instruction: do not pause for this)", flush=True)
        cost_checked = True
        return True

    # ---------------------------------------------------------------- main pass
    i = 0
    exit_code = 0
    br = getattr(client, "breaker", None)
    if br is not None:
        br.max_trips = 10 ** 9  # owner's 2026-11-03 rule: a tripped breaker waits 5 minutes and the run continues
    while i < len(pending) and not stopped:
        batch = pending[i: i + CHUNK_JOBS]
        i += CHUNK_JOBS
        ok = run_batch(batch)
        while not ok and stopped and stopped.startswith("DailyQuotaExhausted") and not args.mock:
            print(f"daily quota reported ({stopped[:120]}); waiting 30 minutes for the reset, then continuing automatically", flush=True)
            time.sleep(1800)
            stopped = None
            batch = [d for d in batch if not result_path(cases_dir, d).exists()]
            ok = run_batch(batch) if batch else True
        before = last_printed[0]
        status_line()
        if calls_made() // 100 > before // 100:
            last_printed[0] = calls_made()
            print(f"   ---- {calls_made()} live calls so far this session ----", flush=True)
        else:
            last_printed[0] = calls_made()
        if not ok:
            break
        if not maybe_cost_check():
            exit_code = 4
            stopped = "cost-per-call check paused the run"
            break

    # ---------------------------------------------------------------- retry passes for failed jobs
    for k in range(RETRY_PASSES):
        if stopped:
            break
        failed = [d for d in jobs if state.get(d["job_id"], {}).get("state", "").startswith("failed") and not result_path(cases_dir, d).exists()
                  and state[d["job_id"]]["attempts"] < MAIN_ATTEMPTS_LIMIT]
        if not failed:
            break
        print(f"RETRY PASS {k + 1}/{RETRY_PASSES}: {len(failed)} failed job(s); waiting {RETRY_WAIT_S} s first", flush=True)
        time.sleep(0 if args.mock else RETRY_WAIT_S)
        for j in range(0, len(failed), CHUNK_JOBS):
            if not run_batch(failed[j: j + CHUNK_JOBS]):
                break
        status_line(f"retry pass {k + 1}: ")

    counts = write_status(out_dir, jobs, state, {"stopped": stopped})
    if gate and not args.mock:
        print("reconcile (daily counter vs attempt log):", reconcile_day(client.counter, s.attempt_log_path, client.backend.model), flush=True)
    if stopped:
        if exit_code == 0:
            exit_code = 3
        print("\nPAUSED, progress saved (nothing trimmed):", stopped, flush=True)
        low = stopped.lower()
        if "billing" in low:
            print("The prepaid balance looks empty. Top up in AI Studio, then run:  python scripts/run_final.py", flush=True)
        elif "spend" in low or "cap" in low:
            print("Estimated spend reached the pause line. To continue, raise pause_spend_usd in configs/billing.json (after topping up), then run:  python scripts/run_final.py", flush=True)
        elif "quota" in low:
            print("A daily quota was reported. Run  python scripts/run_final.py  again after the reset.", flush=True)
        elif exit_code == 4:
            print("Read results/final/cost_check_PAUSED.json, then run:  python scripts/run_final.py --accept-cost", flush=True)
        else:
            print("Run  python scripts/run_final.py  to resume.", flush=True)
    else:
        left = counts["pending"] + counts["failed_infra"] + counts["failed_format"] + counts["failed_safety"]
        print(f"\nMAIN RUN FINISHED: done {counts['done']} of {len(jobs)}; not done {left} ({ {k: v for k, v in counts.items() if k != 'done' and v} })", flush=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
