"""Run many cases through `run_case`, a few at a time, without breaking the free-tier limits.

Parallelism here only HIDES LATENCY: all workers share one `RateLimiter` (13 requests/min across everybody) and one persistent
`DailyCounter` (stop at 450 live calls per Pacific day), both inside the shared `LLMClient`. A response cache hit costs no quota.

Safety (DECISIONS D25/D26):
  * `allow_test=False` (the default) makes the runner REFUSE any scenario that is not in the dev split (`TestSplitBlocked`).
  * a `Budget` (max live calls, max estimated USD) is checked before every case;
  * on `DailyQuotaExhausted` or `BudgetExceeded` every worker stops after its current call and the report says why: nothing is retried
    silently;
  * each worker thread has its own `CaseData` (an SQLite connection may only be used by the thread that opened it).
Estimated costs use UNVERIFIED prices (config.py); on the free tier the real cost is $0.
"""
from __future__ import annotations

import json
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

import pandas as pd

from .agents.data_access import CaseData
from .agents.models import CaseResult
from .agents.pipeline import CaseRunError, case_filename, load_case_result, run_case, save_case_result
from .agents.promptlib import all_prompts
from .agents.pipeline import AGENTS_OF
from .config import Settings
from .llm.client import LLMClient
from .llm.health import CircuitBreakerOpen, InfraError
from .llm.ledger import BillingError, CallLimitReached, SpendCapReached
from .llm.limits import DailyQuotaExhausted


class TestSplitBlocked(RuntimeError):
    """A job named a scenario that is not in the dev split while allow_test was False."""

    __test__ = False  # not a pytest test class


class BudgetExceeded(RuntimeError):
    pass


@dataclass(frozen=True)
class Job:
    scenario_id: str
    system: str
    ip_mode: str = "anon"
    corruption_level: float = 0
    context_withheld: bool = False


class Budget:
    """Thread-safe cap on live calls and estimated cost (USD, from unverified prices)."""

    def __init__(self, max_calls: Optional[int] = None, max_usd: Optional[float] = None, max_seconds: Optional[float] = None) -> None:
        self.max_calls, self.max_usd, self.max_seconds = max_calls, max_usd, max_seconds
        self._t0 = time.time()
        self.calls = 0
        self.usd = 0.0
        self._lock = threading.Lock()

    def check(self) -> None:
        with self._lock:
            if self.max_calls is not None and self.calls >= self.max_calls:
                raise BudgetExceeded(f"call budget reached ({self.calls} of {self.max_calls})")
            if self.max_seconds is not None and time.time() - self._t0 >= self.max_seconds:
                raise BudgetExceeded(f"time budget reached ({self.max_seconds / 60:.0f} minutes)")
            if self.max_usd is not None and self.usd >= self.max_usd:
                raise BudgetExceeded(f"cost budget reached (estimated ${self.usd:.4f} of ${self.max_usd:.2f}; prices unverified)")

    def add(self, live_calls: int, usd: float) -> None:
        with self._lock:
            self.calls += live_calls
            self.usd += usd


def dev_ids(settings: Settings) -> set[str]:
    real = pd.read_csv(settings.manifest_path)
    syn = pd.read_csv(settings.manifest_synth_path)
    return set(real.loc[real["split"] == "dev", "scenario_id"]) | set(syn.loc[syn["split"] == "dev", "scenario_id"])


def pick_dev_ids(settings: Settings, n_real: int, n_syn_pairs: int, seed: str = "42:dev-pick", n_syn: int | None = None) -> tuple[list[str], list[str]]:
    """Seeded dev scenarios: `n_real` real (half malicious, half benign, never the attacker-address stratum) and `n_syn_pairs` whole twin pairs."""
    rng = random.Random(seed)
    real = pd.read_csv(settings.manifest_path)
    real = real[(real["split"] == "dev") & (real["stratum"] != "benign_attacker_ip")]
    half = n_real // 2
    real_ids = rng.sample(sorted(real[real["label"] == "malicious"]["scenario_id"]), half) + \
        rng.sample(sorted(real[real["label"] == "benign"]["scenario_id"]), n_real - half)
    syn = pd.read_csv(settings.manifest_synth_path)
    syn = syn[syn["split"] == "dev"]
    if n_syn is not None:  # an exact number of synthetic scenarios: whole pairs, and a single twin if the number is odd
        n_syn_pairs = (n_syn + 1) // 2
    pairs = rng.sample(sorted(syn["twin_id"].unique()), n_syn_pairs)
    syn_ids = sorted(syn[syn["twin_id"].isin(pairs)]["scenario_id"])
    return real_ids, (syn_ids[:n_syn] if n_syn is not None else syn_ids)


@dataclass
class RunReport:
    results: list[Optional[CaseResult]]
    failures: list[dict] = field(default_factory=list)
    stopped: Optional[str] = None
    elapsed_s: float = 0.0
    live_calls: int = 0
    skipped: int = 0
    resumed: int = 0

    @property
    def failed_by_kind(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.failures:
            out[f["kind"]] = out.get(f["kind"], 0) + 1
        return out

    @property
    def done(self) -> list[CaseResult]:
        return [r for r in self.results if r is not None]


def run_jobs(
    jobs: list[Job],
    client: LLMClient,
    settings: Settings,
    *,
    workers: int = 4,
    budget: Optional[Budget] = None,
    out_dirs: tuple[Path, ...] = (),
    allowed_ids: Optional[set[str]] = None,
    allow_test: bool = False,
    data_factory: Optional[Callable[[], CaseData]] = None,
    progress: Optional[Callable[[str], None]] = None,
    resume: bool = True,
) -> RunReport:
    """Run `jobs` with `workers` threads. Returns results in job order (None = skipped or failed).

    resume=True: a job whose result file already exists in the first output directory (same backend, same prompt hashes) is NOT run again; it is loaded.
    A progress file `progress.json` (completed, failed with kind, stop reason) is written there when the run ends, however it ends.
    A failed case (failed_infra / failed_format / failed_safety) is listed in `failures` with its kind and is never counted as right or wrong.
    """
    if not allow_test:
        allowed = allowed_ids if allowed_ids is not None else dev_ids(settings)
        blocked = sorted({j.scenario_id for j in jobs} - allowed)
        if blocked:
            raise TestSplitBlocked(f"{len(blocked)} job(s) name scenarios outside the dev split (e.g. {blocked[:3]}); refusing to run them.")
    budget = budget or Budget()
    if getattr(client, "gate", None) is not None:  # D33: the call limit is enforced per ATTEMPT inside the client, not once per case
        client.gate.set_run_limit(budget.max_calls)
    stop = threading.Event()
    stop_reason: list[str] = []
    local = threading.local()
    results: list[Optional[CaseResult]] = [None] * len(jobs)
    failures: list[dict] = []
    resumed = [0]
    prompts = all_prompts()
    main_dir = out_dirs[0] if out_dirs else None
    lock = threading.Lock()
    say = progress or (lambda m: None)

    def data() -> CaseData:
        if not hasattr(local, "data"):
            local.data = (data_factory or (lambda: CaseData(settings)))()
        return local.data

    def work(i: int) -> None:
        job = jobs[i]
        if stop.is_set():
            return
        if resume and main_dir is not None:
            path = Path(main_dir) / case_filename(job.scenario_id, job.system, job.ip_mode, job.corruption_level, job.context_withheld)
            if path.exists():
                try:
                    old = load_case_result(path)
                    current = {a: prompts[a].sha256 for a in AGENTS_OF[job.system]}
                    if old.meta.backend == client.backend.name and old.condition.prompt_hashes == current:
                        results[i] = old
                        with lock:
                            resumed[0] += 1
                        return
                except Exception:  # noqa: BLE001 - an unreadable old file is simply run again
                    pass
        try:
            budget.check()
            before = client.stats["live_calls"]
            res = run_case(job.scenario_id, job.system, job.ip_mode, job.corruption_level, job.context_withheld,
                           client=client, data=data(), settings=settings, replay_dir=out_dirs[0] if out_dirs else None, allow_fallback=False)
            budget.add(0, res.usage.cost_usd_total)
            budget.add(res.usage.calls - res.usage.cache_hits, 0.0)
            for d in out_dirs:
                save_case_result(res, d)
            results[i] = res
            say(f"[{i + 1}/{len(jobs)}] {job.scenario_id} {job.system} c{int(job.corruption_level * 100)}{' withheld' if job.context_withheld else ''}: "
                f"{res.final.verdict} ({'correct' if res.correct else 'wrong'}), {res.usage.calls} calls, {res.usage.cache_hits} cached")
        except (DailyQuotaExhausted, BudgetExceeded, CircuitBreakerOpen, CallLimitReached, SpendCapReached, BillingError) as e:
            with lock:
                if not stop.is_set():
                    stop_reason.append(f"{type(e).__name__}: {e}")
                stop.set()
        except Exception as e:  # noqa: BLE001 - a timeout, an SDK error or a bad reply fails THIS case; it must not crash the pool
            kind = getattr(e, "kind", "failed_infra")
            with lock:
                failures.append({"job": job, "kind": kind, "error": f"{type(e).__name__}: {str(e)[:200]}"})
            say(f"[{i + 1}/{len(jobs)}] FAILED {job.scenario_id} {job.system}: {type(e).__name__}: {str(e)[:120]}")

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(work, range(len(jobs))))
    skipped = sum(1 for i, r in enumerate(results) if r is None and not any(f["job"] == jobs[i] for f in failures))
    report = RunReport(results, failures, stop_reason[0] if stop_reason else None, time.time() - t0, client.stats["live_calls"], skipped, resumed[0])
    if main_dir is not None:
        Path(main_dir).mkdir(parents=True, exist_ok=True)
        done_files = [case_filename(j.scenario_id, j.system, j.ip_mode, j.corruption_level, j.context_withheld) for j, r in zip(jobs, results) if r is not None]
        (Path(main_dir) / "progress.json").write_text(json.dumps({
            "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "completed": done_files, "resumed_without_calls": resumed[0], "stopped": report.stopped,
            "failed_to_run": [{"scenario_id": f["job"].scenario_id, "system": f["job"].system, "corruption": f["job"].corruption_level, "withheld": f["job"].context_withheld,
                               "kind": f["kind"], "error": f["error"]} for f in failures],
            "still_to_run": [{"scenario_id": j.scenario_id, "system": j.system, "corruption": j.corruption_level, "withheld": j.context_withheld}
                             for i, j in enumerate(jobs) if results[i] is None and not any(f["job"] == j for f in failures)]}, indent=1), encoding="utf-8")
    return report
