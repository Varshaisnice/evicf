"""LLMClient: cache + retry/backoff + pacing + JSON parsing with one repair attempt.

Every agent in the pipeline should call `client.complete_json(...)` with a `tag` (the
scenario id) so per-scenario token cost can be reported.
"""
from __future__ import annotations

import json
import random
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Optional, TypeVar

from ..config import Settings
from .backends import Backend, GeminiBackend, MockBackend, OllamaBackend, SystemInstructionUnsupported
from .cache import LLMCache, make_key
from .health import BACKOFF_S, MAX_RATE_WAITS, CircuitBreaker, CircuitBreakerOpen, HealthLog, InfraError, SafetyBlocked, classify_error
from .ledger import AttemptLog, BillingError, CallGate, is_billing_error
from .limits import DailyCounter, DailyQuotaExhausted, QuotaHit, RateLimiter, classify_quota_error, estimate_tokens

T = TypeVar("T")


@dataclass
class CallInfo:
    """What one call cost. The pipeline turns these into `call_finished` events (tokens, latency, cache hit)."""

    cache_hit: bool
    in_tokens: int
    out_tokens: int
    latency_s: float
    model: str
    reasoning_tokens: int = 0  # hidden-reasoning part of out_tokens


class LLMOutputError(RuntimeError):
    """Model reply could not be parsed/validated even after a repair attempt."""


def _loads_lenient(text: str) -> Any:
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t, flags=re.IGNORECASE)
    try:
        return json.loads(t)
    except json.JSONDecodeError:
        m = re.search(r"(\{.*\}|\[.*\])", t, flags=re.DOTALL)
        if not m:
            raise
        return json.loads(m.group(1))


class LLMClient:
    def __init__(
        self,
        backend: Backend,
        cache: LLMCache,
        temperature: float = 0.0,
        min_interval_s: float = 0.0,
        max_retries: int = 5,
        sleep: Callable[[float], None] = time.sleep,
        limiter: Optional[Any] = None,  # RateLimiter (requests/min) or QuotaLimiter (requests AND tokens per minute)
        counter: Optional[DailyCounter] = None,
        expected_out_tokens: int = 800,
        health: Optional[HealthLog] = None,
        breaker: Optional[CircuitBreaker] = None,
        gate: Optional[CallGate] = None,
        attempt_log: Optional[AttemptLog] = None,
    ) -> None:
        """`limiter` (shared by all threads) and `counter` (daily, on disk) are the free-tier guard rails; `health` logs every failed or degraded
        call and `breaker` pauses/stops after repeated failures (DECISIONS D29). All four are optional."""
        self.backend = backend
        self.cache = cache
        self.temperature = temperature
        self.min_interval_s = min_interval_s
        self.max_retries = max_retries
        self._sleep = sleep
        self._last_live_call = 0.0
        self.limiter, self.counter, self.expected_out_tokens = limiter, counter, expected_out_tokens
        self.health, self.breaker = health, breaker
        self.gate, self.attempt_log = gate, attempt_log  # D33: every attempt is reserved BEFORE it is sent, and logged
        self._tls = threading.local()  # per-thread call records, so parallel cases cannot mix up each other's token counts
        self._stats_lock = threading.Lock()
        self.stats = {"live_calls": 0, "cache_hits": 0, "in_tokens": 0, "out_tokens": 0, "reasoning_tokens": 0, "rate_limit_wait_s": 0.0}
        self.quota_events: list[QuotaHit] = []  # every 429 seen, classified (per_minute / tokens_per_minute / per_day)

    @property
    def calls(self) -> list[CallInfo]:
        """Calls made by THIS thread (the pipeline slices it to account for one case)."""
        if not hasattr(self._tls, "calls"):
            self._tls.calls = []
        return self._tls.calls

    @property
    def context(self) -> dict:
        """Who is calling (scenario, system, agent), set by the pipeline per call; only used to label health-log rows. Per thread."""
        return getattr(self._tls, "context", {})

    @context.setter
    def context(self, value: dict) -> None:
        self._tls.context = value

    def _health(self, row: dict) -> None:
        if self.health is not None:
            self.health.log(**{**self.context, "model": self.backend.model, **row})

    @property
    def last_text(self) -> str:
        return getattr(self._tls, "last_text", "")

    @last_text.setter
    def last_text(self, value: str) -> None:
        self._tls.last_text = value

    def _count(self, **kw: float) -> None:
        with self._stats_lock:
            for k, v in kw.items():
                self.stats[k] += v

    # ---- raw text -----------------------------------------------------------------------
    def complete(
        self,
        prompt: str,
        *,
        system: str = "",
        tag: str = "",
        json_mode: bool = False,
        sample_id: int = 0,
        temperature: Optional[float] = None,
    ) -> str:
        temp = self.temperature if temperature is None else temperature
        key = make_key(self.backend.name, self.backend.model, system, prompt, temp, json_mode, sample_id)
        hit = self.cache.get(key)
        if hit is not None:
            self.cache.log_call(tag, key, True, hit.in_tokens, hit.out_tokens, 0.0, hit.model, hit.reasoning_tokens)
            self.calls.append(CallInfo(True, hit.in_tokens, hit.out_tokens, 0.0, hit.model, hit.reasoning_tokens))
            self.last_text = hit.text
            self._count(cache_hits=1)
            return hit.text

        resp, latency = self._live_call(system, prompt, temp, json_mode)
        rt = getattr(resp, "reasoning_tokens", 0)
        self.cache.put(key, resp.text, resp.in_tokens, resp.out_tokens, self.backend.model, rt)
        self.cache.log_call(tag, key, False, resp.in_tokens, resp.out_tokens, latency, self.backend.model, rt)
        self.calls.append(CallInfo(False, resp.in_tokens, resp.out_tokens, latency, self.backend.model, rt))
        self.last_text = resp.text
        self._count(live_calls=1, in_tokens=resp.in_tokens, out_tokens=resp.out_tokens, reasoning_tokens=rt)
        return resp.text

    # ---- validated JSON -----------------------------------------------------------------
    def complete_json(
        self,
        prompt: str,
        parse: Callable[[Any], T],
        *,
        system: str = "",
        tag: str = "",
        sample_id: int = 0,
        max_repairs: int = 1,
    ) -> T:
        """`parse` turns the decoded JSON into your typed object, e.g. `MyModel.model_validate`.
        Any ValueError/TypeError/KeyError (pydantic's ValidationError is a ValueError) triggers
        one repair attempt with the error message appended to the prompt."""
        attempt_prompt, last_err, bad = prompt, None, []
        for i in range(max_repairs + 1):
            text = self.complete(attempt_prompt, system=system, tag=tag, json_mode=True, sample_id=sample_id)
            info = self.calls[-1]
            try:
                obj = _loads_lenient(text)
            except ValueError as e:
                cls, err = "invalid_json", e  # not JSON at all
            else:
                try:
                    result = parse(obj)
                except (ValueError, TypeError, KeyError) as e:
                    cls, err = "schema_mismatch", e  # valid JSON, wrong fields
                else:
                    for row in bad:  # the repair worked: every earlier bad reply of this call is "recovered"
                        self._health({**row, "class": "invalid_json_repaired" if row["class"] == "invalid_json" else row["class"], "recovered": True})
                    return result
            last_err = err
            bad.append({"class": cls, "http_status": None, "raw_error": f"{type(err).__name__}: {err}", "attempt": i + 1, "retry_delay_s": 0.0,
                        "in_tokens_wasted": info.in_tokens, "out_tokens_wasted": info.out_tokens, "cache_hit": info.cache_hit})
            attempt_prompt = (
                f"{prompt}\n\nYour previous reply was invalid: {str(err)[:300]}\n"
                "Reply again with ONLY valid JSON matching the required schema."
            )
        for row in bad:
            self._health({**row, "class": "invalid_json_failed" if row["class"] == "invalid_json" else row["class"], "recovered": False})
        raise LLMOutputError(f"invalid model output after {max_repairs + 1} attempts: {last_err}") from last_err

    # ---- internals ----------------------------------------------------------------------
    def _live_call(self, system: str, prompt: str, temp: float, json_mode: bool):
        """One model call with the D29 handling rules.

        per-minute 429  -> wait (retry-after if given) and retry; not an error, does not use up the retries
        daily quota     -> DailyQuotaExhausted (stop the run; never retried)
        500/503/504, timeout, empty reply, anything else -> retry up to 3 times with backoff 5, 15, 45 s, then InfraError (case = failed_infra)
        safety block    -> SafetyBlocked (not retried)
        Every event is written to the health log with whether the call finally recovered.
        """
        events: list[dict] = []

        def flush(recovered: bool) -> None:
            for ev in events:
                self._health({**ev, "recovered": recovered if ev["class"] != "rate_limit_429" else True})
            events.clear()

        rate_waits, failures, attempt = 0, 0, 0
        retries_allowed = min(self.max_retries, len(BACKOFF_S))
        while True:
            attempt += 1
            if self.breaker is not None:
                self.breaker.before_call()
            if self.limiter is not None:  # one shared per-minute budget (requests, and tokens if a QuotaLimiter) for every worker
                est = estimate_tokens(system, prompt, self.expected_out_tokens)
                self._count(rate_limit_wait_s=self.limiter.acquire(est) if hasattr(self.limiter, "settle") else self.limiter.acquire())
            else:
                wait = self.min_interval_s - (time.time() - self._last_live_call)
                if wait > 0:
                    self._sleep(wait)
            est_cost = 0.0
            if self.gate is not None:  # D33: reserve BEFORE sending; one reservation per attempt, shared by all workers (raises CallLimitReached / SpendCapReached)
                est_total = estimate_tokens(system, prompt, self.expected_out_tokens)
                est_cost = self.gate.cost_of(max(0, est_total - self.expected_out_tokens), self.expected_out_tokens)
                self.gate.reserve(est_cost)
            if self.counter is not None:
                try:
                    self.counter.reserve()  # raises DailyQuotaExhausted at the daily limit: never retried, never silent
                except DailyQuotaExhausted as e:
                    if self.gate is not None:
                        self.gate.release(est_cost, sent=False)
                    events.append({"class": "quota_daily", "http_status": None, "raw_error": str(e), "attempt": attempt, "retry_delay_s": None})
                    flush(False)
                    raise
            t0 = time.time()
            pending: Optional[float] = est_cost if self.gate is not None else None  # pre-charge not yet settled or released
            logged = False  # has this attempt already been written to the attempt log?
            try:
                resp = self.backend.generate(system, prompt, temp, json_mode)
                self._last_live_call = time.time()
                if hasattr(self.limiter, "settle"):
                    self.limiter.settle(resp.in_tokens + resp.out_tokens)  # real usage; out_tokens already includes hidden reasoning
                actual = self.gate.settle(pending, resp.in_tokens, resp.out_tokens) if pending is not None else 0.0
                pending = None
                logged = True
                self._attempt(attempt, "ok" if resp.text.strip() else "empty_response", t0, resp.in_tokens, resp.out_tokens, resp.reasoning_tokens, actual)
                if not resp.text.strip():
                    raise RuntimeError("empty response")
                if self.breaker is not None:
                    self.breaker.record(True)
                flush(True)
                return resp, time.time() - t0
            except SystemInstructionUnsupported:
                if pending is not None:
                    self.gate.release(pending)
                self._attempt(attempt, "system_instruction_unsupported", t0)
                continue  # the backend switched to inlining the system text; try again (counted as another attempt)
            except CircuitBreakerOpen:
                flush(False)
                raise
            except Exception as e:  # noqa: BLE001 - provider SDKs raise many types
                self._last_live_call = time.time()
                info = classify_error(e)
                if pending is not None:  # failed before it was billed: give the pre-charge back (the attempt itself stays counted)
                    self.gate.release(pending)
                if not logged:
                    self._attempt(attempt, info.cls, t0)
                ev = {"class": info.cls, "http_status": info.status, "raw_error": info.text, "attempt": attempt, "retry_delay_s": None}
                events.append(ev)
                if is_billing_error(info.status, info.text):  # D34: the prepaid balance is empty (or a billing problem): stop, never retry
                    ev["class"] = "other"
                    flush(False)
                    raise BillingError(f"billing/balance problem reported by the API (HTTP {info.status}): {info.text[:300]}") from e
                hit = classify_quota_error(e)
                if hit is not None:
                    self.quota_events.append(hit)
                if info.cls == "quota_daily":  # the API itself says today's quota is gone: stop for the day, loudly
                    flush(False)
                    if self.counter is not None:
                        self.counter.mark_exhausted()
                    raise DailyQuotaExhausted(f"The API reports the DAILY quota is exhausted: {info.text[:300]}") from e
                if info.cls == "rate_limit_429":  # wait it out: not an error, does not use up the retries, does not feed the breaker
                    rate_waits += 1
                    if rate_waits > MAX_RATE_WAITS:
                        flush(False)
                        raise InfraError("rate_limit_429", 429, f"still rate limited after {MAX_RATE_WAITS} waits") from e
                    ev["retry_delay_s"] = info.retry_after_s or 60.0
                    self._sleep(ev["retry_delay_s"] + random.uniform(0, 1))
                    continue
                try:
                    if self.breaker is not None:
                        self.breaker.record(False)
                except CircuitBreakerOpen:
                    flush(False)
                    raise
                if info.cls == "safety_block":
                    flush(False)
                    raise SafetyBlocked(info.text[:300]) from e
                failures += 1
                if failures > retries_allowed:
                    flush(False)
                    raise InfraError(info.cls, info.status, info.text[:240]) from e
                ev["retry_delay_s"] = BACKOFF_S[failures - 1]
                self._sleep(ev["retry_delay_s"])

    def _attempt(self, attempt: int, outcome: str, t0: float, in_tokens: int = 0, out_tokens: int = 0, reasoning: int = 0, est_usd: float = 0.0) -> None:
        """One line in the attempt log for an attempt that was actually sent (the real call log; reconciled with the daily counter)."""
        if self.attempt_log is None:
            return
        day = self.counter._today() if self.counter is not None else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self.attempt_log.log(day, scenario_id=self.context.get("scenario_id"), system=self.context.get("system"), agent=self.context.get("agent"), attempt=attempt,
                             outcome=outcome, in_tokens=in_tokens, out_tokens=out_tokens, reasoning_tokens=reasoning, latency_s=round(time.time() - t0, 2),
                             est_usd=round(est_usd, 6), model=self.backend.model)


def make_client(settings: Settings | None = None, cache: LLMCache | None = None) -> LLMClient:
    s = settings or Settings()
    limiter = counter = None
    if s.backend == "gemini":
        backend: Backend = GeminiBackend(s.model, timeout_s=s.call_timeout_s)
        from .limits import QuotaLimiter

        limiter = QuotaLimiter(s.rpm_cap(), s.tpm_cap())  # shared across all workers; 85% of the model's limits
        counter = DailyCounter(s.counter_path(), s.effective_daily_cap())  # per model; fails loudly at 90% of the daily limit (no local cap when billing is on)
    elif s.backend == "ollama":
        backend = OllamaBackend(s.model, s.ollama_url)
    elif s.backend == "mock":
        backend = MockBackend()
    else:
        raise ValueError(f"unknown backend {s.backend!r} (use gemini | ollama | mock)")
    return LLMClient(
        backend,
        cache or LLMCache(s.cache_path),
        temperature=s.temperature,
        min_interval_s=0.0 if limiter is not None else (s.min_interval_s if s.backend == "gemini" else 0.0),
        max_retries=s.max_retries,
        limiter=limiter,
        counter=counter,
        expected_out_tokens=s.expected_out_tokens,
        health=HealthLog(s.health_path) if s.backend == "gemini" else None,
        breaker=CircuitBreaker() if s.backend == "gemini" else None,
        gate=CallGate(s.spend_ledger_path, s.price_in_per_m, s.price_out_per_m,
                      spend_cap_usd=(s.billing().get("pause_spend_usd") if s.billing().get("billing_enabled") else None)) if s.backend == "gemini" else None,
        attempt_log=AttemptLog(s.attempt_log_path) if s.backend == "gemini" else None,
    )
