"""Run health: classify every failed or degraded model call, log it, and keep a circuit breaker (DECISIONS D29).

Why: the final run must not silently lose or mislabel cases, and the owner has to know WHAT can go wrong, how often, and what a paid tier would and
would not fix. Every event becomes one row in `results/run_health.jsonl`.

The classes (one per row):
  rate_limit_429         per-minute request or token limit: wait (honouring retry-after) and retry; NEVER counted as an error
  quota_daily            the daily quota is gone: STOP the run cleanly, never loop
  server_500 / server_503 / deadline_504   Google's side: retry up to 3 times with backoff 5, 15, 45 s, then the case is "failed_infra"
  timeout                our side gave up waiting (hard per-call timeout): same handling as the server errors
  empty_response         the model returned nothing: same handling
  safety_block           the model refused / was blocked: not retried (the same prompt would block again)
  invalid_json_repaired  the first reply was not valid JSON, the single repair retry fixed it
  invalid_json_failed    still invalid after the repair: the case is "failed_format"
  schema_mismatch        valid JSON with the wrong fields (repair is tried once as well)
  other                  anything else, with the raw message kept (nothing is hidden)
"""
from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

from .limits import DailyQuotaExhausted, classify_quota_error

CLASSES = (
    "rate_limit_429", "quota_daily", "server_500", "server_503", "deadline_504", "timeout", "empty_response", "safety_block",
    "invalid_json_repaired", "invalid_json_failed", "schema_mismatch", "other",
)
BACKOFF_S = (5.0, 15.0, 45.0)  # waits before retry 1, 2, 3 for server errors and timeouts
MAX_RATE_WAITS = 12  # per call: a per-minute 429 is waited out, but not forever


class InfraError(RuntimeError):
    """A call kept failing on the infrastructure side (server error, timeout, empty reply) after all retries: the case is `failed_infra`."""

    def __init__(self, cls: str, status: Optional[int], text: str) -> None:
        super().__init__(f"{cls}{f' ({status})' if status else ''}: {text}")
        self.cls, self.status = cls, status


class SafetyBlocked(RuntimeError):
    """The model blocked or refused the request. Not retried."""


class CircuitBreakerOpen(RuntimeError):
    """The breaker tripped 3 times in a row: the service is not recovering, so the run stops and reports."""


@dataclass
class ErrorInfo:
    cls: str
    status: Optional[int]
    retry_after_s: Optional[float]
    text: str


def _status(exc: BaseException, text: str) -> Optional[int]:
    for attr in ("code", "status_code"):
        v = getattr(exc, attr, None)
        if isinstance(v, int) and 100 <= v < 600:
            return v
    m = re.search(r"\b([45]\d\d)\b", text[:80])  # only near the start: "500 tokens" later in a message is not a status
    return int(m.group(1)) if m else None


def classify_error(exc: BaseException) -> ErrorInfo:
    text = f"{type(exc).__name__}: {exc}"
    low = text.lower()
    status = _status(exc, f"{exc}")
    if isinstance(exc, SafetyBlocked):
        return ErrorInfo("safety_block", status, None, text)
    if isinstance(exc, DailyQuotaExhausted):
        return ErrorInfo("quota_daily", status, None, text)
    from .ledger import is_billing_error  # local import: ledger.py does not import this module, but keep the dependency one-way and lazy

    if is_billing_error(status, text):  # D40: HTTP 402 / "prepayment credits are depleted" is a BILLING stop, not a per-minute rate limit (it used to be labelled rate_limit_429)
        return ErrorInfo("billing_error", status, None, text)
    hit = classify_quota_error(exc)
    if hit is not None:
        return ErrorInfo("quota_daily" if hit.kind == "per_day" else "rate_limit_429", status or 429, hit.retry_after_s, text)
    if status == 500 or ("internal" in low and "error" in low):
        return ErrorInfo("server_500", status or 500, None, text)
    if status == 503 or "unavailable" in low or "overloaded" in low:
        return ErrorInfo("server_503", status or 503, None, text)
    if status == 504 or "deadline" in low:
        return ErrorInfo("deadline_504", status or 504, None, text)
    if isinstance(exc, TimeoutError) or "timed out" in low or "timeout" in low:
        return ErrorInfo("timeout", status, None, text)
    if "empty response" in low:
        return ErrorInfo("empty_response", status, None, text)
    if any(k in low for k in ("safety", "blocked", "prohibited", "recitation")):
        return ErrorInfo("safety_block", status, None, text)
    return ErrorInfo("other", status, None, text)


class HealthLog:
    """Thread-safe append-only JSONL log: one row per event (docs/RUN_HEALTH.md is generated from it)."""

    FIELDS = ("ts", "scenario_id", "system", "agent", "class", "http_status", "raw_error", "attempt", "retry_delay_s", "recovered",
              "in_tokens_wasted", "out_tokens_wasted", "cache_hit", "model")

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, **row: Any) -> dict:
        row.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        row["raw_error"] = (row.get("raw_error") or "")[:300]
        full = {k: row.get(k) for k in self.FIELDS}
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(full) + "\n")
        return full

    @staticmethod
    def read(path: Path | str) -> list[dict]:
        p = Path(path)
        return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()] if p.exists() else []


class CircuitBreaker:
    """5 consecutive failed calls -> pause 5 minutes (all threads wait); the next call is a probe; if it fails the breaker trips again;
    3 trips in a row -> CircuitBreakerOpen (stop the run). Any success resets everything. A per-minute 429 is not a failure."""

    def __init__(self, threshold: int = 5, pause_s: float = 300.0, max_trips: int = 3, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic, on_trip: Optional[Callable[[int, float], None]] = None) -> None:
        self.threshold, self.pause_s, self.max_trips = threshold, pause_s, max_trips
        self._sleep, self._clock, self.on_trip = sleep, clock, on_trip
        self.consecutive = 0
        self.trips = 0
        self.half_open = False
        self._paused_until = 0.0
        self._lock = threading.Lock()

    def before_call(self) -> None:
        with self._lock:
            wait = self._paused_until - self._clock()
        if wait > 0:
            self._sleep(wait)

    def record(self, success: bool) -> None:
        with self._lock:
            if success:
                self.consecutive, self.trips, self.half_open = 0, 0, False
                return
            self.consecutive += 1
            if self.half_open or self.consecutive >= self.threshold:
                self.trips += 1
                if self.trips >= self.max_trips:
                    raise CircuitBreakerOpen(f"circuit breaker tripped {self.trips} times in a row: the service is not recovering; stopping the run")
                self._paused_until = self._clock() + self.pause_s
                self.half_open, self.consecutive = True, 0
                if self.on_trip:
                    self.on_trip(self.trips, self.pause_s)
