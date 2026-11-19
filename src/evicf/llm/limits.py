"""Free-tier guard rails: a shared per-minute rate limiter, a persistent daily call counter, and 429 classification.

Why these exist (DECISIONS D25). The free tier of gemini-3.5-flash-lite allows 15 requests/min, 250K tokens/min and 500 requests/day
(daily reset around midnight Pacific). Parallel workers only hide latency; they cannot beat the per-minute limit, so ALL workers share
ONE `RateLimiter` (default 13/min, a margin below 15). The `DailyCounter` is stored on disk, so it survives restarts and several scripts
in one day; it stops every live call at 450 and FAILS LOUDLY (`DailyQuotaExhausted`) instead of retrying into 429 errors.
Every API attempt counts, including retries, because a rejected request may still count against the quota.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Optional
from zoneinfo import ZoneInfo

PACIFIC = ZoneInfo("America/Los_Angeles")  # the free-tier daily quota resets at midnight Pacific time


class DailyQuotaExhausted(RuntimeError):
    """The daily live-call limit is used up. Never retried: stop and tell the owner."""


@dataclass
class QuotaHit:
    """A 429 / quota error, classified. `kind` says WHICH quota: per_minute | tokens_per_minute | per_day | unknown."""

    kind: str
    message: str
    retry_after_s: Optional[float] = None
    at: float = 0.0


_RETRY = re.compile(r"(?:retryDelay['\"]?\s*:\s*['\"]?|retry in\s+)(\d+(?:\.\d+)?)\s*s", re.I)


def classify_quota_error(exc: BaseException) -> Optional[QuotaHit]:
    """Return a QuotaHit when `exc` looks like a rate/quota rejection, else None. Which quota is read from the error text."""
    text = str(exc)
    low = text.lower()
    if not ("429" in text or "resource_exhausted" in low or "quota" in low or "rate limit" in low):
        return None
    if "perday" in low or "per day" in low or "daily" in low or "requestsperday" in low:
        kind = "per_day"
    elif "token" in low and ("perminute" in low or "per minute" in low):
        kind = "tokens_per_minute"
    elif "perminute" in low or "per minute" in low or "rpm" in low:
        kind = "per_minute"
    else:
        kind = "unknown"
    m = _RETRY.search(text)
    return QuotaHit(kind, text[:300], float(m.group(1)) if m else None, time.time())


class RateLimiter:
    """At most `max_per_minute` acquisitions in any sliding window of `window_s` seconds, shared across threads."""

    def __init__(self, max_per_minute: int, window_s: float = 61.0, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if max_per_minute < 1:
            raise ValueError("max_per_minute must be at least 1")
        self.max, self.window, self._clock, self._sleep = max_per_minute, window_s, clock, sleep
        self._times: deque[float] = deque()
        self._lock = threading.Lock()

    def acquire(self) -> float:
        """Block until a request may be sent. Returns the seconds waited."""
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                while self._times and now - self._times[0] >= self.window:
                    self._times.popleft()
                if len(self._times) < self.max:
                    self._times.append(now)
                    return waited
                wait = self._times[0] + self.window - now
            wait = max(wait, 0.01)
            self._sleep(wait)
            waited += wait


class DailyCounter:
    """Live API calls made today (Pacific day), persisted in a small JSON file and safe across threads."""

    def __init__(self, path: Path | str, limit: int = 450, now: Callable[[], datetime] | None = None) -> None:
        self.path, self.limit = Path(path), limit
        self._now = now or (lambda: datetime.now(PACIFIC))
        self._lock = threading.Lock()

    # -- storage
    def _today(self) -> str:
        return self._now().astimezone(PACIFIC).strftime("%Y-%m-%d")

    def _load(self) -> dict:
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            d = {}
        if d.get("date_pt") != self._today():
            d = {"date_pt": self._today(), "count": 0}
        return d

    def _save(self, d: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        os.replace(tmp, self.path)

    # -- use
    def used(self) -> int:
        with self._lock:
            return int(self._load()["count"])

    def remaining(self) -> int:
        return max(0, self.limit - self.used())

    def reset_at(self) -> str:
        n = self._now().astimezone(PACIFIC)
        nxt = (n + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return nxt.strftime("%Y-%m-%d %H:%M %Z")

    def reset_at_ist(self) -> str:
        """The same reset moment (midnight Pacific) in Indian Standard Time."""
        n = self._now().astimezone(PACIFIC)
        nxt = (n + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return nxt.astimezone(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m-%d %H:%M IST")

    def status_line(self) -> str:
        u = self.used()
        return f"live calls today (Pacific day {self._today()}): {u} used, {max(0, self.limit - u)} remaining of {self.limit} (resets {self.reset_at()})"

    def reserve(self) -> int:
        """Count one live call BEFORE it is sent. Raises DailyQuotaExhausted at the limit. Returns calls remaining after this one."""
        with self._lock:
            d = self._load()
            if d["count"] >= self.limit:
                raise DailyQuotaExhausted(
                    f"Daily live-call limit reached: {d['count']} of {self.limit} used on Pacific day {d['date_pt']}. "
                    f"No more live calls today; the counter resets {self.reset_at()}.")
            d["count"] += 1
            self._save(d)
            return self.limit - d["count"]

    def mark_exhausted(self) -> None:
        """The API itself said the daily quota is gone: stop everything for the rest of the Pacific day."""
        with self._lock:
            d = self._load()
            d["count"] = max(d["count"], self.limit)
            self._save(d)


def estimate_tokens(system: str, prompt: str, expected_out: int) -> int:
    """Cheap token estimate BEFORE a call: about 1 token per 3 characters of input (conservative) plus the expected output."""
    return (len(system) + len(prompt)) // 3 + expected_out


class QuotaLimiter:
    """Requests per minute AND tokens per minute, shared by all threads, as one sliding window.

    `acquire(est_tokens)` blocks until BOTH budgets have room, books the estimate, and returns the seconds waited. `settle(actual)` then
    replaces the estimate (for the calling thread's last acquire) with the real token count, hidden reasoning included. A request larger
    than the whole token budget is let through when the window is empty (otherwise it would wait forever).
    """

    def __init__(self, rpm: int, tpm: int, window_s: float = 61.0, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if rpm < 1 or tpm < 1:
            raise ValueError("rpm and tpm must be at least 1")
        self.rpm, self.tpm, self.window, self._clock, self._sleep = rpm, tpm, window_s, clock, sleep
        self._entries: deque[list] = deque()  # [time, tokens]
        self._lock = threading.Lock()
        self._tls = threading.local()

    def _purge(self, now: float) -> None:
        while self._entries and now - self._entries[0][0] >= self.window:
            self._entries.popleft()

    def acquire(self, est_tokens: int = 0) -> float:
        waited = 0.0
        while True:
            with self._lock:
                now = self._clock()
                self._purge(now)
                used = sum(e[1] for e in self._entries)
                fits_requests = len(self._entries) < self.rpm
                fits_tokens = used + est_tokens <= self.tpm or not self._entries
                if fits_requests and fits_tokens:
                    entry = [now, est_tokens]
                    self._entries.append(entry)
                    self._tls.entry = entry
                    return waited
                wait = 0.0
                if not fits_requests:
                    wait = max(wait, self._entries[0][0] + self.window - now)
                if not fits_tokens:
                    freed = used
                    for e in self._entries:  # the earliest moment enough tokens leave the window
                        freed -= e[1]
                        if freed + est_tokens <= self.tpm:
                            wait = max(wait, e[0] + self.window - now)
                            break
            wait = max(wait, 0.01)
            self._sleep(wait)
            waited += wait

    def settle(self, actual_tokens: int) -> None:
        entry = getattr(self._tls, "entry", None)
        if entry is not None:
            with self._lock:
                entry[1] = actual_tokens
            self._tls.entry = None

    def tokens_in_window(self) -> int:
        with self._lock:
            self._purge(self._clock())
            return sum(e[1] for e in self._entries)
