"""The call gate, the spend ledger and the attempt log (DECISIONS D33).

Why this exists: on 2026-10-31 a run meant to stop at 250 live calls stopped at 258, because the stop was checked once per CASE (a case makes
several calls, four cases run at once, and format-repair retries are extra calls). The fix is to count a call BEFORE it is sent, once per
attempt (a retry is another attempt, every worker shares one gate):

  CallGate.reserve()  - called by the client right before each send. Raises CallLimitReached when this run's call limit is used up, or
                        SpendCapReached when estimated spend (money already settled + a pre-charge for calls still in flight) would pass the cap.
  CallGate.settle()   - after the reply: replaces the pre-charge with the real cost (tokens x the unverified prices).
  CallGate.release()  - the call failed before it was billed: gives the pre-charge back.
  AttemptLog          - one JSON line per attempt actually sent (also the failed ones). `reconcile_day` compares that log with the daily counter.

All money figures are ESTIMATES from unverified prices.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


class CallLimitReached(RuntimeError):
    """This run's own call limit is used up (set by the caller, for example 'stop at 250 today'). Not an error of the service."""


class SpendCapReached(RuntimeError):
    """Estimated spend (settled + pre-charged in flight) would pass the cap. The run pauses with progress saved."""


class BillingError(RuntimeError):
    """The provider refused because of money (HTTP 402, or a message such as 'prepayment credits are depleted'). The run pauses with progress saved; it is never retried."""


BILLING_MARKERS = ("payment required", "prepayment", "credits are depleted", "insufficient balance", "out of credit", "no remaining credit", "account balance")


def is_billing_error(status: int | None, text: str) -> bool:
    """402, or a message that is about the money balance. (The plain phrase 'billing details' is NOT used: Google puts it in ordinary rate-limit messages too.)"""
    low = (text or "").lower()
    return status == 402 or any(m in low for m in BILLING_MARKERS)


class CallGate:
    def __init__(
        self,
        ledger_path: Path | str | None = None,
        price_in_per_m: float = 0.30,
        price_out_per_m: float = 2.50,
        spend_cap_usd: Optional[float] = None,
        run_limit: Optional[int] = None,
    ) -> None:
        self.ledger_path = Path(ledger_path) if ledger_path else None
        self.price_in, self.price_out = price_in_per_m, price_out_per_m
        self.spend_cap_usd = spend_cap_usd
        self.run_limit = run_limit
        self._lock = threading.Lock()
        self.reserved = 0  # attempts reserved by this process since the last set_run_limit
        self._pending = 0.0  # pre-charge of calls in flight
        self._ledger = self._read()

    # -- persistence (spend since billing was switched on)
    def _read(self) -> dict:
        if self.ledger_path and self.ledger_path.exists():
            try:
                return json.loads(self.ledger_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        return {"total_usd": 0.0, "billed_calls": 0, "in_tokens": 0, "out_tokens": 0}

    def _write(self) -> None:
        if self.ledger_path:
            self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.ledger_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._ledger), encoding="utf-8")
            os.replace(tmp, self.ledger_path)

    # -- use
    def set_run_limit(self, n: Optional[int]) -> None:
        """From now on at most `n` more attempts may be sent by this process (None = no limit)."""
        with self._lock:
            self.run_limit, self.reserved = n, 0

    def cost_of(self, in_tokens: float, out_tokens: float) -> float:
        return in_tokens / 1e6 * self.price_in + out_tokens / 1e6 * self.price_out

    def spend(self) -> float:
        """Estimated money spent so far (settled calls only)."""
        with self._lock:
            return float(self._ledger["total_usd"])

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {**self._ledger, "pending_usd": round(self._pending, 6), "cap_usd": self.spend_cap_usd, "reserved_this_run": self.reserved, "run_limit": self.run_limit}

    def reserve(self, est_cost: float = 0.0) -> None:
        with self._lock:
            if self.run_limit is not None and self.reserved >= self.run_limit:
                raise CallLimitReached(f"this run's call limit is used up ({self.reserved} of {self.run_limit} attempts sent)")
            if self.spend_cap_usd is not None and self._ledger["total_usd"] + self._pending + est_cost > self.spend_cap_usd:
                raise SpendCapReached(f"estimated spend ${self._ledger['total_usd']:.4f} (+${self._pending + est_cost:.4f} in flight) would pass the cap of "
                                      f"${self.spend_cap_usd:.2f} (estimated from unverified prices)")
            self.reserved += 1
            self._pending += est_cost

    def release(self, est_cost: float = 0.0, sent: bool = True) -> None:
        """Give the pre-charge back. `sent=False`: the attempt never left (the counter refused it), so it does not count as an attempt either."""
        with self._lock:
            self._pending = max(0.0, self._pending - est_cost)
            if not sent:
                self.reserved = max(0, self.reserved - 1)

    def settle(self, est_cost: float, in_tokens: int, out_tokens: int) -> float:
        with self._lock:
            self._pending = max(0.0, self._pending - est_cost)
            actual = self.cost_of(in_tokens, out_tokens)
            self._ledger["total_usd"] = float(self._ledger["total_usd"]) + actual
            self._ledger["billed_calls"] += 1
            self._ledger["in_tokens"] += in_tokens
            self._ledger["out_tokens"] += out_tokens
            self._write()
            return actual


class AttemptLog:
    """Append-only JSONL, one line per attempt that was actually sent (ok or failed). This is the real call log."""

    FIELDS = ("ts", "day_pt", "scenario_id", "system", "agent", "attempt", "outcome", "in_tokens", "out_tokens", "reasoning_tokens", "latency_s", "est_usd", "model")

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, day_pt: str, **row: Any) -> None:
        row.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="seconds"))
        full = {k: row.get(k) for k in self.FIELDS}
        full["day_pt"] = day_pt
        with self._lock, open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(full) + "\n")

    @staticmethod
    def read(path: Path | str) -> list[dict]:
        p = Path(path)
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def reconcile_day(counter: Any, attempt_path: Path | str, model: str | None = None) -> dict[str, Any]:
    """Compare the daily counter with the attempt log for the same Pacific day. `difference` should be 0 (a hard kill mid-call can leave the counter
    ahead by at most the number of calls that were in flight)."""
    day = counter._today()
    rows = [r for r in AttemptLog.read(attempt_path) if r.get("day_pt") == day and (model is None or r.get("model") == model)]
    used = counter.used()
    return {"day_pt": day, "counter_used": used, "attempt_log_rows": len(rows), "difference": used - len(rows),
            "ok": used == len(rows)}
