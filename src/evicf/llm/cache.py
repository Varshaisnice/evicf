"""SQLite-backed LLM response cache + per-call usage log.

Two tables:
  responses : key -> text + token counts (the cache itself)
  call_log  : one row per call, hit or miss, tagged (e.g. with the scenario id)

Why log hits too? For the paper's 'token cost per scenario' metric you want the cost the
METHOD needs (all calls), not just what you happened to pay this run (misses only). The
summary reports both: `*_total` and `*_billed`.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS responses (
    key        TEXT PRIMARY KEY,
    text       TEXT NOT NULL,
    in_tokens  INTEGER NOT NULL,
    out_tokens INTEGER NOT NULL,
    model      TEXT NOT NULL,
    created_at REAL NOT NULL,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS call_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    tag        TEXT NOT NULL,
    key        TEXT NOT NULL,
    hit        INTEGER NOT NULL,
    in_tokens  INTEGER NOT NULL,
    out_tokens INTEGER NOT NULL,
    latency_s  REAL NOT NULL,
    model      TEXT NOT NULL,
    ts         REAL NOT NULL,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_call_log_tag ON call_log(tag);
"""


def make_key(
    backend: str,
    model: str,
    system: str,
    prompt: str,
    temperature: float,
    json_mode: bool,
    sample_id: int = 0,
) -> str:
    """Deterministic key. `sample_id` lets you deliberately draw different samples at temp>0."""
    payload = json.dumps(
        [backend, model, system, prompt, round(temperature, 4), bool(json_mode), int(sample_id)],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class CacheEntry:
    text: str
    in_tokens: int
    out_tokens: int
    model: str
    reasoning_tokens: int = 0


class LLMCache:
    def __init__(self, path: str | Path = ":memory:") -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(_SCHEMA)
            for table in ("responses", "call_log"):  # migrate a database created before reasoning_tokens existed
                cols = {r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")}
                if "reasoning_tokens" not in cols:
                    self._conn.execute(f"ALTER TABLE {table} ADD COLUMN reasoning_tokens INTEGER NOT NULL DEFAULT 0")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()  # Windows cannot delete an SQLite file that is still open

    def get(self, key: str) -> Optional[CacheEntry]:
        with self._lock:
            row = self._conn.execute(
                "SELECT text, in_tokens, out_tokens, model, reasoning_tokens FROM responses WHERE key=?", (key,)
            ).fetchone()
        return CacheEntry(*row) if row else None

    def put(self, key: str, text: str, in_tokens: int, out_tokens: int, model: str, reasoning_tokens: int = 0) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO responses (key, text, in_tokens, out_tokens, model, created_at, reasoning_tokens) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key, text, in_tokens, out_tokens, model, time.time(), reasoning_tokens),
            )
            self._conn.commit()

    def log_call(
        self, tag: str, key: str, hit: bool, in_tokens: int, out_tokens: int, latency_s: float, model: str, reasoning_tokens: int = 0
    ) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO call_log (tag, key, hit, in_tokens, out_tokens, latency_s, model, ts, reasoning_tokens) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (tag, key, int(hit), in_tokens, out_tokens, latency_s, model, time.time(), reasoning_tokens),
            )
            self._conn.commit()

    def usage_summary(self, tag: Optional[str] = None) -> dict[str, Any]:
        where, args = ("WHERE tag=?", (tag,)) if tag is not None else ("", ())
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(hit),0), "
                "COALESCE(SUM(in_tokens),0), COALESCE(SUM(out_tokens),0), "
                "COALESCE(SUM(CASE WHEN hit=0 THEN in_tokens ELSE 0 END),0), "
                "COALESCE(SUM(CASE WHEN hit=0 THEN out_tokens ELSE 0 END),0), "
                f"COALESCE(SUM(latency_s),0), COALESCE(SUM(reasoning_tokens),0) FROM call_log {where}",
                args,
            ).fetchone()
        calls, hits, in_t, out_t, in_b, out_b, lat, reasoning = row
        return {
            "calls": calls,
            "cache_hits": hits,
            "in_tokens_total": in_t,
            "out_tokens_total": out_t,
            "in_tokens_billed": in_b,
            "out_tokens_billed": out_b,
            "latency_s": lat,
            "reasoning_tokens_total": reasoning,
        }

    def total_entries(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM responses").fetchone()[0]


def estimate_cost(
    summary: dict[str, Any], price_in_per_m: float, price_out_per_m: float, billed_only: bool = False
) -> float:
    """USD cost from a usage_summary. billed_only=True counts only live (non-cached) calls."""
    suffix = "billed" if billed_only else "total"
    return (
        summary[f"in_tokens_{suffix}"] * price_in_per_m + summary[f"out_tokens_{suffix}"] * price_out_per_m
    ) / 1_000_000
