"""Central settings. Values come from environment variables / a local .env file."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

try:  # python-dotenv is optional at import time
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class ModelLimits:
    """Free-tier quota of one model: requests per minute, tokens per minute, requests per day."""

    rpm: int
    tpm: int
    rpd: int


# From the owner's AI Studio dashboard (free tier). The daily reset is around midnight Pacific time.
MODEL_LIMITS: dict[str, ModelLimits] = {
    "gemini-3.5-flash-lite": ModelLimits(rpm=15, tpm=250_000, rpd=500),
    "gemma-4-26b-a4b-it": ModelLimits(rpm=30, tpm=16_000, rpd=14_400),
    "gemma-4-31b-it": ModelLimits(rpm=30, tpm=16_000, rpd=14_400),
}
UNKNOWN_MODEL_LIMITS = ModelLimits(rpm=15, tpm=16_000, rpd=500)  # strictest of the known ones, for a model we have no numbers for
LIMIT_FRACTION = 0.85  # stay at about 85% of the per-minute limits
DAILY_FRACTION = 0.90  # fail loudly at 90% of the daily limit


def _env(name: str, default: str) -> str:
    return os.getenv(name, default)


@dataclass
class Settings:
    backend: str = field(default_factory=lambda: _env("EVICF_BACKEND", "gemini"))
    model: str = field(default_factory=lambda: _env("EVICF_MODEL", "gemini-3.5-flash-lite"))  # pinned exact name, never a "-latest" alias (DECISIONS D24)
    ollama_url: str = field(default_factory=lambda: _env("OLLAMA_URL", "http://localhost:11434"))
    temperature: float = 0.0
    min_interval_s: float = field(default_factory=lambda: float(_env("EVICF_MIN_INTERVAL_S", "4")))
    max_retries: int = 5
    seed: int = 42

    # USD per 1M tokens. UNVERIFIED: these figures were for Flash, not Flash-Lite, and are kept only as a conservative
    # upper bound. Every cost shown anywhere is "estimated from unverified prices"; on the free tier the real cost is $0.
    prices_verified: bool = False
    price_in_per_m: float = 0.30  # figures given by the project owner on 2026-11-02 (DECISIONS D33); still UNVERIFIED
    price_out_per_m: float = 2.50

    # Free-tier guard rails (DECISIONS D25). The limits themselves are per model in MODEL_LIMITS above.
    limit_fraction: float = LIMIT_FRACTION
    daily_fraction: float = DAILY_FRACTION
    expected_out_tokens: int = 800  # assumed output + reasoning tokens when budgeting tokens/min BEFORE a call (corrected after it)
    workers: int = field(default_factory=lambda: int(_env("EVICF_WORKERS", "4")))
    call_timeout_s: float = field(default_factory=lambda: float(_env("EVICF_CALL_TIMEOUT_S", "120")))  # hard limit for one API call
    budget_usd: float = 5.0  # hard cap for Part 5 (estimated cost; free tier is $0)
    counter_dir: Path = ROOT / "cache"
    health_path: Path = ROOT / "results" / "run_health.jsonl"  # one row per failed or degraded call (DECISIONS D29)
    attempt_log_path: Path = ROOT / "results" / "attempt_log.jsonl"  # one row per attempt actually sent (DECISIONS D33)
    spend_ledger_path: Path = ROOT / "cache" / "spend_ledger.json"  # estimated spend since billing was switched on (DECISIONS D33)
    billing_path: Path = ROOT / "configs" / "billing.json"

    def billing(self) -> dict:
        try:
            return json.loads(self.billing_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {"billing_enabled": False}

    def limits(self, model: str | None = None) -> ModelLimits:
        return MODEL_LIMITS.get(model or self.model, UNKNOWN_MODEL_LIMITS)

    def rpm_cap(self, model: str | None = None) -> int:
        return max(1, int(self.limits(model).rpm * self.limit_fraction))

    def tpm_cap(self, model: str | None = None) -> int:
        return int(self.limits(model).tpm * self.limit_fraction)

    def daily_cap(self, model: str | None = None) -> int:
        """The FREE-TIER daily cap (90% of the model's daily limit). The frozen bake-off rule and its tests use this meaning."""
        return int(self.limits(model).rpd * self.daily_fraction)

    def effective_daily_cap(self, model: str | None = None) -> int:
        """The cap the live client enforces. With billing on, the free-tier 500/day no longer applies: the API's own quota error and the spend line stop the run."""
        b = self.billing()
        if b.get("billing_enabled"):
            return int(b.get("local_daily_call_limit") or 1_000_000)
        return self.daily_cap(model)

    def counter_path(self, model: str | None = None) -> Path:
        name = (model or self.model).replace("/", "_").replace(":", "_")
        return self.counter_dir / f"daily_calls__{name}.json"

    cache_path: Path = ROOT / "cache" / "llm_cache.sqlite"
    scenarios_path: Path = ROOT / "data" / "processed" / "scenarios.jsonl"
    store_path: Path = ROOT / "data" / "processed" / "evidence_store.sqlite"
    # Part 2: the protocol-built sets. "raw" = real IPs; "anon" = IPs replaced by aliases. Each condition has
    # its OWN evidence store so the store always matches exactly what the agents are shown.
    protocol_path: Path = ROOT / "configs" / "protocol.json"
    flows_cache_path: Path = ROOT / "data" / "processed" / "flows.pkl"
    scenarios_raw_path: Path = ROOT / "data" / "processed" / "scenarios_raw.jsonl"
    scenarios_anon_path: Path = ROOT / "data" / "processed" / "scenarios_anon.jsonl"
    store_raw_path: Path = ROOT / "data" / "processed" / "evidence_store_raw.sqlite"
    store_anon_path: Path = ROOT / "data" / "processed" / "evidence_store_anon.sqlite"
    manifest_path: Path = ROOT / "data" / "processed" / "manifest.csv"
    # Part 3: synthetic twin scenarios (kept SEPARATE from the real sets; results are reported separately)
    protocol_synth_path: Path = ROOT / "configs" / "protocol_synth.json"
    synth_raw_path: Path = ROOT / "data" / "processed" / "synth_raw.jsonl"
    synth_anon_path: Path = ROOT / "data" / "processed" / "synth_anon.jsonl"
    store_synth_raw_path: Path = ROOT / "data" / "processed" / "evidence_store_synth_raw.sqlite"
    store_synth_anon_path: Path = ROOT / "data" / "processed" / "evidence_store_synth_anon.sqlite"
    manifest_synth_path: Path = ROOT / "data" / "processed" / "manifest_synth.csv"
    corruption_dir: Path = ROOT / "data" / "processed" / "corruption"
    results_dir: Path = ROOT / "results"
