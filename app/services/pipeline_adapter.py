"""The ONLY bridge between the UI and the EviCF pipeline. No other file in app/ imports `evicf`.

What it does, in plain words:
  * `run()` wraps `evicf.run_case()` in three modes: replay (a saved final result), live (the model, through the cache), mock (scripted, offline).
  * It turns every pipeline exception into one `UiFailure` with a short code; the screens show the matching plain banner from content/ui.yaml.
  * Live is cache-only unless the caller passes `allow_paid=True`: a guard backend raises instead of calling the API, so a misclick cannot spend money.
Results leave this file as plain dicts, so the screens never depend on pydantic models. docs/INTERFACE_SPEC.md is the contract.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from settings import REPLAY_FINAL, ROOT

_SRC = str(ROOT / "src")
if _SRC not in sys.path:  # works without `pip install -e .`
    sys.path.insert(0, _SRC)

from evicf import run_case  # noqa: E402
from evicf.agents.data_access import CaseData, build_case  # noqa: E402
from evicf.agents.mock import mock_client  # noqa: E402
from evicf.agents.models import SCHEMA_VERSION  # noqa: E402
from evicf.agents.pipeline import LEVELS, CaseRunError, ReplayNotFound, case_filename  # noqa: E402
from evicf.cells import cell_state as _cell_state  # noqa: E402
from evicf.config import Settings  # noqa: E402  (importing this also loads .env)
from evicf.llm.cache import LLMCache  # noqa: E402
from evicf.llm.client import LLMClient, make_client  # noqa: E402
from evicf.llm.health import CircuitBreakerOpen  # noqa: E402
from evicf.llm.ledger import BillingError, CallLimitReached, SpendCapReached  # noqa: E402
from evicf.llm.limits import DailyQuotaExhausted  # noqa: E402

ALL_LEVELS = tuple(LEVELS)
SYSTEM_ORDER = ("evicf", "baseline_single", "baseline_conf", "evicf_nocf")
_CONFLICT_NOTE = re.compile(r"sensor-B reports (\w+)=(.*)$")


@dataclass(frozen=True)
class Condition:
    """Everything that identifies one saved or live result."""

    scenario_id: str
    system: str
    ip_mode: str
    level: float
    withheld: bool = False

    def filename(self) -> str:
        return case_filename(self.scenario_id, self.system, self.ip_mode, self.level, self.withheld)


class UiFailure(Exception):
    """A failure the UI shows as a plain banner. `code` is a key under `errors:` in content/ui.yaml; `offer` is "replay", "live" or None."""

    def __init__(self, code: str, offer: Optional[str] = None) -> None:
        super().__init__(code)
        self.code, self.offer = code, offer


class _CacheOnlyBackend:
    """Stands in for the API: a call that is not in the cache raises, so nothing is ever sent or billed."""

    def __init__(self, name: str, model: str) -> None:
        self.name, self.model, self.attempts = name, model, 0

    def generate(self, system: str, prompt: str, temperature: float, json_mode: bool) -> Any:
        self.attempts += 1
        raise RuntimeError("not in the cache; no API call was made")


# ---- environment -----------------------------------------------------------------------------------------------------
def backend_name() -> str:
    """The configured backend. Spec 6.1: mock is the default when nothing is set."""
    return os.getenv("EVICF_BACKEND") or "mock"


def model_name() -> str:
    return Settings().model


def key_present() -> bool:
    return bool(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"))


def live_block_reason() -> Optional[str]:
    """Why Live is switched off, as a key under `errors:` (None means Live is available). The key itself is never read here."""
    backend = backend_name()
    if backend == "mock":
        return "live_off_mock"
    if backend == "gemini" and not key_present():
        return "live_off_no_key"
    return None


def cache_present() -> bool:
    return Settings().cache_path.exists()


def estimated_spend() -> Optional[float]:
    """Total estimated spend so far, from the local ledger (unverified prices). None if there is no ledger."""
    try:
        return float(json.loads(Settings().spend_ledger_path.read_text(encoding="utf-8"))["total_usd"])
    except (OSError, KeyError, ValueError, TypeError):
        return None


# ---- reading cells ---------------------------------------------------------------------------------------------------
def cell_state(field: str, value: Any, notes: Optional[list[str]] = None) -> str:
    """ok | missing | blurred | conflict, by the pipeline's own definition."""
    return _cell_state(field, value, notes)


def conflict_values(notes: Optional[list[str]]) -> dict[str, str]:
    """{field: value reported by the second sensor}."""
    return {m.group(1): m.group(2).strip() for n in (notes or []) for m in [_CONFLICT_NOTE.search(n)] if m}


# ---- saved results ---------------------------------------------------------------------------------------------------
def saved_exists(cond: Condition) -> bool:
    return (REPLAY_FINAL / cond.filename()).exists()


def preview_view(cond: Condition) -> Optional[dict]:
    """What the agent will be shown, before any run: events and context only, never the ground truth."""
    for system in (cond.system, *SYSTEM_ORDER):
        path = REPLAY_FINAL / Condition(cond.scenario_id, system, cond.ip_mode, cond.level, cond.withheld).filename()
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))["view"]
    data = CaseData(Settings())
    try:
        setup = build_case(data, cond.scenario_id, cond.ip_mode, cond.level, cond.withheld, Settings().seed)
        return {"events": setup.view["events"], "context": setup.view["context"]}
    except (OSError, KeyError, ValueError):
        return None
    finally:
        data.close()


def _as_dict(result: Any) -> dict:
    out = result.model_dump(mode="json")
    out["schema_ok"] = int(out.get("schema_version") or 1) <= SCHEMA_VERSION  # a missing value counts as version 1
    return out


def _call(cond: Condition, mode: str, on_event: Optional[Callable[[dict], None]], **kwargs: Any) -> Any:
    return run_case(cond.scenario_id, cond.system, cond.ip_mode, cond.level, cond.withheld, on_event=on_event, mode=mode,
                    replay_dir=REPLAY_FINAL, **kwargs)


def run(cond: Condition, on_event: Optional[Callable[[dict], None]] = None, mode: str = "replay", allow_paid: bool = False) -> dict:
    """Run or replay one case. `mode`: replay | live | mock. Raises only `UiFailure`."""
    guard: Optional[_CacheOnlyBackend] = None
    client: Optional[LLMClient] = None
    tmp: Optional[str] = None
    try:
        if mode == "replay":
            return _as_dict(_call(cond, "replay", on_event))
        settings = Settings()
        if mode == "mock":
            client = mock_client()
        else:
            blocked = live_block_reason()
            if blocked:
                raise UiFailure(blocked, offer="replay")
            if allow_paid:
                client = make_client(settings)
            else:
                guard = _CacheOnlyBackend(settings.backend, settings.model)
                tmp = tempfile.mkdtemp(prefix="evicf-cache-")
                copy = Path(tmp) / "llm_cache.sqlite"
                if settings.cache_path.exists():
                    shutil.copy2(settings.cache_path, copy)  # a copy, so showing a case never changes the original cache
                client = LLMClient(guard, LLMCache(copy), temperature=settings.temperature, max_retries=0, sleep=lambda _s: None)
        result = _as_dict(_call(cond, "live", on_event, client=client, settings=settings))
        result["cache_miss"] = bool(guard and guard.attempts)
        return result
    except UiFailure:
        raise
    except ReplayNotFound as e:
        raise UiFailure("replay_not_found", offer="live") from e
    except DailyQuotaExhausted as e:
        raise UiFailure("quota", offer="replay") from e
    except CircuitBreakerOpen as e:
        raise UiFailure("circuit_breaker", offer="replay") from e
    except CallLimitReached as e:
        raise UiFailure("call_limit", offer="replay") from e
    except (SpendCapReached, BillingError) as e:
        raise UiFailure("billing", offer="replay") from e
    except CaseRunError as e:
        raise UiFailure("cache_miss" if guard and guard.attempts else e.kind, offer="replay" if saved_exists(cond) else None) from e
    except ValueError as e:
        raise UiFailure("withheld_on_real") from e
    except Exception as e:  # noqa: BLE001  the UI must never show a stack trace
        raise UiFailure("unexpected", offer="replay" if mode != "replay" else None) from e
    finally:
        if client is not None:
            client.cache.close()
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def compare(cond: Condition, mode: str) -> dict[str, dict]:
    """The other systems on the same case and condition, without new paid calls. Mock mode compares mock with mock; otherwise saved results."""
    out: dict[str, dict] = {}
    for system in SYSTEM_ORDER:
        other = Condition(cond.scenario_id, system, cond.ip_mode, cond.level, cond.withheld)
        try:
            out[system] = run(other, mode="mock" if mode == "mock" else "replay")
        except UiFailure:
            continue
    return out
