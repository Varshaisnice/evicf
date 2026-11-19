"""Corruption injector: degrade a scenario's logs in a controlled, reproducible way.

`level` is the fraction of populated (event, field) cells that get corrupted. Corruption is
NESTED: the cells hit at level 0.1 are a subset of those hit at 0.3, which makes
"quality vs. corruption" curves smooth and comparable across levels.

Three modes mimic the problems named in Topic 9:
  drop     -> field missing
  blur     -> field ambiguous (IP last octet masked, time offset to a 5-minute bucket, numbers to magnitude)
  conflict -> field kept, but a second sensor reports a different value (added to event.notes)

TIME FRAME: corruption works in the RELATIVE time frame the agents see ('+00:03:20' = seconds since the first
event). `corrupt_scenario` converts absolute timestamps first (offsets are measured from the ORIGINAL first
event, so dropping or blurring that event's time does not shift the others), and a blurred time looks like
'~+5 min'. The CorruptionRecord's `original` is the relative value, i.e. exactly what EvidenceStore returns.
"""
from __future__ import annotations

import copy
import math
import random
from typing import Any

from ..schemas import EVENT_FIELDS, CorruptionRecord, Scenario, parse_offset, to_relative_time

BLUR_BUCKET_MIN = 5

_BASE_WEIGHTS = {"drop": 0.60, "blur": 0.25, "conflict": 0.15}
_NUMERIC = ("duration_us", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes")
_ALLOWED: dict[str, tuple[str, ...]] = {
    "timestamp": ("drop", "blur"),
    "src_ip": ("drop", "blur"),
    "dst_ip": ("drop", "blur"),
    "src_port": ("drop", "blur", "conflict"),
    "dst_port": ("drop", "blur", "conflict"),
    "protocol": ("drop",),
    **{f: ("drop", "blur", "conflict") for f in _NUMERIC},
}


def _blur(field: str, value: Any) -> str:
    if field in ("src_ip", "dst_ip"):
        parts = str(value).split(".")
        return ".".join(parts[:3] + ["x"]) if len(parts) == 4 else "unknown-host"
    if field == "timestamp":
        secs = parse_offset(value)
        if secs is None:
            return "unknown-time"
        bucket = BLUR_BUCKET_MIN * math.floor(secs / 60 / BLUR_BUCKET_MIN + 0.5)
        return f"~{'-' if bucket < 0 else '+'}{abs(bucket)} min"
    if field in ("src_port", "dst_port"):
        return "well-known (<1024)" if int(value) < 1024 else "ephemeral (>=1024)"
    v = float(value)
    return "0" if v <= 0 else f"~10^{int(math.floor(math.log10(v)))}"


def _conflict_value(field: str, value: Any, rng: random.Random) -> int:
    if field.endswith("port"):
        alt = rng.randint(1024, 65535)
        return alt if alt != int(value) else (alt % 65535) + 1
    v = int(value)
    alt = int(v * rng.choice((0.5, 2, 3)))
    return alt if alt != v else v + 1


def corrupt_scenario(
    scenario: Scenario, level: float, seed: int = 42
) -> tuple[Scenario, list[CorruptionRecord]]:
    """Return (corrupted copy in the relative time frame, records of what changed). The input is never mutated."""
    if not 0.0 <= level <= 1.0:
        raise ValueError("level must be in [0, 1]")
    scenario = to_relative_time(scenario)

    rng = random.Random(f"{seed}:{scenario.scenario_id}")
    cells = [
        (i, f)
        for i, ev in enumerate(scenario.events)
        for f in EVENT_FIELDS
        if getattr(ev, f) is not None
    ]
    rng.shuffle(cells)

    # Pre-draw a mode (and conflict value) for EVERY cell before slicing, so the plan for a
    # given cell does not depend on `level`. This is what makes corruption nested.
    plan = []
    for i, f in cells:
        allowed = _ALLOWED[f]
        mode = rng.choices(allowed, weights=[_BASE_WEIGHTS[m] for m in allowed])[0]
        alt = _conflict_value(f, getattr(scenario.events[i], f), rng) if mode == "conflict" else None
        plan.append((i, f, mode, alt))

    k = round(level * len(plan))
    out = copy.deepcopy(scenario)
    records: list[CorruptionRecord] = []
    for i, f, mode, alt in plan[:k]:
        ev = out.events[i]
        original = getattr(ev, f)
        if mode == "drop":
            observed = None
            setattr(ev, f, None)
        elif mode == "blur":
            observed = _blur(f, original)
            setattr(ev, f, observed)
        else:  # conflict: keep the value, add a disagreeing second-sensor report
            observed = original
            ev.notes.append(f"sensor-B reports {f}={alt}")
        records.append(CorruptionRecord(ev.event_id, f, mode, original, observed))
    return out, records


# ---------------------------------------------------------------------------------------------------------
# whole datasets: corrupt every scenario, SAVE what was changed, check the properties we rely on
# ---------------------------------------------------------------------------------------------------------
import json  # noqa: E402
from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402


def count_cells(scenarios: list[Scenario]) -> int:
    """Populated (event, field) cells = the denominator that `level` is a fraction of."""
    return sum(getattr(e, f) is not None for s in scenarios for e in s.events for f in EVENT_FIELDS)


def corrupt_dataset(
    scenarios: list[Scenario], level: float, seed: int = 42
) -> tuple[list[Scenario], list[dict]]:
    """Corrupt every scenario. Returns (corrupted scenarios, one record dict per changed cell).

    A record holds the scenario_id, event_id, field, mode, the original value (relative frame = what the
    EvidenceStore returns) and what the agent sees instead. Later, "did the agent request the right field?" is scored
    by comparing its requests with these records.
    """
    out, records = [], []
    for s in scenarios:
        c, recs = corrupt_scenario(s, level, seed)
        out.append(c)
        records += [{"scenario_id": s.scenario_id, **asdict(r), "level": level} for r in recs]
    return out, records


def save_records(records: list[dict], path: str | Path) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def load_records(path: str | Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def mode_counts(records: list[dict]) -> dict[str, int]:
    return {m: sum(r["mode"] == m for r in records) for m in ("drop", "blur", "conflict")}


def _cell_key(r: dict) -> tuple:
    return (r["scenario_id"], r["event_id"], r["field"], r["mode"], json.dumps(r["observed"]))


def check_nested(by_level: dict[float, list[dict]]) -> list[str]:
    """Violations of 'cells hit at a lower level are also hit, identically, at every higher level'."""
    problems = []
    levels = sorted(by_level)
    for lo, hi in zip(levels, levels[1:]):
        missing = {_cell_key(r) for r in by_level[lo]} - {_cell_key(r) for r in by_level[hi]}
        if missing:
            problems.append(f"{len(missing)} cells corrupted at {lo} are not (identically) corrupted at {hi}")
    return problems
