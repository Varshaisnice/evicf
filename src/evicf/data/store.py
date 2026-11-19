"""Simulated log store = the 'ground truth' behind the corrupted view.

Agents only ever see the corrupted scenario. When the Evidence Requester asks for an extra
field or context record, it goes through this store, which (a) returns the authoritative
value and (b) logs the request, so we can report 'evidence requests to resolution'.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from ..schemas import EVENT_FIELDS, TIME_MODES, Scenario, to_relative_time

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scenarios (
    scenario_id TEXT PRIMARY KEY,
    json        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario_id TEXT NOT NULL,
    kind        TEXT NOT NULL,      -- field | context
    event_id    TEXT,
    name        TEXT NOT NULL,      -- field name or context key
    round_no    INTEGER NOT NULL,
    found       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_requests_scn ON requests(scenario_id);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class EvidenceStore:
    """`time_mode` is the frame the store ANSWERS in; it must equal the frame the agents see.

    "relative" (default): timestamps are stored and returned as offsets from the first event ('+00:03:20').
    "absolute": raw timestamps, for debugging. The mode is saved inside the database file, and reopening a store
    with a different mode raises an error, so a store can never silently answer in a different frame than its
    scenarios were built for.
    """

    def __init__(self, path: str | Path = ":memory:", time_mode: str = "relative") -> None:
        if time_mode not in TIME_MODES:
            raise ValueError(f"time_mode must be one of {TIME_MODES}")
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path))
        self._conn.executescript(_SCHEMA)
        row = self._conn.execute("SELECT value FROM meta WHERE key='time_mode'").fetchone()
        if row is None:
            self._conn.execute("INSERT INTO meta VALUES ('time_mode', ?)", (time_mode,))
            self._conn.commit()
        elif row[0] != time_mode:
            self._conn.close()
            raise ValueError(f"store was built with time_mode={row[0]!r}, not {time_mode!r}")
        self.time_mode = time_mode
        self._mem: dict[str, Scenario] = {}

    def close(self) -> None:
        self._conn.close()  # Windows cannot delete an SQLite file that is still open

    def add_scenarios(self, scenarios: list[Scenario]) -> None:
        if self.time_mode == "relative":
            scenarios = [to_relative_time(s) for s in scenarios]  # same frame the agents see
        rows = [(s.scenario_id, json.dumps(s.to_dict())) for s in scenarios]
        self._conn.executemany("INSERT OR REPLACE INTO scenarios VALUES (?, ?)", rows)
        self._conn.commit()
        for s in scenarios:
            self._mem[s.scenario_id] = s

    def get_scenario(self, scenario_id: str) -> Scenario:
        if scenario_id not in self._mem:
            row = self._conn.execute(
                "SELECT json FROM scenarios WHERE scenario_id=?", (scenario_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"unknown scenario {scenario_id}")
            self._mem[scenario_id] = Scenario.from_dict(json.loads(row[0]))
        return self._mem[scenario_id]

    def scenario_ids(self) -> list[str]:
        return [r[0] for r in self._conn.execute("SELECT scenario_id FROM scenarios ORDER BY 1")]

    def request_field(self, scenario_id: str, event_id: str, field: str, round_no: int = 0, log: bool = True) -> Any:
        """Return the authoritative value of one event field (None if it never existed).

        `log=False` skips the SQLite request log (a pipeline run records its requests in its own trace instead)."""
        if field not in EVENT_FIELDS:
            raise ValueError(f"unknown field {field!r}; valid: {EVENT_FIELDS}")
        scn = self.get_scenario(scenario_id)
        ev = next((e for e in scn.events if e.event_id == event_id), None)
        if ev is None:
            raise KeyError(f"unknown event {event_id} in {scenario_id}")
        value = getattr(ev, field)
        if log:
            self._log(scenario_id, "field", event_id, field, round_no, value is not None)
        return value

    def request_context(self, scenario_id: str, key: str, round_no: int = 0, log: bool = True) -> Any:
        """Return a contextual record (e.g. 'device_role', 'approved_change') if one exists."""
        value = self.get_scenario(scenario_id).context.get(key)
        if log:
            self._log(scenario_id, "context", None, key, round_no, value is not None)
        return value

    def requests_for(self, scenario_id: str) -> list[dict[str, Any]]:
        cur = self._conn.execute(
            "SELECT kind, event_id, name, round_no, found FROM requests "
            "WHERE scenario_id=? ORDER BY id",
            (scenario_id,),
        )
        return [
            {"kind": k, "event_id": e, "name": n, "round_no": r, "found": bool(f)}
            for k, e, n, r, f in cur
        ]

    def requests_used(self, scenario_id: str) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM requests WHERE scenario_id=?", (scenario_id,)
        ).fetchone()[0]

    def _log(self, sid: str, kind: str, event_id: str | None, name: str, rnd: int, found: bool) -> None:
        self._conn.execute(
            "INSERT INTO requests (scenario_id, kind, event_id, name, round_no, found) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (sid, kind, event_id, name, rnd, int(found)),
        )
        self._conn.commit()
