"""Loads the scenario and the EvidenceStore for one case and builds the view the agent is allowed to see.

Two sets exist (real `scn-NNNN`, synthetic `syn-NNNN`) and two IP conditions (raw, anon); each of the four combinations has its
own scenario file and its own store, so the store always answers in the frame the agent sees.

`build_case` is the only place where ground truth and the agent's view meet, and it keeps them apart: the view contains events +
context only; the corruption records (which hold the true values of damaged cells) and the ground truth are returned separately and
are used only for scoring.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from ..config import Settings
from ..data.corruption import corrupt_scenario
from ..data.loader import load_scenarios
from ..data.store import EvidenceStore
from ..data.synth import DECISIVE_EVENT_FIELDS, withhold_decisive_context
from ..schemas import CorruptionRecord, Scenario
from .models import GroundTruth


def set_of(scenario_id: str) -> str:
    return "synthetic" if scenario_id.startswith("syn-") else "real"


Loader = Callable[[str, str], tuple[dict[str, Scenario], EvidenceStore]]


class CaseData:
    """Lazy access to the four (set, ip_mode) bundles. Pass `loader` to inject in-memory data (used by the tests)."""

    def __init__(self, settings: Settings | None = None, loader: Loader | None = None) -> None:
        self.settings = settings or Settings()
        self._loader = loader or self._load_from_files
        self._bundles: dict[tuple[str, str], tuple[dict[str, Scenario], EvidenceStore]] = {}

    def _load_from_files(self, set_: str, ip_mode: str) -> tuple[dict[str, Scenario], EvidenceStore]:
        s = self.settings
        paths = {
            ("real", "raw"): (s.scenarios_raw_path, s.store_raw_path),
            ("real", "anon"): (s.scenarios_anon_path, s.store_anon_path),
            ("synthetic", "raw"): (s.synth_raw_path, s.store_synth_raw_path),
            ("synthetic", "anon"): (s.synth_anon_path, s.store_synth_anon_path),
        }
        jsonl, db = paths[(set_, ip_mode)]
        return {x.scenario_id: x for x in load_scenarios(jsonl)}, EvidenceStore(db, time_mode="relative")

    def bundle(self, set_: str, ip_mode: str) -> tuple[dict[str, Scenario], EvidenceStore]:
        key = (set_, ip_mode)
        if key not in self._bundles:
            self._bundles[key] = self._loader(set_, ip_mode)
        return self._bundles[key]

    def scenario(self, scenario_id: str, ip_mode: str) -> Scenario:
        scenarios, _ = self.bundle(set_of(scenario_id), ip_mode)
        if scenario_id not in scenarios:
            raise KeyError(f"unknown scenario {scenario_id!r}")
        return scenarios[scenario_id]

    def store(self, scenario_id: str, ip_mode: str) -> EvidenceStore:
        return self.bundle(set_of(scenario_id), ip_mode)[1]

    def close(self) -> None:
        for _, store in self._bundles.values():
            store.close()
        self._bundles.clear()


@dataclass
class CaseSetup:
    full: Scenario  # uncorrupted, full context (ground truth side; never shown)
    view: dict[str, Any]  # what the agent sees: scenario_id, context, events
    records: list[CorruptionRecord] = field(default_factory=list)
    store: EvidenceStore | None = None

    def ground_truth(self) -> GroundTruth:
        s = self.full
        expected = s.expected_decision or ("ALERT" if s.label == "malicious" else "BENIGN")
        decisive_fields = [DECISIVE_EVENT_FIELDS[s.differs_in]] if s.differs_in in DECISIVE_EVENT_FIELDS else []
        return GroundTruth(
            label=s.label, family=s.attack_family, expected_decision=expected,
            decisive_context_keys=list(s.decisive_context_keys), twin_id=s.twin_id, differs_in=s.differs_in,
            source=s.source, template=s.template, decisive_event_fields=decisive_fields,
            corrupted_cells=[{"event_id": r.event_id, "field": r.field, "mode": r.mode} for r in self.records],
        )


def build_case(
    data: CaseData, scenario_id: str, ip_mode: str, corruption_level: float, context_withheld: bool, seed: int = 42
) -> CaseSetup:
    full = data.scenario(scenario_id, ip_mode)
    if context_withheld and full.source != "synthetic":
        raise ValueError("context_withheld is only defined for synthetic scenarios")
    corrupted, records = corrupt_scenario(full, corruption_level, seed)
    shown = withhold_decisive_context(corrupted) if context_withheld else corrupted
    return CaseSetup(full=full, view=shown.agent_view(), records=records, store=data.store(scenario_id, ip_mode))
