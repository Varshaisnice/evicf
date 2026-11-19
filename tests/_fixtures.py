"""Shared in-memory data for the Part 4 tests: a small REAL-style set (scn-NNNN) and the small synthetic world (syn-NNNN), each in a raw and an
anonymised version with its own EvidenceStore, wrapped in a CaseData. No files, no API key."""
from __future__ import annotations

from evicf.agents.data_access import CaseData
from evicf.data.anonymise import anonymise_all
from evicf.data.loader import build_scenarios, normalise_flows, synthetic_flows
from evicf.data.store import EvidenceStore
from evicf.schemas import to_relative_time
from test_synthetic import _build


def make_case_data() -> tuple[CaseData, list[str], list[str]]:
    syn_raw, _, _ = _build()
    real_raw = [to_relative_time(s) for s in build_scenarios(normalise_flows(synthetic_flows()), n_scenarios=12, window=8, seed=1)]
    bundles = {}
    for set_, scns in (("real", real_raw), ("synthetic", syn_raw)):
        for ip, lst in (("raw", scns), ("anon", anonymise_all(scns))):
            store = EvidenceStore()
            store.add_scenarios(lst)
            bundles[(set_, ip)] = ({s.scenario_id: s for s in lst}, store)
    data = CaseData(loader=lambda set_, ip: bundles[(set_, ip)])
    return data, [s.scenario_id for s in real_raw], [s.scenario_id for s in syn_raw]
