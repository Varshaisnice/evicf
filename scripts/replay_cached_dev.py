"""Re-run the 5 known dev cases (3 real, 2 synthetic with withheld context) from a CACHE with live calls DISABLED, under different Verifier / Gate versions.

  python scripts/replay_cached_dev.py

Costs zero API calls: the model replies come from the bake-off cache (cache/bakeoff_cache_run2.sqlite, gemini-3.5-flash-lite, prompt version 1). A case that would need
a reply not in the cache is reported as "needs a live call" instead of being run. Used to measure the effect of ONE code change at a time (DECISIONS D30, D31).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.agents import gate as gate_mod
from evicf.agents import verifier as ver_mod
from evicf.agents.data_access import CaseData
from evicf.agents.pipeline import CaseRunError, run_case
from evicf.config import ROOT, Settings
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient
from evicf.runner import pick_dev_ids

MODEL = "gemini-3.5-flash-lite"


class NoLiveCalls:
    name, model = "gemini", MODEL

    def generate(self, *a, **k):
        raise ConnectionError("needs a live call (not in the cache)")


def run_all(label: str, legacy_verifier: bool, gate_version: int, cache_path: Path, prompt_version_note: str = "") -> dict:
    ver_mod.LEGACY_TEXT_MATCH = legacy_verifier
    gate_mod.GATE_VERSION = gate_version
    s = Settings(model=MODEL)
    client = LLMClient(NoLiveCalls(), LLMCache(cache_path), max_retries=0, sleep=lambda x: None)
    real, syn = pick_dev_ids(s, 3, 1)
    jobs = [(i, sy, False) for i in real for sy in ("evicf", "baseline_single")] + [(i, sy, True) for i in syn for sy in ("evicf", "baseline_single")]
    data, out, need_live = CaseData(s), [], 0
    for sid, system, wh in jobs:
        try:
            r = run_case(sid, system, "anon", 0, wh, client=client, data=data, settings=s, allow_fallback=False)
            out.append((sid, system, wh, r.final.verdict, r.ground_truth.expected_decision, r.correct, [x.name for x in r.final.requested_evidence],
                        [g.split(":")[0].split(" ")[0] for g in r.final.gate_reasons]))
        except (CaseRunError, ConnectionError):
            need_live += 1
            out.append((sid, system, wh, "needs a live call", "", False, [], []))
    data.close()
    ev = [o for o in out if o[1] == "evicf"]
    sg = [o for o in out if o[1] == "baseline_single"]
    print(f"\n=== {label}")
    for o in out:
        print(f"   {o[0]} {o[1]:16s} {'withheld' if o[2] else '        '} -> {o[3]:18s} expected {o[4]:7s} {'ok' if o[5] else '  '} asked={o[6]} gate={o[7]}")
    print(f"   EviCF correct {sum(o[5] for o in ev)}/{len(ev)} | single-prompt correct {sum(o[5] for o in sg)}/{len(sg)} | cases needing a live call: {need_live}")
    return {"label": label, "evicf_correct": sum(o[5] for o in ev), "single_correct": sum(o[5] for o in sg), "n": len(ev), "needs_live": need_live}


if __name__ == "__main__":
    cache = ROOT / "cache" / "bakeoff_cache_run2.sqlite"
    res = [run_all("BEFORE: legacy Verifier text match + Gate v1 (as in the bake-off)", True, 1, cache),
           run_all("AFTER D30 only: Verifier compares structurally, Gate v1", False, 1, cache),
           run_all("AFTER D30 + D31: Verifier structural + Gate v2 (R4 cannot override verified evidence)", False, 2, cache)]
    print("\nSUMMARY (5 known dev cases, prompt v1, zero live calls)")
    for r in res:
        print(f"   {r['label'][:78]:78s} EviCF {r['evicf_correct']}/{r['n']}  single {r['single_correct']}/{r['n']}  live-call-needed {r['needs_live']}")
