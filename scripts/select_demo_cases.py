"""Part C1 + C2: choose the five demo cases from the SAVED final results by the fixed rules in src/evicf/demo.py, then check each one
  (a) in Replay mode: run_case(mode="replay", replay_dir=results/replay_final) loads it and re-emits its full saved trace in order;
  (b) in Live mode, CACHE ONLY: run_case(mode="live") with a client whose backend raises instead of calling the API, over a COPY of cache/llm_cache.sqlite.
No model calls, no network, no key needed. Writes results/demo/demo_cases.json and results/demo/demo_checks.json.

  python scripts/select_demo_cases.py
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.agents.data_access import CaseData
from evicf.agents.pipeline import run_case
from evicf.config import Settings
from evicf.demo import PORT_RULE, key_of, select_cases
from evicf.eval.baselines import FittedRules, apply_all
from evicf.llm.cache import LLMCache
from evicf.llm.client import LLMClient

REPLAY = ROOT / "results" / "replay_final"


class NoApi:
    """A backend that must never be reached: the cache-only check fails loudly instead of calling the API."""

    name, model = "gemini", "gemini-3.5-flash-lite"

    def __init__(self) -> None:
        self.attempts = 0

    def generate(self, system, prompt, temperature, json_mode):
        self.attempts += 1
        raise RuntimeError("CACHE MISS: this prompt is not in the cache, so a live demo would need a paid API call")


def main() -> int:
    s = Settings()
    assert s.model == NoApi.model, f"settings model {s.model} differs from the frozen model"
    cases = {}
    for f in (ROOT / "results" / "final" / "cases").glob("*.json"):
        if f.name != "progress.json":
            d = json.loads(f.read_text(encoding="utf-8"))
            cases[key_of(d)] = d
    data = CaseData(s)
    man = pd.read_csv(s.manifest_path)
    sman = pd.read_csv(s.manifest_synth_path)
    dev_r = man.loc[(man["split"] == "dev") & (man["split"] != "ambiguous"), "scenario_id"]
    dev_s = sman.loc[sman["split"] == "dev", "scenario_id"]
    fitted = FittedRules([data.scenario(x, "anon") for x in dev_r], [data.scenario(x, "anon") for x in dev_s])
    rule_name = PORT_RULE.replace("rule:", "")

    def port_rule_correct(d: dict) -> bool:
        return apply_all({**d["view"], "scenario_id": d["scenario_id"]}, fitted, False)[rule_name].verdict == d["ground_truth"]["expected_decision"]

    sel = select_cases(cases, port_rule_correct)
    out = ROOT / "results" / "demo"
    out.mkdir(parents=True, exist_ok=True)
    (out / "demo_cases.json").write_text(json.dumps(sel, indent=1), encoding="utf-8")

    tmp = Path(tempfile.mkdtemp())
    cache_copy = tmp / "llm_cache.sqlite"
    shutil.copy2(s.cache_path, cache_copy)
    checks: dict[str, dict] = {}
    for letter, e in sel.items():
        k = tuple(e["key"])
        sid, system, ip, lv, wh = k
        res_check = {}
        events: list[dict] = []
        try:
            r = run_case(sid, system, ip, lv, wh, on_event=events.append, mode="replay", replay_dir=REPLAY)
            same = [x for x in events] == cases[k]["trace"]
            res_check["replay"] = ("OK: loaded, re-emitted all %d trace events in order" % len(events)) if same and r.final.verdict == cases[k]["final"]["verdict"] and r.meta.mode == "replay" \
                else "FAILED: trace or verdict differs from the saved file"
        except Exception as ex:  # noqa: BLE001
            res_check["replay"] = f"FAILED: {type(ex).__name__}: {str(ex)[:100]}"
        guard = NoApi()
        cache = LLMCache(cache_copy)
        client = LLMClient(guard, cache, temperature=s.temperature, max_retries=0, sleep=lambda x: None)
        try:
            r = run_case(sid, system, ip, lv, wh, mode="live", client=client, data=data, settings=s, allow_fallback=False)
            ok = r.final.verdict == cases[k]["final"]["verdict"]
            res_check["live_cache"] = f"fully cached: {client.stats['cache_hits']} cache hits, 0 live calls, verdict {'identical to' if ok else 'DIFFERENT from'} the saved one"
        except Exception as ex:  # noqa: BLE001
            res_check["live_cache"] = f"NOT fully cached: {type(ex).__name__}: {str(ex)[:140]}"
        cache.close()
        res_check["api_attempts_blocked_by_guard"] = guard.attempts
        checks[letter] = res_check
    (out / "demo_checks.json").write_text(json.dumps(checks, indent=1), encoding="utf-8")
    shutil.rmtree(tmp, ignore_errors=True)
    for letter in "abcde":
        print(letter, sel.get(letter, {}).get("key"), "| tier", sel.get(letter, {}).get("tier"), "|", checks.get(letter))
    return 0 if len(sel) == 5 and all(c["replay"].startswith("OK") for c in checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
