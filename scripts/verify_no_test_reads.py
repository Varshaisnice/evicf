"""Check (no model calls) that no TEST-split scenario was sent to a model during development, and write the evidence to results/final/no_test_reads.json.

What is scanned for scenario ids (scn-NNNN / syn-NNNN): every file under results/dev_runs, results/replay, results/traces, results/bakeoff*, the per-call logs
(results/call_log.jsonl, results/attempt_log.jsonl, results/run_health.jsonl) and the tags in the cache's call_log table. Every id found is looked up in the manifests:
it must be a DEV id. The runner also refuses non-dev ids unless the run is explicitly the final one (runner.TestSplitBlocked); this script is the after-the-fact check.

Limits (stated plainly): the cache stores model replies, not prompts, so it cannot be searched for scenario ids beyond its tags; and rule baselines (plain code, no model)
were evaluated on the test split earlier (docs/DATA_REPORT.md); that is not a model read and is listed separately.

  python scripts/verify_no_test_reads.py
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pandas as pd

from evicf.config import ROOT, Settings

ID = re.compile(r"\b(?:scn|syn)-\d{4}\b")


def main() -> int:
    s = Settings()
    real = pd.read_csv(s.manifest_path)
    syn = pd.read_csv(s.manifest_synth_path)
    split = dict(zip(real["scenario_id"], real["split"])) | dict(zip(syn["scenario_id"], syn["split"]))
    res = ROOT / "results"
    files: list[Path] = []
    for d in ("dev_runs", "replay", "traces"):
        files += [p for p in (res / d).rglob("*") if p.is_file()]
    files += [p for d in res.glob("bakeoff*") for p in ([d] if d.is_file() else d.rglob("*")) if p.is_file()]
    files += [res / n for n in ("call_log.jsonl", "attempt_log.jsonl", "run_health.jsonl") if (res / n).exists()]
    found: dict[str, set[str]] = {}
    for p in files:
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for sid in set(ID.findall(text)) | set(ID.findall(p.name)):
            found.setdefault(sid, set()).add(str(p.relative_to(ROOT)))
    tags = set()
    for db in (s.cache_path, ROOT / "cache" / "bakeoff_cache_run2.sqlite"):
        if Path(db).exists():
            con = sqlite3.connect(str(db))
            try:
                for (tag,) in con.execute("select distinct tag from call_log"):
                    tags |= set(ID.findall(tag or ""))
            finally:
                con.close()
    for sid in tags:
        found.setdefault(sid, set()).add("cache call_log tag")
    by_split: dict[str, list[str]] = {}
    unknown = []
    for sid in sorted(found):
        sp = split.get(sid)
        if sp is None:
            unknown.append(sid)
        else:
            by_split.setdefault(sp, []).append(sid)
    out = {
        "files_scanned": len(files), "cache_tags_with_ids": len(tags),
        "scenario_ids_seen": {k: len(v) for k, v in by_split.items()}, "unknown_ids": unknown,
        "test_ids_seen": by_split.get("test", []) + by_split.get("ambiguous", []),
        "test_ids_seen_where": {sid: sorted(found[sid])[:3] for sid in by_split.get("test", []) + by_split.get("ambiguous", [])},
        "ok": not by_split.get("test") and not by_split.get("ambiguous") and not unknown,
    }
    (res / "final").mkdir(parents=True, exist_ok=True)
    (res / "final" / "no_test_reads.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in out.items() if k != "test_ids_seen_where"}, indent=1))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
