"""B1 (DECISIONS D40): relabel the four attempt-log rows that were written as 'rate_limit_429' although the API reply was HTTP 402 (prepayment credits depleted).

  python scripts/fix_attempt_log_labels.py          # writes results/attempt_log.jsonl.before_relabel (a copy) and relabels in place; prints the counts before and after
A row is relabelled only if run_health.jsonl has a billing row (http_status 402 or 'prepayment credits are depleted') for the same scenario, system and second. Row COUNT never changes.
"""
from __future__ import annotations

import json
import shutil
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def relabel(ap: Path, hp: Path) -> tuple[int, Counter, Counter, int]:
    """Relabel in place; returns (rows relabelled, outcomes before, outcomes after, row count)."""
    rows = [json.loads(x) for x in ap.read_text(encoding="utf-8").splitlines() if x.strip()]
    health = [json.loads(x) for x in hp.read_text(encoding="utf-8").splitlines() if x.strip()]
    keys = {(h["scenario_id"], h["system"], h["ts"][:19]) for h in health if h.get("http_status") == 402 or "prepayment credits are depleted" in (h.get("raw_error") or "")}
    before = Counter(r["outcome"] for r in rows)
    n = 0
    for r in rows:
        if r["outcome"] == "rate_limit_429" and (r["scenario_id"], r["system"], r["ts"][:19]) in keys:
            r["outcome"] = "billing_error"
            n += 1
    ap.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return n, before, Counter(r["outcome"] for r in rows), len(rows)


def main() -> int:
    ap, hp = ROOT / "results" / "attempt_log.jsonl", ROOT / "results" / "run_health.jsonl"
    backup = ap.with_name(ap.name + ".before_relabel")
    if not backup.exists():
        shutil.copy2(ap, backup)
    n, before, after, rows = relabel(ap, hp)
    print(f"rows {rows} (unchanged); relabelled {n}; outcomes before {dict(before)} after {dict(after)}")
    return 0 if rows == sum(before.values()) == sum(after.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
