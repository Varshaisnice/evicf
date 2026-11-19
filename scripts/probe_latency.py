"""Step 1 probe: latency and hidden-reasoning share on 3 realistic EviCF prompts (full case file, JSON mode). Uses 3 live calls.

  python scripts/probe_latency.py

The 3 prompts are the FIRST (Analyst) prompt of three DEV cases: a real case, a synthetic twin with its decisive context withheld, and a
corrupted (30%) case. They are rendered exactly as the pipeline renders them. Nothing is tuned here; no prompt is changed.
The API key is never printed.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.agents.data_access import CaseData, build_case
from evicf.agents.models import AnalystOutput
from evicf.agents.promptlib import load_prompt
from evicf.config import Settings
from evicf.llm.cache import LLMCache
from evicf.llm.client import make_client
from evicf.runner import pick_dev_ids


def main() -> None:
    s = Settings()
    client = make_client(s, LLMCache(s.cache_path))
    real, syn = pick_dev_ids(s, 2, 1)
    cases = [("real, clean", real[0], 0, False), ("synthetic, decisive context withheld", syn[0], 0, True), ("synthetic, 30% corruption", syn[1], 0.3, False)]
    data = CaseData(s)
    prompt = load_prompt("analyst")
    print(f"model={client.backend.model} (pinned) | max {s.max_rpm} requests/min | {client.counter.status_line()}\n")
    print(f"{'case':40s} {'seconds':>8s} {'in_tok':>7s} {'out_tok':>8s} {'reasoning':>10s} {'share':>6s}  JSON ok")
    rows = []
    for label, sid, level, wh in cases:
        setup = build_case(data, sid, "anon", level, wh)
        system, user = prompt.render(view=setup.view, evidence="(none yet)")
        t0 = time.time()
        try:
            text = client.complete(user, system=system, json_mode=True, tag="probe")
        except Exception as e:  # noqa: BLE001
            print(f"{label:40s} FAILED: {type(e).__name__}: {str(e)[:200]}")
            break
        dt = time.time() - t0
        info = client.calls[-1]
        try:
            AnalystOutput.model_validate_json(text.strip().removeprefix("```json").removesuffix("```").strip())
            ok = "yes"
        except Exception as e:  # noqa: BLE001
            ok = f"NO ({str(e)[:50]})"
        share = info.reasoning_tokens / info.out_tokens if info.out_tokens else 0.0
        rows.append((dt, info.in_tokens, info.out_tokens, info.reasoning_tokens))
        print(f"{label:40s} {dt:8.1f} {info.in_tokens:7d} {info.out_tokens:8d} {info.reasoning_tokens:10d} {share:6.0%}  {ok}")
    if rows:
        n = len(rows)
        out_t, think = sum(r[2] for r in rows), sum(r[3] for r in rows)
        print(f"\nmean {sum(r[0] for r in rows) / n:.1f} s/call | mean in {sum(r[1] for r in rows) / n:.0f} | mean out {out_t / n:.0f} | "
              f"hidden reasoning = {think / out_t:.0%} of output tokens" if out_t else "")
    print(client.counter.status_line())
    print("quota events:", [(e.kind, e.retry_after_s) for e in client.quota_events] or "none")
    data.close()


if __name__ == "__main__":
    main()
