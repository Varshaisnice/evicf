"""Check your API key / local model works and that the cache is saving tokens.

  python scripts/smoke_test_llm.py            # uses EVICF_BACKEND from .env
  EVICF_BACKEND=mock python scripts/smoke_test_llm.py
Second run of the same prompt should show a cache hit and zero billed tokens.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.config import Settings
from evicf.llm.cache import estimate_cost
from evicf.llm.client import make_client


def main() -> None:
    s = Settings()
    client = make_client(s)
    prompt = 'Reply with JSON {"ok": true, "word": "<any one word>"} and nothing else.'
    for i in range(2):
        out = client.complete_json(prompt, lambda d: d, tag="smoke")
        print(f"call {i + 1}: {out}")
    u = client.cache.usage_summary("smoke")
    print(u)
    print(f"cost if uncached: ${estimate_cost(u, s.price_in_per_m, s.price_out_per_m):.6f}")
    print(f"actually billed : ${estimate_cost(u, s.price_in_per_m, s.price_out_per_m, billed_only=True):.6f}")


if __name__ == "__main__":
    main()
