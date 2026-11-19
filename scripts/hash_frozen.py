"""SHA-256 of every frozen / result file (no model calls). Used to prove that wrap-up work changed nothing frozen.

  python scripts/hash_frozen.py before     # writes results/final/hashes_before.json
  python scripts/hash_frozen.py after      # writes results/final/hashes_after.json and compares with hashes_before.json (exit 1 if different)

Covered: results/final/** (except hashes_*.json), results/replay/**, results/replay_final/**, configs/frozen_week1.json, configs/protocol*.json, the prompt files, the gate,
the verifier, the prompt library, the corruption code, data/processed/manifest*.csv (test scenario ids).
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def files() -> list[Path]:
    out: list[Path] = []
    for base in ("results/final", "results/replay", "results/replay_final", "src/evicf/agents/prompts"):
        out += [p for p in (ROOT / base).rglob("*") if p.is_file() and not p.name.startswith("hashes_")]
    for pat in ("configs/frozen_week1.json", "configs/protocol*.json", "data/processed/manifest*.csv", "src/evicf/agents/gate.py", "src/evicf/agents/verifier.py",
                "src/evicf/agents/promptlib.py", "src/evicf/data/corruption.py"):
        out += [p for p in ROOT.glob(pat) if p.is_file()]
    return sorted(set(out))


def digest() -> dict[str, str]:
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in files()}


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "before"
    d = digest()
    out = ROOT / "results" / "final" / f"hashes_{mode}.json"
    out.write_text(json.dumps({"files": len(d), "sha256": d}, indent=0), encoding="utf-8")
    print(f"{mode}: {len(d)} files hashed -> {out.relative_to(ROOT)}")
    if mode == "after":
        b = json.loads((ROOT / "results" / "final" / "hashes_before.json").read_text(encoding="utf-8"))["sha256"]
        diff = sorted(k for k in set(b) | set(d) if b.get(k) != d.get(k))
        print("IDENTICAL to hashes_before.json" if not diff else f"DIFFERENT in {len(diff)} files: {diff[:20]}")
        return 1 if diff else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
