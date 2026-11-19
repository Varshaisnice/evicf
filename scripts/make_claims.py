"""Write docs/CLAIMS.md from results/site_data.json (nothing typed by hand). `--check` exits 1 if the file on disk is out of date.

  python scripts/make_claims.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.claims_doc import claims_md


def main() -> None:
    site = json.loads((ROOT / "results" / "site_data.json").read_text(encoding="utf-8"))
    new = claims_md(site)
    path = ROOT / "docs" / "CLAIMS.md"
    if "--check" in sys.argv:
        sys.exit(0 if path.exists() and path.read_text(encoding="utf-8") == new else 1)
    path.write_text(new, encoding="utf-8")
    print(f"written {path.relative_to(ROOT)} ({len(new.splitlines())} lines)")


if __name__ == "__main__":
    main()
