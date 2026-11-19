"""Write docs/DEMO_SCRIPT.md from results/demo/*.json, the saved cases and results/site_data.json (nothing typed by hand). `--check` exits 1 if the file is out of date.

  python scripts/select_demo_cases.py && python scripts/make_demo_script.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.demo import key_of, render_demo_md


def main() -> None:
    sel = json.loads((ROOT / "results" / "demo" / "demo_cases.json").read_text(encoding="utf-8"))
    checks = json.loads((ROOT / "results" / "demo" / "demo_checks.json").read_text(encoding="utf-8"))
    site = json.loads((ROOT / "results" / "site_data.json").read_text(encoding="utf-8"))
    cases = {}
    for f in (ROOT / "results" / "final" / "cases").glob("*.json"):
        if f.name != "progress.json":
            d = json.loads(f.read_text(encoding="utf-8"))
            cases[key_of(d)] = d
    new = render_demo_md(sel, cases, checks, site)
    path = ROOT / "docs" / "DEMO_SCRIPT.md"
    if "--check" in sys.argv:
        sys.exit(0 if path.exists() and path.read_text(encoding="utf-8") == new else 1)
    path.write_text(new, encoding="utf-8")
    print(f"written {path.relative_to(ROOT)} ({len(new.splitlines())} lines)")


if __name__ == "__main__":
    main()
