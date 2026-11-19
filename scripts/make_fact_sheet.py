"""Regenerate docs/FACT_SHEET.md and the generated tables inside other docs from the data files.

  python scripts/make_fact_sheet.py            # rewrite
  python scripts/make_fact_sheet.py --check    # exit 1 if a doc is out of date (used by a test)

Marker blocks (<!-- BEGIN name --> ... <!-- END name -->) in docs/DECISIONS.md and docs/ARCHITECTURE.md are refreshed too.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evicf.facts import ROOT, collect_facts
from evicf.factdocs import fact_sheet_md, module_status_md, shortcut_table_md, update_marked_blocks


def main() -> None:
    check = "--check" in sys.argv
    facts = collect_facts()
    if facts is None:
        sys.exit("data/results files are missing; run build_dataset.py, build_synthetic.py and the audits first")
    docs = ROOT / "docs"
    sheet = docs / "FACT_SHEET.md"
    new = fact_sheet_md(facts)
    stale = []
    if not sheet.exists() or sheet.read_text(encoding="utf-8") != new:
        stale.append(str(sheet))
        if not check:
            sheet.write_text(new, encoding="utf-8")
    for name, blocks in (
        ("DECISIONS.md", {"shortcut_table": shortcut_table_md(facts)}),
        ("ARCHITECTURE.md", {"module_status": module_status_md()}),
    ):
        path = docs / name
        if not path.exists():
            continue
        before = path.read_text(encoding="utf-8")
        if check:
            tmp = path.with_suffix(".tmp")
            tmp.write_text(before, encoding="utf-8")
            changed = update_marked_blocks(tmp, blocks)
            tmp.unlink()
        else:
            changed = update_marked_blocks(path, blocks)
        if changed:
            stale.append(str(path))
    print(("STALE: " if check and stale else "updated: " if stale else "up to date: ") + (", ".join(stale) or "all docs"))
    if check and stale:
        sys.exit(1)


if __name__ == "__main__":
    main()
