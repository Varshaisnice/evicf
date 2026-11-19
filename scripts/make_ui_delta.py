"""Write docs/UI_SPEC_DELTA.md from the files in the repo (see src/evicf/ui_delta.py). `--check` exits 1 if the file on disk is out of date.

  python scripts/make_ui_delta.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.ui_delta import delta_md


def main() -> None:
    new = delta_md(ROOT)
    path = ROOT / "docs" / "UI_SPEC_DELTA.md"
    if "--check" in sys.argv:
        sys.exit(0 if path.exists() and path.read_text(encoding="utf-8") == new else 1)
    path.write_text(new, encoding="utf-8")
    print(f"written {path.relative_to(ROOT)} ({len(new.splitlines())} lines)")


if __name__ == "__main__":
    main()
