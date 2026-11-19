"""Write docs/CLOSEOUT.md (see src/evicf/closeout.py). `--check` exits 1 if the file is out of date.

  python scripts/make_closeout.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from evicf.closeout import closeout_md


def main() -> None:
    new = closeout_md(ROOT)
    path = ROOT / "docs" / "CLOSEOUT.md"
    if "--check" in sys.argv:
        sys.exit(0 if path.exists() and path.read_text(encoding="utf-8") == new else 1)
    path.write_text(new, encoding="utf-8")
    print(f"written {path.relative_to(ROOT)} ({len(new.splitlines())} lines)")


if __name__ == "__main__":
    main()
