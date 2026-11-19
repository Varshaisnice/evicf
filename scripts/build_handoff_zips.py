"""D5: build the two handoff zips OUTSIDE the repository folder, list their contents, and run the secrets scan on the zip contents.

  python scripts/build_handoff_zips.py [--out DIR]       # default DIR = the parent of the repository folder

evicf_handoff_ui.zip       the repository without .env, .venv, .git, caches (cache/*), the raw dataset (data/raw/*) and the 238 MB rebuildable data/processed/flows.pkl; WITH docs, src, configs, scripts, tests,
                           app, results (replay, replay_final, final, posthoc, demo, site_data.json and the small audit files), data/processed (cases, manifests, evidence stores) and .env.example.
evicf_handoff_writers.zip  docs/FINAL_REPORT.md, FACT_SHEET.md, CLAIMS.md, DEMO_SCRIPT.md, REFERENCES.md and the tables used (results/site_data.json, results/posthoc/*.json, the shortcut-audit tables);
                           the project has no image figures, every table is inside the markdown files.
Also writes <name>_listing.txt next to each zip (every member with its size). The secrets scan (scripts/scan_secrets.py --no-tree --zip ...) must report CLEAN or the script exits 1.
"""
from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

EXCLUDE_DIRS = {".venv", ".git", "__pycache__", ".pytest_cache", ".mypy_cache", "node_modules"}
EXCLUDE_FILES = {".env"}
EXCLUDE_PREFIXES = ("data/raw/", "cache/")  # keep only the .gitkeep files of these folders
KEEP = {"data/raw/.gitkeep", "cache/.gitkeep"}
EXCLUDE_EXACT = {"data/processed/flows.pkl"}  # rebuildable cache, 238 MB


def ui_members() -> list[Path]:
    out = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        if set(p.relative_to(ROOT).parts) & EXCLUDE_DIRS or p.name in EXCLUDE_FILES or p.suffix == ".pyc":
            continue
        if rel in EXCLUDE_EXACT or (rel.startswith(EXCLUDE_PREFIXES) and rel not in KEEP):
            continue
        out.append(p)
    return out


def writers_members() -> list[Path]:
    names = ["docs/FINAL_REPORT.md", "docs/FACT_SHEET.md", "docs/CLAIMS.md", "docs/DEMO_SCRIPT.md", "docs/REFERENCES.md", "results/site_data.json",
             "results/shortcut_audit.md", "results/shortcut_audit_synthetic.md"]
    out = [ROOT / n for n in names] + sorted((ROOT / "results" / "posthoc").glob("*.json"))
    missing = [p for p in out if not p.exists()]
    if missing:
        raise SystemExit(f"missing files for the writers zip: {[m.name for m in missing]}")
    return out


def write_zip(path: Path, members: list[Path]) -> tuple[int, int]:
    if path.exists():
        path.unlink()
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for p in members:
            z.write(p, p.relative_to(ROOT).as_posix())
    listing = path.with_name(path.stem + "_listing.txt")
    with zipfile.ZipFile(path) as z:
        lines = [f"{i.file_size:>12,d}  {i.filename}" for i in z.infolist()]
    listing.write_text(f"{path.name}: {len(lines)} members\n" + "\n".join(lines) + "\n", encoding="utf-8")
    return len(members), path.stat().st_size


def main() -> int:
    out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else ROOT.parent
    assert ROOT not in out.resolve().parents and out.resolve() != ROOT, "the zips must be written OUTSIDE the repository folder"
    out.mkdir(parents=True, exist_ok=True)
    jobs = [("evicf_handoff_ui.zip", ui_members()), ("evicf_handoff_writers.zip", writers_members())]
    zips = []
    for name, members in jobs:
        n, size = write_zip(out / name, members)
        print(f"{name}: {n} files, {size / 1e6:.1f} MB compressed -> {out / name}")
        zips.append(out / name)
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "scan_secrets.py"), "--no-tree", *sum([["--zip", str(z)] for z in zips], [])], cwd=ROOT, capture_output=True, text=True)
    print(r.stdout.strip())
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
