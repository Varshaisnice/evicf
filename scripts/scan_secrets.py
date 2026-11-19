"""D1: secrets scan. Looks for API keys / secrets in a folder tree and/or in zip files WITHOUT ever printing a secret (only counts and file paths).

  python scripts/scan_secrets.py                         # the repo (skips .venv and .git/objects pack data, which cannot be searched as text; .git is checked with git commands instead)
  python scripts/scan_secrets.py --zip a.zip --zip b.zip # also scan the contents of zip files (members are read in memory)
  python scripts/scan_secrets.py --no-tree --zip a.zip   # zips only (fast)

What is searched for: (1) the exact values of every secret-looking variable in .env (read into memory only; names containing KEY, SECRET, TOKEN or PASSWORD), (2) generic key patterns
(Google 'AIza' keys, 'sk-' keys, GitHub tokens, bearer headers, private-key blocks, 'key=<long string>' in URLs). Exit code 0 = nothing found.
"""
from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".venv", "__pycache__", ".pytest_cache", ".git"}
PATTERNS = {
    "google_api_key": re.compile(rb"AIza[0-9A-Za-z_\-]{30,}"),
    "sk_key": re.compile(rb"\bsk-[A-Za-z0-9_\-]{20,}"),
    "github_token": re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    "bearer_header": re.compile(rb"[Bb]earer\s+[A-Za-z0-9._\-]{25,}"),
    "private_key_block": re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "url_key_param": re.compile(rb"[?&](?:api_)?key=[A-Za-z0-9_\-]{20,}"),
    "oauth_token": re.compile(rb"\bya29\.[A-Za-z0-9_\-]{20,}"),
}


def env_secrets(env: Path) -> list[bytes]:
    vals = []
    if env.exists():
        for line in env.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                v = v.strip().strip('"').strip("'")
                if any(w in k.upper() for w in ("KEY", "SECRET", "TOKEN", "PASSWORD")) and len(v) >= 8:
                    vals.append(v.encode())
    return vals


def scan_bytes(name: str, data: bytes, secrets: list[bytes], hits: list[tuple[str, str]]) -> None:
    for i, s in enumerate(secrets):
        if s in data:
            hits.append((name, f".env value #{i + 1}"))
    for label, rx in PATTERNS.items():
        if rx.search(data):
            hits.append((name, label))


def scan_tree(root: Path, secrets: list[bytes]) -> tuple[int, list[tuple[str, str]]]:
    n, hits = 0, []
    for p in root.rglob("*"):
        if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS):
            if p.relative_to(root).as_posix() == ".env":  # the one place a key is SUPPOSED to live (git-ignored, never packaged); reported separately in main()
                continue
            n += 1
            try:
                with open(p, "rb") as f:
                    carry = b""
                    while True:
                        chunk = f.read(32 * 1024 * 1024)
                        if not chunk:
                            break
                        scan_bytes(p.relative_to(root).as_posix(), carry + chunk, secrets, hits)
                        carry = chunk[-512:]
            except OSError:
                hits.append((p.relative_to(root).as_posix(), "UNREADABLE"))
    return n, hits


def scan_zip(zp: Path, secrets: list[bytes]) -> tuple[int, list[tuple[str, str]]]:
    hits, n = [], 0
    with zipfile.ZipFile(zp) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            n += 1
            if Path(info.filename).name == ".env":
                hits.append((info.filename, ".env file is inside the zip"))
            scan_bytes(info.filename, z.read(info.filename), secrets, hits)
    return n, hits


def main() -> int:
    secrets = env_secrets(ROOT / ".env")
    print(f"{len(secrets)} secret value(s) loaded from .env into memory (not printed); {len(PATTERNS)} generic patterns")
    bad = 0
    import subprocess

    ign = subprocess.run(["git", "check-ignore", "-q", ".env"], cwd=ROOT).returncode == 0
    tracked = subprocess.run(["git", "ls-files", "--error-unmatch", ".env"], cwd=ROOT, capture_output=True).returncode == 0
    print(f".env present locally: {(ROOT / '.env').exists()}; git-ignored: {ign}; tracked by git: {tracked}")
    if "--no-tree" in sys.argv:  # used by the tests and by quick zip checks: skip the (slow, 1.5 GB) repo tree
        n, hits = 0, []
    else:
        n, hits = scan_tree(ROOT, secrets)
    if tracked or not ign:
        hits.append((".env", "NOT safely ignored by git"))
    print(f"repo tree: {n} files scanned; findings: {len(hits)}")
    for name, why in sorted(set(hits))[:50]:
        print("   -", name, "|", why)
    bad += len(hits)
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--zip":
            zp = Path(args[i + 1])
            n, hits = scan_zip(zp, secrets)
            print(f"zip {zp.name}: {n} members scanned; findings: {len(hits)}")
            for name, why in sorted(set(hits))[:50]:
                print("   -", name, "|", why)
            bad += len(hits)
    print("SECRETS SCAN: CLEAN" if bad == 0 else f"SECRETS SCAN: {bad} FINDING(S): see above (values are never printed)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
