"""
make_zip.py  --  [Member C: Integration]

Builds IS_Project_Source.zip for submission: source code, configuration
template, documentation and run instructions.

Left out on purpose: venv/, .git/, .env (real secrets), storage/ and *.db
(runtime data), caches, and the Word report (submitted as its own file).

    python make_zip.py
"""
from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "IS_Project_Source.zip"

SKIP_DIRS = {"venv", ".git", "storage", "__pycache__", ".pytest_cache", "instance", ".claude"}
SKIP_NAMES = {".env", OUTPUT.name}
SKIP_SUFFIXES = {".db", ".db-journal", ".pyc", ".docx", ".zip", ".tmp"}


def wanted(path: Path) -> bool:
    relative = path.relative_to(ROOT)
    if any(part in SKIP_DIRS for part in relative.parts):
        return False
    return path.name not in SKIP_NAMES and path.suffix not in SKIP_SUFFIXES


def main() -> None:
    files = sorted(p for p in ROOT.rglob("*") if p.is_file() and wanted(p))
    with zipfile.ZipFile(OUTPUT, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, path.relative_to(ROOT).as_posix())
    print(f"wrote {OUTPUT.name}: {len(files)} files, {OUTPUT.stat().st_size // 1024} KB")
    with zipfile.ZipFile(OUTPUT) as archive:
        names = archive.namelist()
    assert ".env" not in names and not any(n.endswith(".db") for n in names)
    assert ".env.example" in names and "README.md" in names


if __name__ == "__main__":
    main()
