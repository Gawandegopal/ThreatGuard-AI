"""Static metadata extraction (no file execution, nothing opened by another app)."""
from __future__ import annotations
import zipfile
from pathlib import Path

def zip_entries(path: Path):
    try:
        with zipfile.ZipFile(path) as z:
            return [{"name": i.filename, "size": i.file_size, "compress_size": i.compress_size} for i in z.infolist()]
    except Exception:
        return []

def office_parts(path: Path) -> dict:
    entries = zip_entries(path)
    names = [e["name"] for e in entries]
    return {
        "is_zip_based_office": any(n.startswith(("word/","xl/","ppt/")) for n in names),
        "has_macros": any(n.lower().endswith("vbaproject.bin") or "macros" in n.lower() for n in names),
        "has_external_links": any("externalkeywords" in n.lower() or "externallinks" in n.lower() for n in names),
        "entries": entries,
    }
