"""Folder scanner: dispatch each supported file to its scanner (v1.0: .eml/.url-text/files).
Unsupported types are listed as skipped, never silently counted as clean."""
from __future__ import annotations
from pathlib import Path
from ..config import settings
from ..core.risk_engine import Finding, RiskEngine
from .email_scanner import scan_email
from .file_scanner import scan_file

SKIP_EXTS = {".tmp", ".part", ".crdownload", ".pyc", ".pyo"}


def scan_folder(folder, recursive: bool = False, clamav: bool = False) -> dict:
    folder = Path(folder); eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
    if not folder.is_dir():
        return {"name": str(folder), "type": "folder", "result": eng.assess([Finding("Folder not found", 0, "folder", "heuristic")], "unknown", checks_ran=False), "details": {}}
    files = sorted(p for p in (folder.rglob("*") if recursive else folder.glob("*")) if p.is_file())
    per_file, skipped = [], []
    findings: list[Finding] = []
    for p in files:
        if p.suffix.lower() in SKIP_EXTS:
            skipped.append(p.name); continue
        r = scan_email(p) if p.suffix.lower() == ".eml" else scan_file(p, clamav=clamav)
        per_file.append({"name": p.name, "type": r["type"], "risk_score": r["result"].score, "risk_level": r["result"].level,
                         "findings": [f.title for f in r["result"].findings if f.weight]})
        if r["result"].score >= 30:
            findings.append(Finding(f"{p.name}: {r['result'].score}/100 ({r['result'].level})", 0, "folder", "info",
                                    "; ".join(f.title for f in r["result"].findings if f.weight)[:250]))
    worst = max((x["risk_score"] for x in per_file), default=None)
    if worst is None:
        result = eng.assess([], "unknown", checks_ran=False)
    else:
        result = eng.assess([Finding("Folder worst-file score shown per-file; folder score = worst file", worst, "folder", "heuristic", f"worst={worst}/100")],
                            "unknown")
    return {"name": str(folder), "type": "folder", "result": result,
            "details": {"files_scanned": len(per_file), "skipped": skipped, "per_file": per_file,
                        "note": "Folder score = worst scanned file. UNKNOWN if nothing could be scanned."}}
