"""Optional YARA scanning. If yara-python or rules are absent this reports UNAVAILABLE
honestly instead of pretending a check ran."""
from __future__ import annotations
import shutil, subprocess
from pathlib import Path
from ..config import settings


def yara_scan(path: Path) -> dict:
    rules = sorted(settings.rules_dir.glob("*.yar")) + sorted(settings.rules_dir.glob("*.yara"))
    try:
        import yara  # type: ignore
    except ImportError:
        yara = None
    if yara is not None and rules:
        try:
            compiled = yara.compile(filepaths={f"r{i}": str(r) for i, r in enumerate(rules)})
            matches = [str(m) for m in compiled.match(str(path))]
            return {"status": "ran", "matches": matches}
        except Exception as e:
            return {"status": "unavailable", "reason": f"YARA error: {e}", "matches": []}
    exe = shutil.which("yara") or shutil.which(settings.clamav_path.replace("clamscan", "yara"))
    if exe and rules:
        try:
            r = subprocess.run([exe, "-r", str(settings.rules_dir), str(path)],
                               capture_output=True, text=True, timeout=60, shell=False)
            return {"status": "ran", "matches": [ln for ln in r.stdout.splitlines() if ln.strip()]}
        except Exception as e:
            return {"status": "unavailable", "reason": str(e), "matches": []}
    return {"status": "unavailable",
            "reason": "yara-python not installed and/or no rules in rules/ (*.yar). Local heuristic checks still ran.",
            "matches": []}


def clamav_scan(path: Path, enabled: bool = False) -> dict:
    """Runs clamscan only when explicitly enabled (static scan; file is never executed)."""
    if not enabled:
        return {"status": "unavailable", "reason": "ClamAV disabled (pass --clamav to enable)", "matches": []}
    exe = shutil.which(settings.clamav_path)
    if not exe:
        return {"status": "unavailable", "reason": "clamscan binary not found on PATH", "matches": []}
    try:
        r = subprocess.run([exe, "--no-summary", str(path)], capture_output=True, text=True, timeout=120, shell=False)
        out = (r.stdout or "") + (r.stderr or "")
        infected = "FOUND" in out
        return {"status": "ran", "matches": [out.strip()[:500]] if infected else [], "infected": infected}
    except Exception as e:
        return {"status": "unavailable", "reason": str(e), "matches": []}
