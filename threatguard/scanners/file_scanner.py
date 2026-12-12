"""File malware scanner - STATIC analysis only. Files are never executed.

Checks: size limit, hashes, magic signature vs extension, entropy, suspicious
strings/URLs, PE/ELF headers, PDF active content, Office macros, archive listing
with bomb/depth protections, optional YARA, optional ClamAV (opt-in).
URL classifiers are NOT used as malware verdicts; embedded URLs are only listed
as indicators (their lexical risk is reported separately by the URL scanner)."""
from __future__ import annotations
import re, zipfile
from pathlib import Path

from ..analyzers.metadata_analyzer import office_parts, zip_entries
from ..analyzers.yara_analyzer import clamav_scan, yara_scan
from ..config import settings
from ..core.risk_engine import Finding, RiskEngine
from ..utils.file_utils import EXT_EXPECTED, detect_signature, double_extension, extract_strings, hashes, read_head, shannon_entropy
from ..utils.validators import extract_urls

EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".hta", ".lnk", ".iso", ".img", ".apk", ".so", ".elf"}
SUSPICIOUS_STRINGS = ["powershell", "cmd.exe", "rundll32", "regsvr32", "mshta", "certutil -urlcache", "bitsadmin",
                      "wscript", "shellcode", "virtualalloc", "writeprocessmemory", "createprocess", "eval(",
                      "frombase64string", "invoke-expression", "downloadstring", "net.webclient", "/bin/sh", "chmod +x"]
PDF_ACTIVE = [b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile", b"/RichMedia", b"/SubmitForm"]
PE_IMPORT_HINTS = ["wininet", "winhttp", "urlmon", "ws2_32", "kernel32", "advapi32", "crypt32"]


def _scan_zip(path: Path, findings, details, depth: int = 0):
    entries = zip_entries(path)
    details.setdefault("archive_entries", []).extend(entries[:settings.max_archive_entries])
    names = [e["name"] for e in entries]
    execs = [n for n in names if Path(n).suffix.lower() in EXEC_EXTS]
    if execs:
        findings.append(Finding(f"Archive contains executable(s): {', '.join(execs[:5])}", 25, "file", "signature",
                                f"{len(execs)} executable entr(ies)", recommendation="Do not extract/run; scan in an isolated lab or delete."))
    nested = [n for n in names if n.lower().endswith((".zip", ".rar", ".7z"))]
    if nested:
        findings.append(Finding(f"Nested archive(s) inside archive: {len(nested)}", 10, "file", "heuristic", ", ".join(nested[:5])))
    total_uncomp = sum(e["size"] for e in entries); total_comp = path.stat().st_size or 1
    ratio = total_uncomp / total_comp
    details["archive"] = {"entries": len(entries), "uncompressed_bytes": total_uncomp, "ratio": round(ratio, 2), "depth": depth}
    if len(entries) > settings.max_archive_entries:
        findings.append(Finding("Archive entry count exceeds limit (possible bomb/abuse)", 15, "file", "heuristic", f"entries={len(entries)}"))
    if total_uncomp > settings.max_archive_uncompressed_bytes:
        findings.append(Finding("Archive uncompressed size exceeds limit (possible bomb)", 20, "file", "heuristic", f"{total_uncomp} bytes"))
    if ratio > settings.archive_bomb_ratio and total_uncomp > 10 * 1024 * 1024:
        findings.append(Finding("Suspicious compression ratio (archive-bomb heuristic)", 15, "file", "heuristic", f"ratio={ratio:.1f}x"))
    if depth >= settings.max_archive_depth and nested:
        findings.append(Finding("Archive nesting at/over depth limit - deeper levels not expanded", 5, "file", "info", f"depth>={depth}"))


def _scan_file_impl(path, clamav: bool = False, run_yara: bool = True) -> dict:
    path = Path(path); findings: list[Finding] = []
    eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
    if not path.is_file():
        return {"name": str(path), "type": "file", "result": eng.assess([Finding("File not found", 0, "file", "heuristic")], "unknown", checks_ran=False), "details": {}}
    size = path.stat().st_size
    ext = path.suffix.lower()
    detected, mime = detect_signature(path)
    file_hashes = hashes(path)
    details = {"size": size, "extension": ext, "detected_signature": detected, "mime_guess": mime, "hashes": file_hashes}

    if size > settings.max_file_size_bytes:
        findings.append(Finding(f"File exceeds configured size limit ({size} > {settings.max_file_size_bytes} bytes)", 0, "file", "info", "scan aborted before deep checks"))
        return {"name": path.name, "type": "file", "result": eng.assess(findings, "unknown", checks_ran=False), "details": details}
    if size == 0:
        findings.append(Finding("Empty file (0 bytes)", 5, "file", "heuristic", "size=0"))

    expected = EXT_EXPECTED.get(ext)
    if expected and detected != expected and not (detected.startswith(expected.split(" ")[0])):
        findings.append(Finding("Extension/signature mismatch", 20, "file", "signature",
                                f"extension={ext} but magic bytes indicate: {detected}",
                                recommendation="Rename-trick possible; treat content type as the detected signature, not the name."))
    if double_extension(path.name):
        findings.append(Finding("Double extension in filename", 15, "file", "heuristic", path.name))
    if ext in EXEC_EXTS:
        findings.append(Finding("Executable-type file (static analysis only - never executed)", 10, "file", "signature", ext,
                                recommendation="Only run executables from trusted publishers in an isolated environment."))

    head = read_head(path, 4096)
    details["head_entropy"] = shannon_entropy(head)
    if size > 4096:
        from ..analyzers.anomaly_analyzer import analyze_features, findings_from_anomalies
        _anom = analyze_features({"file_head_entropy": details["head_entropy"]})
        if _anom:
            details["anomalies"] = _anom
            findings.extend(findings_from_anomalies(_anom, "file", max_total_weight=12))
    if details["head_entropy"] >= 7.5 and size > 4096:
        findings.append(Finding("High entropy in file head (packing/encryption heuristic)", 10, "file", "heuristic", f"entropy={details['head_entropy']}"))

    strings = extract_strings(path)
    strings_low = "\n".join(strings).lower()
    hits = [s for s in SUSPICIOUS_STRINGS if s in strings_low]
    if hits:
        findings.append(Finding(f"Suspicious API/command strings ({len(hits)})", min(30, 10 * len(hits)), "file", "heuristic", ", ".join(hits[:6]),
                                recommendation="Correlate with reputable AV/YARA results before trusting this file."))
    urls = sorted(set(extract_urls("\n".join(strings))))[:20]
    details["embedded_urls"] = urls
    if urls:
        findings.append(Finding(f"Embedded URL(s) found ({len(urls)}): first shown in details", 5, "file", "heuristic", urls[0][:120],
                                recommendation="Analyze embedded URLs with: python main.py scan url <url>"))

    # PE / ELF static header notes
    if detected.startswith("PE ") or ext in {".exe", ".dll"}:
        if head[:2] == b"MZ":
            details["pe"] = {"mz_header": True}
            lib_hits = [imp for imp in PE_IMPORT_HINTS if imp in strings_low]
            details["pe"]["import_hint_strings"] = lib_hits
            if "virtualalloc" in strings_low and "createprocess" in strings_low:
                findings.append(Finding("PE file contains classic injection/process strings", 25, "file", "heuristic", "virtualalloc + createprocess"))
    if detected.startswith("ELF"):
        details["elf"] = True
        if b"/bin/sh" in Path(path).read_bytes()[:200000].lower():
            findings.append(Finding("ELF contains /bin/sh reference (shell-launch heuristic)", 15, "file", "heuristic"))

    # PDF active content (raw byte markers; nothing is rendered/executed)
    if detected == "PDF" or ext == ".pdf":
        raw = path.read_bytes()[:5 * 1024 * 1024]
        active = [m.decode() for m in PDF_ACTIVE if m in raw]
        details["pdf_active_markers"] = active
        if active:
            findings.append(Finding(f"PDF active-content markers present: {', '.join(active)}", 30, "file", "signature",
                                    ", ".join(active), recommendation="Open only in a hardened reader with JavaScript disabled, or in a sandbox."))

    # Office (zip-based or OLE)
    if ext in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"} or detected.startswith("ZIP"):
        if zipfile.is_zipfile(path):
            op = office_parts(path)
            details["office"] = {k: v for k, v in op.items() if k != "entries"}
            if op["has_macros"]:
                findings.append(Finding("Office document contains macro project (vbaProject)", 30, "file", "signature", "vbaProject.bin present",
                                        recommendation="Do not enable macros; verify sender independently."))
            if ext in {".docx", ".xlsx", ".pptx"} and op["is_zip_based_office"]:
                _scan_zip(path, findings, details)
    if ext in {".doc", ".xls", ".ppt"}:
        findings.append(Finding("Legacy OLE Office format (macro-capable container)", 10, "file", "heuristic", detected))

    # Archives
    if ext == ".zip" or (detected.startswith("ZIP") and ext not in {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}):
        if zipfile.is_zipfile(path):
            _scan_zip(path, findings, details)
    if ext == ".rar" or detected.startswith("RAR"):
        findings.append(Finding("RAR archive: contents not deeply listed in v1.0 (install rarfile+unrar/7z for deeper scan)", 5, "file", "info", detected))
    if ext == ".7z":
        findings.append(Finding("7z archive: contents not deeply listed in v1.0 (install py7zr for deeper scan)", 5, "file", "info", detected))

    # YARA / ClamAV (both static; ClamAV opt-in)
    yara_res = yara_scan(path) if run_yara else {"status": "unavailable", "reason": "--no-yara given", "matches": []}
    details["yara"] = yara_res
    if yara_res.get("matches"):
        findings.append(Finding(f"YARA rule match(es): {', '.join(str(m) for m in yara_res['matches'][:5])}", 50, "file", "signature",
                                str(yara_res["matches"])[:300], recommendation="Treat as suspected malware; isolate and confirm with AV/lab analysis."))
    clam = clamav_scan(path, enabled=clamav)
    details["clamav"] = clam
    if clam.get("infected"):
        findings.append(Finding("ClamAV reports infection (signature detection)", 60, "file", "signature", str(clam.get("matches"))[:300],
                                recommendation="Quarantine/delete; do not run this file."))

    cls = "suspected malicious" if any(f.method == "signature" and f.weight >= 25 for f in findings) else "unknown"
    return {"name": path.name, "type": "file", "result": eng.assess(findings, cls), "details": details}


def scan_file(path, clamav: bool = False, run_yara: bool = True) -> dict:
    """Public wrapper: unreadable/vanished files (e.g. quarantined by real AV
    mid-scan) become UNKNOWN results, never tracebacks."""
    try:
        return _scan_file_impl(path, clamav=clamav, run_yara=run_yara)
    except (OSError, PermissionError) as e:
        eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
        return {"name": str(path), "type": "file",
                "result": eng.assess([Finding(f"File could not be read: {type(e).__name__}", 0, "file", "info", str(e)[:200])], "unknown", checks_ran=False),
                "details": {"error": str(e)[:300]}}
