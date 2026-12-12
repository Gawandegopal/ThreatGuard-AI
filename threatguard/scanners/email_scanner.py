"""Email (.eml) scanner: headers/auth-as-presented, phishing language, embedded
URLs (passed to URL lexical+ML analysis; no HTTP fetch), attachment risk.
Static analysis only - attachments are hashed/inspected by name+bytes, never executed/opened."""
from __future__ import annotations
import hashlib, re
from email import policy
from email.parser import BytesParser
from pathlib import Path

from ..analyzers.header_analyzer import analyze_headers
from ..config import settings
from ..core.risk_engine import Finding, RiskEngine
from ..utils.validators import extract_urls, validate_url
from .url_scanner import scan_url

PHISH_PHRASES = ["verify your account", "confirm your password", "unusual sign-in", "account suspended",
                 "payment failed", "your account will be closed", "act now", "urgent action required",
                 "gift card", "wire transfer", "bank details", "login here", "click here to verify",
                 "password expires", "security alert", "invoice attached", "enable macros"]
URGENCY_RE = re.compile(r"\b(urgent|immediately|within 24 hours|final notice|last chance|act now)\b", re.I)
DANGEROUS_EXTS = {".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".msi", ".dll", ".lnk", ".hta", ".iso", ".img"}


def _body_text(msg) -> tuple[str, str, bool]:
    plain, html = [], []
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "text/plain":
            try: plain.append(part.get_payload(decode=True).decode(part.get_content_charset() or "utf-8", "ignore"))
            except Exception: pass
        elif ctype == "text/html":
            try: html.append(part.get_payload(decode=True).decode(part.get_content_charset() or "utf-8", "ignore"))
            except Exception: pass
    return "\n".join(plain), "\n".join(html), bool(html)


def _scan_email_impl(path, online: bool = False, use_ml: bool = True, deep_attachments: bool = False) -> dict:
    path = Path(path)
    if not path.is_file():
        eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
        return {"name": str(path), "type": "email", "result": eng.assess([Finding("File not found", 0, "email", "heuristic", str(path))], "unknown", checks_ran=False), "details": {}}
    if path.stat().st_size > settings.max_file_size_bytes:
        eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
        return {"name": path.name, "type": "email", "result": eng.assess([Finding(f"File exceeds size limit ({path.stat().st_size} bytes > {settings.max_file_size_bytes})", 0, "email", "heuristic")], "unknown", checks_ran=False), "details": {"size": path.stat().st_size}}
    return _analyze_raw(path.read_bytes(), path.name, online=online, use_ml=use_ml, deep_attachments=deep_attachments)


def _analyze_raw(raw: bytes, name: str, online: bool = False, use_ml: bool = True, deep_attachments: bool = False) -> dict:
    """Complete scan of one RFC822 message (from .eml file OR fetched via IMAP)."""
    findings: list[Finding] = []
    size = len(raw)
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    hdr = analyze_headers(msg)
    plain, html, has_html = _body_text(msg)
    body = plain + "\n" + html
    details = {"headers": hdr, "size": size, "sha256": hashlib.sha256(raw).hexdigest(), "has_html": has_html}

    for m in hdr["mismatches"]:
        findings.append(Finding("Reply-To / From mismatch", 20, "email", "heuristic", m,
                                recommendation="Replying may go to an attacker; contact the sender via a known channel."))
    if not hdr["authentication_results_present"]:
        findings.append(Finding("No SPF/DKIM/DMARC Authentication-Results header in message", 8, "email", "info",
                                "authenticity could not be verified from the message (statuses reported as unavailable)"))
    else:
        for proto in ("spf", "dkim", "dmarc"):
            st = hdr[proto]
            if st == "fail":
                findings.append(Finding(f"{proto.upper()} authentication FAIL (as presented in file)", 20, "email", "heuristic", f"{proto}={st}"))
            elif st == "unavailable":
                findings.append(Finding(f"{proto.upper()} status unavailable in file", 3, "email", "info", f"{proto}=unavailable"))
    subj = hdr["subject"] or ""
    if URGENCY_RE.search(subj):
        findings.append(Finding("Urgency language in subject", 10, "email", "heuristic", subj[:120]))
    low = body.lower()
    hits = [p for p in PHISH_PHRASES if p in low]
    if hits:
        findings.append(Finding(f"Phishing phrases in body ({len(hits)})", min(25, 8 * len(hits)), "email", "heuristic", ", ".join(hits[:6]),
                                recommendation="Treat links/attachments as untrusted; verify via official channel."))
    if has_html and not plain.strip():
        findings.append(Finding("HTML-only email (no plain-text part)", 5, "email", "heuristic", "html-only body"))
    # link text vs href mismatch in HTML
    for text, href in re.findall(r'<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.I | re.S):
        clean_text = re.sub(r"<[^>]+>", "", href)  # href var reused below
        visible = re.sub(r"<[^>]+>", "", text).strip()
        if visible.startswith(("http", "www.")) and visible.strip(" /") != href.strip(" /"):
            findings.append(Finding("Visible link text does not match actual hyperlink target", 20, "email", "heuristic",
                                    f"text={visible[:80]} href={href[:120]}"))
            break

    urls = sorted(set(extract_urls(body)))
    details["embedded_urls"] = urls
    url_summaries = []
    for u in urls[:10]:
        r = scan_url(u, online=online, check_redirects=False, use_ml=use_ml)
        url_summaries.append({"url": u, "risk_score": r["result"].score, "risk_level": r["result"].level,
                              "findings": [f.title for f in r["result"].findings if f.weight]})
        if r["result"].score >= 30:
            findings.append(Finding("Embedded URL scored MEDIUM or higher", 15, "email", "heuristic",
                                    f"{u[:100]} -> {r['result'].score}/100 ({r['result'].level})",
                                    recommendation="Do not click embedded links; verify destination independently."))
    details["embedded_url_analysis"] = url_summaries

    # Z-score anomalies: unusually long subject / many embedded links
    from ..analyzers.anomaly_analyzer import analyze_features, findings_from_anomalies
    _anom = analyze_features({"email_subject_length": len(subj), "embedded_url_count": len(urls)})
    if _anom:
        details["anomalies"] = _anom
        findings.extend(findings_from_anomalies(_anom, "email", max_total_weight=12))

    attachments = []
    for part in msg.walk():
        fname = part.get_filename()
        if not fname:
            continue
        payload = part.get_payload(decode=True) or b""
        ext = Path(fname).suffix.lower()
        att = {"name": fname, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(), "content_type": part.get_content_type()}
        attachments.append(att)
        stem_parts = fname.split(".")
        if ext in DANGEROUS_EXTS:
            findings.append(Finding(f"Dangerous attachment type: {fname}", 30, "email", "signature", ext,
                                    recommendation="Do not open; delete and verify with sender via trusted channel."))
        if len(stem_parts) >= 3 and stem_parts[-2].lower() in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "zip", "txt"}:
            findings.append(Finding(f"Double-extension attachment: {fname}", 20, "email", "heuristic", fname))
        if ext in {".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm"}:
            findings.append(Finding(f"Macro-capable Office attachment: {fname}", 15, "email", "heuristic", ext,
                                    recommendation="Do not enable macros."))
        if deep_attachments and payload and len(payload) <= settings.max_file_size_bytes:
            # Deep static scan of the attachment bytes (temp file, never executed, deleted after).
            import tempfile
            from .file_scanner import scan_file as _scan_file
            tmp = None
            try:
                with tempfile.NamedTemporaryFile(delete=False, suffix=ext or ".bin") as tf:
                    tf.write(payload); tmp = Path(tf.name)
                ar = _scan_file(tmp)
                att["deep_scan"] = {"risk_score": ar["result"].score, "risk_level": ar["result"].level,
                                   "findings": [f.title for f in ar["result"].findings if f.weight]}
                for f in ar["result"].findings:
                    if f.weight:
                        findings.append(Finding(f"Attachment {fname}: {f.title}", f.weight, "email", f.method,
                                                f.evidence, confidence=f.confidence, recommendation=f.recommendation))
            except Exception as _e:
                att["deep_scan"] = {"status": "unavailable", "reason": type(_e).__name__}
            finally:
                if tmp is not None:
                    try: tmp.unlink(missing_ok=True)
                    except OSError: pass
    details["attachments"] = attachments

    eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
    cls = "likely phishing" if any(f.weight >= 20 for f in findings) else "unknown"
    return {"name": name, "type": "email", "result": eng.assess(findings, cls), "details": details}


def scan_email_bytes(raw: bytes, name: str = "email (IMAP)", online: bool = False, use_ml: bool = True, deep_attachments: bool = False) -> dict:
    """Scan raw RFC822 bytes fetched from a mailbox (IMAP). Same complete analysis as .eml."""
    if len(raw) > settings.max_file_size_bytes:
        eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
        return {"name": name, "type": "email", "result": eng.assess([Finding("Email exceeds size limit", 0, "email", "heuristic")], "unknown", checks_ran=False), "details": {"size": len(raw)}}
    return _analyze_raw(raw, name, online=online, use_ml=use_ml, deep_attachments=deep_attachments)


def scan_email(path, online: bool = False, use_ml: bool = True, deep_attachments: bool = False) -> dict:
    """Public wrapper: unreadable files become UNKNOWN, never tracebacks."""
    try:
        return _scan_email_impl(path, online=online, use_ml=use_ml, deep_attachments=deep_attachments)
    except (OSError, PermissionError) as ex:
        eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
        return {"name": str(path), "type": "email",
                "result": eng.assess([Finding(f"Email could not be read: {type(ex).__name__}", 0, "email", "info", str(ex)[:200])], "unknown", checks_ran=False),
                "details": {"error": str(ex)[:300]}}
