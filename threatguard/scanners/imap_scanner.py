"""Direct email-address scanning.

Two modes, clearly distinguished in output:
1. COMPLETE mailbox scan (default): log in over IMAPS to the address's provider,
   fetch recent messages, and run the full email scanner on each (headers/auth,
   body phishing, embedded URLs, attachments, optional deep attachment scan).
   Requires an app-password where the provider demands one (e.g. Gmail). The
   password is used only for login, is never stored, logged, or saved to the DB.
2. Address-only check (--address-only): no login. Syntax/domain/DNS (MX, SPF,
   DMARC) analysis of the address itself. This does NOT read any mailbox contents
   and is labelled as such - it is not a complete email scan.
"""
from __future__ import annotations
import imaplib, os, re
from email.utils import parseaddr

from ..analyzers.domain_analyzer import BRANDS
from ..config import settings
from ..core.risk_engine import Finding, RiskEngine
from .email_scanner import scan_email_bytes

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
DISPOSABLE = {"mailinator.com", "guerrillamail.com", "10minutemail.com", "temp-mail.org", "throwaway.email", "yopmail.com", "sharklasers.com", "trashmail.com"}
FREEMAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "protonmail.com", "icloud.com", "aol.com"}
ROLE_LOCALS = {"support", "admin", "info", "sales", "security", "noreply", "no-reply", "billing", "helpdesk"}

# domain -> IMAP host (port 993 IMAPS)
PROVIDERS = {
    "gmail.com": "imap.gmail.com", "googlemail.com": "imap.gmail.com",
    "outlook.com": "imap-mail.outlook.com", "hotmail.com": "imap-mail.outlook.com",
    "live.com": "imap-mail.outlook.com", "yahoo.com": "imap.mail.yahoo.com",
    "icloud.com": "imap.mail.me.com", "me.com": "imap.mail.me.com",
    "aol.com": "imap.aol.com", "protonmail.com": "127.0.0.1",
}


def looks_like_email(s: str) -> bool:
    return bool(EMAIL_RE.match((s or "").strip()))


def suggest_imap_server(address: str) -> str | None:
    domain = parseaddr(address)[1].rsplit("@", 1)[-1].lower() if "@" in address else ""
    return PROVIDERS.get(domain)


def _dns_checks(domain: str) -> dict:
    """MX/SPF/DMARC via dnspython if available; otherwise honestly unavailable."""
    out = {"mx": [], "spf": None, "dmarc": None, "status": "unavailable", "reason": "dnspython not installed"}
    try:
        import dns.resolver  # type: ignore
    except ImportError:
        return out
    r = dns.resolver.Resolver(); r.lifetime = 5.0
    out["status"] = "ok"; out.pop("reason", None)
    try:
        out["mx"] = [str(a.exchange).rstrip(".") for a in r.resolve(domain, "MX", raise_on_no_answer=False)]
    except Exception:
        out["mx"] = []
    try:
        txts = r.resolve(domain, "TXT", raise_on_no_answer=False)
        joined = " ".join(b"".join(p for p in a.strings).decode("utf-8", "ignore") for a in txts)
        out["spf"] = joined[:300] if "v=spf1" in joined else "no SPF TXT record found"
    except Exception:
        out["spf"] = "lookup failed"
    try:
        recs = r.resolve(f"_dmarc.{domain}", "TXT", raise_on_no_answer=False)
        joined = " ".join(b"".join(p for p in a.strings).decode("utf-8", "ignore") for a in recs)
        out["dmarc"] = joined[:300] if "DMARC" in joined else "no DMARC record"
    except Exception:
        out["dmarc"] = "lookup failed"
    return out


def scan_address_only(address: str) -> dict:
    """No-login analysis of a bare email address (labelled NOT a mailbox scan)."""
    findings: list[Finding] = []
    eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
    addr = (address or "").strip()
    _, parsed = parseaddr(addr)
    if not looks_like_email(parsed or addr):
        return {"name": addr, "type": "email-address",
                "result": eng.assess([Finding("Invalid email address syntax", 0, "email", "heuristic", addr)], "invalid", checks_ran=False),
                "details": {"address": addr, "mode": "address-only"}}
    local, domain = parsed.rsplit("@", 1); local_l, domain_l = local.lower(), domain.lower()
    dns = _dns_checks(domain_l)
    details = {"address": parsed, "local_part": local, "domain": domain_l, "mode": "address-only",
               "dns": dns, "note": "Address-only check: no mailbox was accessed. Use without --address-only (IMAP app-password) for a complete scan of the emails."}
    if domain_l in DISPOSABLE:
        findings.append(Finding("Disposable/temporary email domain", 20, "email", "heuristic", domain_l,
                                recommendation="Treat mail from disposable domains with extra suspicion."))
    brand_hits = [b for b in BRANDS if b in domain_l.replace(".", "") and domain_l not in (f"{b}.com",)]
    if brand_hits:
        findings.append(Finding("Brand-like name in non-official domain", 25, "email", "heuristic", ", ".join(brand_hits),
                                recommendation="Verify the sender domain is the brand's real domain."))
    if local_l in ROLE_LOCALS and domain_l in FREEMAIL:
        findings.append(Finding("Generic role local-part on a free-mail domain (common spoof pattern)", 15, "email", "heuristic", parsed))
    if any(k in local_l for k in ("verify", "secure", "login", "password", "account", "support", "bank")) and domain_l not in FREEMAIL:
        findings.append(Finding("Suspicious keywords in local part", 10, "email", "heuristic", local))
    if dns.get("status") == "ok":
        if not dns["mx"]:
            findings.append(Finding("Domain has no MX records (cannot normally receive mail)", 15, "email", "heuristic", domain_l))
        if dns.get("dmarc") in ("no DMARC record", "lookup failed"):
            findings.append(Finding("No DMARC record for domain (spoofing protection missing)", 8, "email", "heuristic", domain_l))
        if isinstance(dns.get("spf"), str) and dns["spf"].startswith("no SPF"):
            findings.append(Finding("No SPF record for domain", 8, "email", "heuristic", domain_l))
    cls = "suspicious address" if findings and max((f.weight for f in findings), default=0) >= 20 else "unknown"
    return {"name": parsed, "type": "email-address", "result": eng.assess(findings, cls), "details": details}


def get_password(password_env: str | None) -> str:
    """Password from env var only (caller prompts interactively). Never logged."""
    env_name = password_env or os.getenv("TG_IMAP_PASSWORD_ENV", "") or "TG_IMAP_PASSWORD"
    val = os.getenv(env_name, "")
    if not val and password_env:
        raise RuntimeError(f"Environment variable {env_name} is not set (or empty).")
    return val


def fetch_and_scan(address: str, password: str, imap_server: str | None = None, imap_port: int = 993,
                   folder: str = "INBOX", limit: int = 5, search_from: str | None = None,
                   subject_contains: str | None = None, online: bool = False, use_ml: bool = True,
                   deep_attachments: bool = True) -> list[dict]:
    """Fetch the newest `limit` messages from the mailbox and completely scan each.
    Raises RuntimeError with an actionable message on connection/login problems."""
    _, parsed = parseaddr((address or "").strip())
    if not looks_like_email(parsed):
        raise RuntimeError(f"Invalid email address: {address!r}")
    server = imap_server or suggest_imap_server(parsed)
    if not server:
        domain = parsed.rsplit("@", 1)[-1]
        raise RuntimeError(
            f"Unknown IMAP server for domain {domain!r}. Pass --imap-server <host:port> (e.g. your provider's IMAP host), "
            f"or use --address-only for a no-login address check.")
    if server == "127.0.0.1" and parsed.lower().endswith("protonmail.com"):
        raise RuntimeError("Proton Mail needs the Proton Bridge IMAP server (usually 127.0.0.1:1143) - pass --imap-server 127.0.0.1 --imap-port 1143.")
    conn = None
    try:
        conn = imaplib.IMAP4_SSL(server, imap_port, timeout=30)
        conn.login(parsed, password)
    except imaplib.IMAP4.error as e:
        raise RuntimeError(f"IMAP login failed for {parsed}@{server}: {e}. Use an app-password if your provider requires one (Gmail: App Passwords in Google Account settings).")
    except OSError as e:
        raise RuntimeError(f"Could not connect to IMAP server {server}:{imap_port}: {e}")
    results: list[dict] = []
    try:
        typ, _ = conn.select(folder, readonly=True)
        if typ != "OK":
            raise RuntimeError(f"Could not open mailbox folder {folder!r}.")
        criteria = "ALL"
        if search_from:
            criteria = f'(FROM "{search_from}")'
        elif subject_contains:
            criteria = f'(SUBJECT "{subject_contains}")'
        typ, data = conn.uid("SEARCH", None, criteria)
        if typ != "OK" or not data or not data[0]:
            return []
        uids = data[0].split()[-max(1, limit):]
        for uid in uids:
            typ, fetched = conn.uid("FETCH", uid, "(RFC822)")
            if typ != "OK" or not fetched:
                continue
            raw = b"".join(part[1] for part in fetched if isinstance(part, tuple) and isinstance(part[1], (bytes, bytearray)))
            scan = scan_email_bytes(raw, name=f"{folder} UID {uid.decode()} <{parsed}>", online=online, use_ml=use_ml,
                                    deep_attachments=deep_attachments)
            scan["details"]["source"] = "imap"
            scan["details"]["mailbox"] = parsed
            scan["details"]["folder"] = folder
            scan["details"]["uid"] = uid.decode()
            results.append(scan)
        return results
    finally:
        try:
            if conn is not None:
                conn.logout()
        except Exception:
            pass
