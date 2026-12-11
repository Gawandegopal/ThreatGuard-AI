"""Email header analysis (SPF/DKIM/DMARC are read from Authentication-Results when present).

Important honesty note: header values present in a .eml file can be forged by the
sender. Results are reported as 'as present in file', not as independently verified."""
from __future__ import annotations
import re
from email.utils import parseaddr

def analyze_headers(msg) -> dict:
    frm = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_addr = msg.get("Return-Path", "")
    from_name, from_addr = parseaddr(frm)
    _, reply_addr = parseaddr(reply_to) if reply_to else ("", "")
    _, return_addr_parsed = parseaddr(return_addr) if return_addr else ("", "")
    auth = msg.get("Authentication-Results", "") or ""
    auth_low = auth.lower()
    def _status(proto):
        m = re.search(rf"{proto}=(\w+)", auth_low)
        return m.group(1) if m else "unavailable"
    mismatches = []
    if reply_addr and from_addr and reply_addr.lower() != from_addr.lower():
        mismatches.append(f"Reply-To ({reply_addr}) differs from From ({from_addr})")
    if "x-mailer" in [k.lower() for k in msg.keys()] and not msg.get("X-Mailer"):
        pass
    return {
        "from": frm, "from_name": from_name, "from_address": from_addr,
        "reply_to": reply_to, "return_path": return_addr,
        "subject": msg.get("Subject", ""),
        "date": msg.get("Date", ""), "message_id": msg.get("Message-ID", ""),
        "spf": _status("spf"), "dkim": _status("dkim"), "dmarc": _status("dmarc"),
        "authentication_results_present": bool(auth),
        "reply_to_mismatch": bool(reply_addr and from_addr and reply_addr.lower() != from_addr.lower()),
        "mismatches": mismatches,
        "received_hops": len(msg.get_all("Received", [])),
        "headers": {k: str(v)[:300] for k, v in msg.items()},
    }
