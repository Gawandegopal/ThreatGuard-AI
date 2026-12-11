"""Optional threat-intelligence lookups. Read-only reputation queries by URL/hash.
Files are NEVER uploaded. Without API keys each source reports UNAVAILABLE."""
from __future__ import annotations
import hashlib
from ..config import settings

TIMEOUT = 8

def _requests():
    try:
        import requests
        return requests
    except ImportError:
        return None


def virustotal_url(url: str) -> dict:
    key = settings.virustotal_api_key
    if not key:
        return {"service": "VirusTotal", "status": "unavailable", "reason": "VIRUSTOTAL_API_KEY not set"}
    req = _requests()
    if req is None:
        return {"service": "VirusTotal", "status": "unavailable", "reason": "requests not installed"}
    uid = hashlib.sha256(url.encode()).hexdigest()
    try:
        r = req.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": key}, timeout=TIMEOUT)
        if r.status_code == 404:
            return {"service": "VirusTotal", "status": "unknown", "reason": "URL not in VirusTotal dataset (not the same as safe)"}
        r.raise_for_status()
        stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {"service": "VirusTotal", "status": "ok", "stats": stats}
    except Exception as e:
        return {"service": "VirusTotal", "status": "unavailable", "reason": f"request failed: {type(e).__name__}"}


def virustotal_hash(sha256: str) -> dict:
    key = settings.virustotal_api_key
    if not key:
        return {"service": "VirusTotal", "status": "unavailable", "reason": "VIRUSTOTAL_API_KEY not set"}
    req = _requests()
    if req is None:
        return {"service": "VirusTotal", "status": "unavailable", "reason": "requests not installed"}
    try:
        r = req.get(f"https://www.virustotal.com/api/v3/files/{sha256}", headers={"x-apikey": key}, timeout=TIMEOUT)
        if r.status_code == 404:
            return {"service": "VirusTotal", "status": "unknown", "reason": "hash not in VirusTotal dataset (not the same as safe)"}
        r.raise_for_status()
        d = r.json().get("data", {}).get("attributes", {})
        return {"service": "VirusTotal", "status": "ok", "stats": d.get("last_analysis_stats", {}), "names": d.get("names", [])[:5]}
    except Exception as e:
        return {"service": "VirusTotal", "status": "unavailable", "reason": f"request failed: {type(e).__name__}"}


def urlhaus_lookup(url: str) -> dict:
    key = settings.urlhaus_auth_key
    req = _requests()
    if req is None:
        return {"service": "URLhaus", "status": "unavailable", "reason": "requests not installed"}
    headers = {"Auth-Key": key} if key else {}
    try:
        r = req.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers=headers, timeout=TIMEOUT)
        r.raise_for_status()
        j = r.json()
        if j.get("query_status") == "ok":
            return {"service": "URLhaus", "status": "ok", "threat": j.get("threat"), "url_status": j.get("url_status")}
        return {"service": "URLhaus", "status": "unknown", "reason": f"query_status={j.get('query_status')} (not the same as safe)"}
    except Exception as e:
        return {"service": "URLhaus", "status": "unavailable", "reason": f"request failed: {type(e).__name__}"}


def google_safe_browsing(url: str) -> dict:
    key = settings.google_safe_browsing_api_key
    if not key:
        return {"service": "Google Safe Browsing", "status": "unavailable", "reason": "GOOGLE_SAFE_BROWSING_API_KEY not set"}
    req = _requests()
    if req is None:
        return {"service": "Google Safe Browsing", "status": "unavailable", "reason": "requests not installed"}
    body = {"client": {"clientId": "threatguard-ai", "clientVersion": "1.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"], "platformTypes": ["ANY_PLATFORM"],
                           "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}
    try:
        r = req.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}", json=body, timeout=TIMEOUT)
        r.raise_for_status()
        matches = r.json().get("matches", [])
        return {"service": "Google Safe Browsing", "status": "ok", "matches": len(matches),
                "verdict": "listed" if matches else "no match returned (not a guarantee of safety)"}
    except Exception as e:
        return {"service": "Google Safe Browsing", "status": "unavailable", "reason": f"request failed: {type(e).__name__}"}


def lookup_url(url: str, enabled: bool = True) -> list:
    if not enabled:
        return [{"service": "external", "status": "unavailable", "reason": "external lookup disabled (--no-online)"}]
    return [virustotal_url(url), urlhaus_lookup(url), google_safe_browsing(url)]
