"""Domain/URL lexical analysis shared by URL & email scanners."""
from __future__ import annotations
import re
from urllib.parse import urlparse

SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","rebrand.ly","cutt.ly","rb.gy","shorturl.at","tiny.cc"}
SUSPICIOUS_TLDS = {".zip",".mov",".top",".xyz",".click",".link",".loan",".win",".gq",".tk",".ml",".cf",".buzz",".work",".party",".review",".support",".men"}
BRANDS = ["paypal","apple","amazon","microsoft","google","facebook","instagram","netflix","bank","chase","wellsfargo","visa","mastercard","irs","fedex","dhl","steam","binance","coinbase","dropbox","linkedin","yahoo","hotmail","outlook"]
KEYWORDS = ["login","verify","secure","account","password","update","confirm","signin","sign-in","banking","wallet","crypto","gift","prize","winner","free","urgent","suspended","locked","unlock","reset","payment","invoice","support","service","security","validate","auth"]

def registrable_domain(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else host

def analyze_url_lexical(parsed) -> dict:
    host = (parsed.hostname or "").lower()
    url = parsed.geturl()
    path = parsed.path or ""
    tld = "." + host.rsplit(".", 1)[-1] if host and "." in host else ""
    subdomains = host.split(".")[:-2] if host.count(".") >= 2 else []
    brand_hits = [b for b in BRANDS if b in host and registrable_domain(host) != f"{b}.com"]
    return {
        "host": host, "registrable_domain": registrable_domain(host), "tld": tld,
        "subdomains": subdomains, "is_shortener": host in SHORTENERS,
        "keyword_hits": [k for k in KEYWORDS if k in url.lower()],
        "brand_impersonation_suspects": brand_hits,
        "suspicious_tld": tld in SUSPICIOUS_TLDS,
        "has_punycode": "xn--" in host,
        "url_length": len(url), "host_length": len(host),
        "path_length": len(path),
        "dot_count": host.count("."), "hyphen_count": host.count("-"),
        "digit_count_in_host": sum(c.isdigit() for c in host),
        "query_param_count": len([q for q in (parsed.query or "").split("&") if q]),
        "has_at_sign": "@" in url.split("://", 1)[-1].split("/")[0] if "://" in url else "@" in url,
        "has_double_slash_in_path": "//" in path,
        "percent_encoding_count": url.count("%"),
        "port": parsed.port,
    }
