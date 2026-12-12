"""URL scanner: lexical/heuristic checks + optional ML + optional reputation.
Safety: by DEFAULT no HTTP request is made to the target. DNS resolution and an
SSL-certificate handshake are the only network touches, both time-boxed, and both
skipped for private/reserved addresses (SSRF protection).
Pass check_redirects=True (--check-redirects) to opt into a limited HEAD walk
(max settings.max_redirects hops, private targets blocked at every hop)."""
from __future__ import annotations
import socket, ssl
from datetime import datetime, timezone
from ..analyzers.domain_analyzer import analyze_url_lexical
from ..config import settings
from ..core.risk_engine import Finding, RiskEngine
from ..intelligence.reputation import lookup_url
from ..ml.predictor import predict_url
from ..utils.validators import is_ip_literal, is_private_or_reserved, resolve_host, validate_url


def _ssl_info(host: str, port: int) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=settings.network_timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
                exp = cert.get("notAfter", "")
                days = None
                try:
                    exp_dt = datetime.strptime(exp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days = (exp_dt - datetime.now(timezone.utc)).days
                except Exception:
                    pass
                return {"status": "ok", "issuer": dict(cert.get("issuer", [])).get("organizationName", ""),
                        "expires": exp, "days_until_expiry": days,
                        "subject_alt_names": [v for k, v in cert.get("subjectAltName", [])]}
    except Exception as e:
        return {"status": "unavailable", "reason": f"TLS handshake failed: {type(e).__name__}"}


def _redirect_chain(url: str) -> list:
    """Opt-in only. Manual redirect walk with SSRF re-check per hop."""
    try:
        import requests
    except ImportError:
        return [{"error": "requests not installed"}]
    chain, current = [], url
    for _ in range(settings.max_redirects):
        from ..utils.validators import parse_url
        p, _n = parse_url(current)
        host = p.hostname or ""
        if is_private_or_reserved(host) and not settings.allow_private_ips:
            chain.append({"url": current, "blocked": "private/reserved target (SSRF protection)"}); break
        try:
            r = requests.head(current, timeout=settings.network_timeout, allow_redirects=False)
        except Exception as e:
            chain.append({"url": current, "error": type(e).__name__}); break
        chain.append({"url": current, "status": r.status_code, "location": r.headers.get("Location", "")})
        if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
            from urllib.parse import urljoin
            current = urljoin(current, r.headers["Location"])
        else:
            break
    return chain


def scan_url(url: str, online: bool = True, check_redirects: bool = False, use_ml: bool = True) -> dict:
    findings: list[Finding] = []
    parsed, norm, errors = validate_url(url)
    if parsed is None or errors:
        findings.append(Finding("Invalid URL", 0, "url", "heuristic", "; ".join(errors), recommendation="Fix the URL and rescan."))
        eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
        return {"name": url, "type": "url", "result": eng.assess(findings, "invalid", checks_ran=False),
                "details": {"url": norm, "errors": errors}}
    host = parsed.hostname or ""
    a = analyze_url_lexical(parsed)
    details = {"url": norm, "scheme": parsed.scheme, "host": host, "lexical": a}

    if parsed.scheme == "http":
        findings.append(Finding("Plain HTTP (no TLS encryption)", 10, "url", "heuristic", "scheme=http",
                                recommendation="Prefer HTTPS; do not enter credentials on HTTP sites."))
    if is_ip_literal(host):
        findings.append(Finding("URL uses a raw IP address as host", 20, "url", "heuristic", host,
                                recommendation="Legitimate services rarely use raw IPs in links; verify independently."))
    if a["is_shortener"]:
        findings.append(Finding("URL shortener domain (destination hidden)", 15, "url", "heuristic", host,
                                recommendation="Expand/verify the real destination before clicking."))
    if a["has_punycode"]:
        findings.append(Finding("Punycode (xn--) homograph-risk host", 20, "url", "heuristic", host,
                                recommendation="Check the decoded Unicode domain matches the intended brand."))
    if a["suspicious_tld"]:
        findings.append(Finding("Frequent-abuse top-level domain", 10, "url", "heuristic", a["tld"]))
    if a["brand_impersonation_suspects"]:
        findings.append(Finding("Brand name appears in non-official domain", 25, "url", "heuristic",
                                ", ".join(a["brand_impersonation_suspects"]),
                                recommendation="Go to the brand by typing its real address; do not trust this link."))
    if a["keyword_hits"]:
        findings.append(Finding(f"Suspicious keywords in URL ({len(a['keyword_hits'])})", min(20, 5 * len(a['keyword_hits'])),
                                "url", "heuristic", ", ".join(a["keyword_hits"][:8])))
    if a["url_length"] > 75:
        findings.append(Finding("Unusually long URL", 8, "url", "heuristic", f"length={a['url_length']}"))
    if len(a["subdomains"]) >= 3:
        findings.append(Finding("Many subdomains", 10, "url", "heuristic", ", ".join(a["subdomains"])))
    if a["has_at_sign"]:
        findings.append(Finding("'@' in authority (userinfo trick can hide real host)", 15, "url", "heuristic", norm))
    if parsed.port and parsed.port not in (80, 443):
        findings.append(Finding("Non-standard port", 10, "url", "heuristic", f"port={parsed.port}"))
    if a["query_param_count"] >= 4:
        findings.append(Finding("Many query parameters", 5, "url", "heuristic", f"count={a['query_param_count']}"))
    if a["percent_encoding_count"] >= 5:
        findings.append(Finding("Heavy percent-encoding (obfuscation risk)", 8, "url", "heuristic", f"count={a['percent_encoding_count']}"))

    # Z-score anomaly detection (upper-tail outliers vs benign baselines)
    from ..analyzers.anomaly_analyzer import analyze_features, findings_from_anomalies
    from ..utils.helpers import shannon_entropy as _ent
    _anom = analyze_features({
        "url_length": a["url_length"], "host_entropy": _ent(host),
        "digit_count_in_host": a["digit_count_in_host"], "hyphen_count_in_host": a["hyphen_count"],
        "subdomain_count": len(a["subdomains"]), "url_path_length": a["path_length"],
    })
    if _anom:
        details["anomalies"] = _anom
        findings.extend(findings_from_anomalies(_anom, "url"))

    # DNS + SSRF guard (no HTTP fetch by default)
    details["resolved_ips"] = resolve_host(host)
    blocked = is_private_or_reserved(host) and not settings.allow_private_ips
    details["private_or_reserved_host"] = blocked
    if blocked:
        findings.append(Finding("Host resolves to private/reserved address - network checks skipped (SSRF protection)", 5,
                                "url", "heuristic", host))
    elif not details["resolved_ips"]:
        details["dns"] = "unresolved"
    # SSL cert (public https hosts only, time-boxed)
    if parsed.scheme == "https" and not blocked and not is_ip_literal(host):
        details["ssl"] = _ssl_info(host, parsed.port or 443)
        sslinfo = details["ssl"]
        if sslinfo.get("status") == "ok" and sslinfo.get("days_until_expiry") is not None and sslinfo["days_until_expiry"] < 15:
            findings.append(Finding("TLS certificate expires soon / newly insecure configuration", 5, "url", "heuristic",
                                    f"days_until_expiry={sslinfo['days_until_expiry']}"))
    else:
        details["ssl"] = {"status": "unavailable", "reason": "not applicable or blocked by SSRF guard"}

    if check_redirects:
        details["redirect_chain"] = _redirect_chain(norm)
        hops = [c for c in details["redirect_chain"] if c.get("location")]
        if hops:
            findings.append(Finding(f"Redirect chain observed ({len(hops)} hop(s))", 5 * min(len(hops), 3), "url", "heuristic",
                                    " -> ".join(c.get("location", "") for c in hops)[:300]))

    ml = predict_url(norm) if use_ml else {"status": "unavailable", "reason": "ML disabled (--no-ml)"}
    details["ml"] = ml
    if ml.get("status") == "ok" and ml.get("probability_phishing") is not None:
        p = ml["probability_phishing"]
        if p >= 0.5:
            findings.append(Finding("ML model classified URL as phishing", 20, "url", "ml_model",
                                    f"model={ml.get('model')} P(phishing)={p}", confidence=p,
                                    recommendation="Treat as likely phishing until verified through a trusted channel."))
        else:
            findings.append(Finding("ML model classified URL as benign (low weight)", 0, "url", "ml_model",
                                    f"model={ml.get('model')} P(phishing)={p}", confidence=round(1 - p, 4)))

    intel = lookup_url(norm, enabled=online)
    details["reputation"] = intel
    for s in intel:
        if s.get("status") == "ok":
            stats = s.get("stats") or {}
            malicious = stats.get("malicious", 0) if isinstance(stats, dict) else 0
            if malicious:
                findings.append(Finding(f"{s['service']} flags URL as malicious ({malicious} engine(s))", 40, "url", "external", str(stats)[:200],
                                        recommendation="Do not visit this URL."))
            if s.get("threat"):
                findings.append(Finding(f"{s['service']} lists threat: {s['threat']}", 40, "url", "external", str(s.get("url_status", "")),
                                        recommendation="Do not visit this URL."))
            if s.get("verdict") == "listed":
                findings.append(Finding("Google Safe Browsing lists this URL", 40, "url", "external", s.get("verdict", ""),
                                        recommendation="Do not visit this URL."))
        # unavailable/unknown recorded in details only - never scored as safe or unsafe.

    eng = RiskEngine(settings.threshold_medium, settings.threshold_high, settings.threshold_critical)
    cls = "likely phishing" if any(f.method == "ml_model" and f.weight for f in findings) or any(f.method == "external" and f.weight for f in findings) else "unknown"
    return {"name": norm, "type": "url", "result": eng.assess(findings, cls), "details": details}
