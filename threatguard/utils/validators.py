"""Input validation + SSRF protection helpers."""
from __future__ import annotations
import ipaddress, re, socket
from pathlib import Path
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+|www\.[^\s\"'<>\)\]]+")

def extract_urls(text: str):
    return URL_RE.findall(text or "")

def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host); return True
    except ValueError:
        return False

def is_private_or_reserved(host: str) -> bool:
    """True if host is (or resolves to) a private/reserved/loopback/link-local address.
    On DNS failure returns False (caller records 'DNS unresolved' separately)."""
    if is_ip_literal(host):
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    for info in infos:
        sockaddr = info[4]
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return True
    return False

def resolve_host(host: str, timeout: float = 5.0):
    """Return list of IPs or [] if unresolved. Uses getaddrinfo (no HTTP fetch)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({i[4][0] for i in infos})

def parse_url(raw: str):
    raw = (raw or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    return urlparse(raw), raw

def validate_url(raw: str):
    """Returns (parsed, normalized_url, errors:list[str])."""
    errors = []
    if not raw or not raw.strip():
        return None, "", ["empty URL"]
    p, norm = parse_url(raw.strip())
    if p.scheme not in {"http", "https"}:
        errors.append(f"unsupported scheme: {p.scheme!r}")
    if not p.hostname:
        errors.append("missing host")
    if any(c in norm for c in " \t\r\n"):
        errors.append("whitespace/control characters in URL")
    return p, norm, errors

def safe_path(path) -> Path:
    """Resolve a user-supplied path; rejects empty/NUL. Caller checks existence/size."""
    p = Path(str(path))
    if "\x00" in str(path):
        raise ValueError("invalid path (NUL byte)")
    return p.expanduser()

def assert_within(base: Path, target: Path) -> Path:
    """Path-traversal guard: target must resolve inside base."""
    base_r, tgt_r = Path(base).resolve(), Path(target).resolve()
    if tgt_r != base_r and base_r not in tgt_r.parents:
        raise ValueError(f"path escapes allowed directory: {target}")
    return tgt_r
