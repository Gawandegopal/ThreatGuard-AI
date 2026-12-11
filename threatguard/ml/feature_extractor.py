"""Fixed-order numeric/lexical URL features. Single source of truth shared by
training and prediction so there is no train/serve skew."""
from __future__ import annotations
from urllib.parse import urlparse
from ..analyzers.domain_analyzer import analyze_url_lexical
from ..utils.helpers import shannon_entropy
from ..utils.validators import is_ip_literal

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "dot_count", "hyphen_count",
    "digit_count_in_host", "query_param_count", "percent_encoding_count",
    "host_entropy", "has_https", "is_ip_host", "is_shortener", "suspicious_tld",
    "has_punycode", "keyword_count", "subdomain_count", "has_at_sign",
    "has_double_slash_in_path", "brand_suspect_count", "nonstandard_port",
]


def extract_features(url: str) -> list[float]:
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    p = urlparse(raw)
    a = analyze_url_lexical(p)
    host = a["host"]
    return [
        float(a["url_length"]), float(a["host_length"]), float(a["path_length"]),
        float(a["dot_count"]), float(a["hyphen_count"]), float(a["digit_count_in_host"]),
        float(a["query_param_count"]), float(a["percent_encoding_count"]),
        float(round(shannon_entropy(host), 4)),
        1.0 if p.scheme == "https" else 0.0,
        1.0 if is_ip_literal(host) else 0.0,
        1.0 if a["is_shortener"] else 0.0,
        1.0 if a["suspicious_tld"] else 0.0,
        1.0 if a["has_punycode"] else 0.0,
        float(len(a["keyword_hits"])), float(len(a["subdomains"])),
        1.0 if a["has_at_sign"] else 0.0,
        1.0 if a["has_double_slash_in_path"] else 0.0,
        float(len(a["brand_impersonation_suspects"])),
        1.0 if (p.port and p.port not in (80, 443)) else 0.0,
    ]
