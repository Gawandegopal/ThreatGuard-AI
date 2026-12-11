import pytest
from threatguard.scanners.url_scanner import scan_url


def test_benign_https_url_scores_low():
    r = scan_url("https://www.google.com/search?q=test", online=False, use_ml=False)
    assert r["result"].level in {"LOW", "MEDIUM"}  # no network fetch; DNS/SSL dependent bits excluded from score except findings below
    titles = " ".join(f.title for f in r["result"].findings)
    assert "raw IP" not in titles


def test_phishing_pattern_scores_higher():
    bad = scan_url("http://paypal-secure-login.verify-account.xyz/confirm?user=a@b&password=reset", online=False, use_ml=False)
    good = scan_url("https://en.wikipedia.org/wiki/Cybersecurity", online=False, use_ml=False)
    assert bad["result"].score > good["result"].score
    assert bad["result"].level in {"MEDIUM", "HIGH", "CRITICAL"}


def test_ip_host_flagged():
    r = scan_url("http://192.0.2.44:8080/login", online=False, use_ml=False)
    assert any("raw IP" in f.title for f in r["result"].findings)
    assert any("Non-standard port" in f.title for f in r["result"].findings)


def test_at_sign_and_shortener_flagged():
    r = scan_url("https://user@paypal.com.secure-verify.work/login", online=False, use_ml=False)
    assert any("@" in f.title for f in r["result"].findings)
    r2 = scan_url("https://bit.ly/3AbCdEf", online=False, use_ml=False)
    assert any("shortener" in f.title.lower() for f in r2["result"].findings)


def test_invalid_url_is_unknown_not_safe():
    r = scan_url("", online=False, use_ml=False)
    assert r["result"].level == "UNKNOWN"
    assert r["result"].classification == "invalid"
