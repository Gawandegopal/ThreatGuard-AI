import pytest
from threatguard.analyzers.anomaly_analyzer import (
    analyze_features, findings_from_anomalies, robust_z_score, weight_for_z, z_score, zscores,
)
from threatguard.scanners.url_scanner import scan_url


def test_z_score_math():
    assert z_score(70, 45, 25) == 1.0
    assert z_score(45, 45, 25) == 0.0
    assert z_score(20, 45, 25) == -1.0
    with pytest.raises(ValueError):
        z_score(1, 0, 0)


def test_robust_z_and_series():
    assert robust_z_score(10, 5, 2) == pytest.approx(0.6745 * 2.5)
    zs = zscores([1, 1, 1, 10])
    assert zs[-1] > 1.5 and all(abs(z) < 3 for z in zs)


def test_weight_bands():
    assert weight_for_z(2.9) == 0 and weight_for_z(3.0) == 5
    assert weight_for_z(3.5) == 8 and weight_for_z(4.5) == 12


def test_analyze_features_flags_only_upper_outliers():
    a = analyze_features({"url_length": 300, "host_entropy": 2.9})
    feats = {x["feature"] for x in a}
    assert "url_length" in feats and "host_entropy" not in feats
    total = sum(f.weight for f in findings_from_anomalies(a, "url"))
    assert 0 < total <= 24


def test_url_scanner_emits_anomaly_finding():
    long_url = "http://192.0.2.44:8080/" + "a" * 120 + "/login/verify/account/password"
    r = scan_url(long_url, online=False, use_ml=False)
    assert any(f.method == "anomaly" for f in r["result"].findings)
    assert r["details"].get("anomalies")


def test_benign_url_no_anomaly():
    r = scan_url("https://example.com", online=False, use_ml=False)
    assert not any(f.method == "anomaly" for f in r["result"].findings)
