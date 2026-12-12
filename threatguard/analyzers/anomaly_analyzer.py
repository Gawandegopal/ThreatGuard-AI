"""Z-score anomaly detection (upper-tail outliers vs reference baselines).

Honesty note: BASELINES below are *reference priors* (typical benign values),
not statistics learned from a dataset. They are deliberately conservative and
every anomaly finding reports the exact z-score and baseline used, so a reviewer
can re-check it. Extend/tune BASELINES for your own environment.
Anomalies are labelled method="anomaly" in reports - separate from signature,
heuristic, ml_model and external findings. Weight is small by design: an
outlier alone is suspicion, not proof.
"""
from __future__ import annotations
import math
from typing import Iterable

# feature -> (mean, std) reference baseline for typical benign items
BASELINES: dict[str, tuple[float, float]] = {
    "url_length": (45.0, 25.0),
    "host_entropy": (2.8, 0.7),
    "digit_count_in_host": (0.8, 1.5),
    "hyphen_count_in_host": (0.3, 0.8),
    "subdomain_count": (0.5, 0.8),
    "url_path_length": (20.0, 20.0),
    "file_head_entropy": (5.0, 1.2),
    "email_subject_length": (35.0, 25.0),
    "embedded_url_count": (1.0, 1.5),
}


def z_score(value: float, mean: float, std: float) -> float:
    if std <= 0:
        raise ValueError("std must be positive")
    return (value - mean) / std


def robust_z_score(value: float, median: float, mad: float) -> float:
    """Median/MAD z-score (robust to outliers in the reference set itself)."""
    if mad <= 0:
        raise ValueError("mad must be positive")
    return 0.6745 * (value - median) / mad


def zscores(data: Iterable[float]) -> list[float]:
    """Per-element z-scores of a sample against its own mean/std (population std)."""
    vals = [float(x) for x in data]
    if len(vals) < 2:
        return [0.0 for _ in vals]
    mean = sum(vals) / len(vals)
    var = sum((v - mean) ** 2 for v in vals) / len(vals)
    std = math.sqrt(var)
    if std == 0:
        return [0.0 for _ in vals]
    return [round((v - mean) / std, 4) for v in vals]


def analyze_features(features: dict[str, float], threshold: float = 3.0) -> list[dict]:
    """Upper-tail anomaly check: flag features whose value is >= threshold std above baseline mean.
    Only high outliers are suspicious for these features (long URLs, high entropy, many digits...)."""
    out = []
    for name, value in features.items():
        if name not in BASELINES:
            continue
        mean, std = BASELINES[name]
        z = z_score(float(value), mean, std)
        if z >= threshold:
            out.append({"feature": name, "value": float(value), "mean": mean, "std": std,
                        "z_score": round(z, 2),
                        "severity": "high" if z >= 4.5 else ("medium" if z >= 3.5 else "low")})
    return sorted(out, key=lambda a: -a["z_score"])


def weight_for_z(z: float) -> int:
    if z >= 4.5:
        return 12
    if z >= 3.5:
        return 8
    if z >= 3.0:
        return 5
    return 0


def findings_from_anomalies(anomalies: list[dict], category: str, max_total_weight: int = 24):
    """Convert anomalies to risk Findings (capped total weight), method='anomaly'."""
    from ..core.risk_engine import Finding
    findings, total = [], 0
    for a in anomalies:
        w = weight_for_z(a["z_score"])
        if total + w > max_total_weight:
            w = max_total_weight - total
        if w <= 0:
            continue
        total += w
        findings.append(Finding(
            f"Anomalous {a['feature']} (z={a['z_score']})", w, category, "anomaly",
            f"value={a['value']:g} vs baseline mean={a['mean']:g}, std={a['std']:g}",
            recommendation="Outlier vs typical benign baseline; corroborate with other indicators before judging."))
        if total >= max_total_weight:
            break
    return findings
