"""Transparent, evidence-based risk scoring.

Each Finding carries an explicit weight. The total score is the capped sum of
weights (0-100) - it is NOT a model probability. Levels (configurable):
LOW 0-29, MEDIUM 30-59, HIGH 60-79, CRITICAL 80-100.
An UNKNOWN scan (no checks could run) is never reported as LOW/safe.
"""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import List

# method: one of signature | heuristic | ml_model | external | anomaly | info
@dataclass
class Finding:
    title: str
    weight: int = 0               # points added to risk score (capped total 100)
    category: str = "general"     # e.g. url, email, file, header
    method: str = "heuristic"     # signature|heuristic|ml_model|external|info
    evidence: str = ""
    confidence: float | None = None  # 0..1 where available (NOT the risk score)
    recommendation: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class RiskResult:
    score: int
    level: str                    # LOW|MEDIUM|HIGH|CRITICAL|UNKNOWN
    findings: List[Finding] = field(default_factory=list)
    classification: str = "unknown"   # e.g. likely phishing / likely benign / unknown
    summary: str = ""

    def to_dict(self):
        return {"score": self.score, "level": self.level, "classification": self.classification,
                "summary": self.summary, "findings": [f.to_dict() for f in self.findings]}


class RiskEngine:
    def __init__(self, medium: int = 30, high: int = 60, critical: int = 80):
        self.medium, self.high, self.critical = medium, high, critical

    def level_for(self, score: int) -> str:
        if score >= self.critical:
            return "CRITICAL"
        if score >= self.high:
            return "HIGH"
        if score >= self.medium:
            return "MEDIUM"
        return "LOW"

    def assess(self, findings: List[Finding], classification: str = "unknown",
               checks_ran: bool = True, summary: str = "") -> RiskResult:
        if not checks_ran:
            # Never treat an unscanned/unknown result as safe.
            return RiskResult(0, "UNKNOWN", findings, classification if classification != "unknown" else "unknown",
                              summary or "No checks could be completed; treat as UNKNOWN, not safe.")
        score = max(0, min(100, sum(f.weight for f in findings)))
        level = self.level_for(score)
        if not summary:
            top = ", ".join(f.title for f in sorted(findings, key=lambda x: -x.weight)[:3]) or "no suspicious indicators"
            summary = f"Risk {score}/100 ({level}): {top}."
        return RiskResult(score, level, findings, classification, summary)


def recommendations_for(result: RiskResult) -> List[str]:
    recs, seen = [], set()
    for f in result.findings:
        if f.recommendation and f.recommendation not in seen:
            seen.add(f.recommendation); recs.append(f.recommendation)
    if result.level in {"HIGH", "CRITICAL"}:
        recs += ["Do not open/click/submit credentials; quarantine or delete the item.",
                 "If already opened, disconnect, change passwords from a clean device, and investigate."]
    elif result.level == "MEDIUM":
        recs += ["Verify sender/domain through a separate trusted channel before acting."]
    elif result.level == "UNKNOWN":
        recs += ["Result is UNKNOWN (check unavailable) - do not treat as safe; retry or use another scanner."]
    elif result.level == "LOW":
        recs += ["No strong indicators found by local checks; still verify unexpected items before acting."]
    return recs
