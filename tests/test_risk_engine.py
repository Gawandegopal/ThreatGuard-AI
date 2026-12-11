from threatguard.core.risk_engine import Finding, RiskEngine


def test_levels():
    e = RiskEngine()
    assert e.level_for(0) == "LOW" and e.level_for(29) == "LOW"
    assert e.level_for(30) == "MEDIUM" and e.level_for(59) == "MEDIUM"
    assert e.level_for(60) == "HIGH" and e.level_for(79) == "HIGH"
    assert e.level_for(80) == "CRITICAL" and e.level_for(100) == "CRITICAL"


def test_score_capped_at_100():
    e = RiskEngine()
    r = e.assess([Finding("a", 70), Finding("b", 70)])
    assert r.score == 100 and r.level == "CRITICAL"


def test_unknown_never_safe():
    e = RiskEngine()
    r = e.assess([], checks_ran=False)
    assert r.level == "UNKNOWN" and r.level != "LOW"
