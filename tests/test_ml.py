# Creator: Felix
import pytest

from secwatch.detectors import DetectorEngine

torch = pytest.importorskip("torch")


def test_ml_rule_triggers_when_score_above_threshold():
    cfg = [
        {
            "name": "ml_rule",
            "type": "ml",
            "score_threshold": 0.0,
            "threshold": 1,
            "window_seconds": 10,
        }
    ]
    engine = DetectorEngine(cfg)

    entry = {
        "ip": "10.0.0.1",
        "request": "POST /wp-login.php HTTP/1.1",
        "status": 500,
        "size": 2048,
        "user_agent": "pytest-agent",
    }

    incidents = engine.check(entry)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["rule"] == "ml_rule"
    assert incident["ml_score"] >= 0.0
