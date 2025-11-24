# Creator: Felix
from secwatch.detectors import DetectorEngine


def test_pattern_rule_triggers_once_per_cooldown():
    cfg = [
        {
            "name": "suspicious_path",
            "pattern": r"wp-login\.php",
            "threshold": 2,
            "window_seconds": 60,
            "cooldown_seconds": 120,
        }
    ]
    ticks = {"now": 0}

    def clock():
        ticks["now"] += 10
        return ticks["now"]

    engine = DetectorEngine(cfg, clock=clock)

    entry = {
        "ip": "4.3.2.1",
        "request": "POST /wp-login.php HTTP/1.1",
        "status": 401,
    }

    assert engine.check(entry) == []
    incidents = engine.check(entry)
    assert len(incidents) == 1
    # subsequent call within cooldown should not raise new incident
    assert engine.check(entry) == []


def test_status_rule_detects_threshold():
    cfg = [
        {
            "name": "server_errors",
            "status_codes": [500, 502],
            "threshold": 3,
            "window_seconds": 30,
        }
    ]

    clock_values = [1, 2, 3]

    def clock():
        return clock_values.pop(0)

    engine = DetectorEngine(cfg, clock=clock)

    base_entry = {"ip": "5.6.7.8", "request": "GET / HTTP/1.1", "status": 500}
    assert engine.check(base_entry) == []
    assert engine.check(base_entry) == []
    incidents = engine.check(base_entry)
    assert len(incidents) == 1


def test_detector_respects_custom_field():
    cfg = [
        {
            "name": "scanner_user_agent",
            "pattern": "sqlmap",
            "threshold": 1,
            "field": "user_agent",
        }
    ]
    engine = DetectorEngine(cfg)
    entry = {
        "ip": "9.9.9.9",
        "request": "GET / HTTP/1.1",
        "status": 200,
        "user_agent": "sqlmap/1.6",
    }

    incidents = engine.check(entry)
    assert len(incidents) == 1
