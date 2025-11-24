# Creator: Felix
from secwatch.notifier import Notifier, SEVERITY_COLORS


def sample_incident(severity="medium"):
    return {
        "rule": "test_rule",
        "summary": "Suspicious activity detected",
        "ip": "192.0.2.1",
        "timestamp": "2025-11-06T12:00:00Z",
        "severity": severity,
    }


def test_build_subject_includes_severity():
    incident = sample_incident("high")
    subject = Notifier._build_subject(incident)
    assert "[HIGH]" in subject
    assert incident["summary"] in subject


def test_slack_payload_mentions_severity_and_ip():
    incident = sample_incident("critical")
    notifier = Notifier(
        slack_ack_url="https://example.com/ack",
        slack_escalate_url="https://example.com/escalate",
    )
    payload = notifier._build_slack_payload(incident)
    assert "[CRITICAL]" in payload["text"]
    assert incident["ip"] in payload["text"]
    assert payload["attachments"][0]["color"] == SEVERITY_COLORS["CRITICAL"]
    fields = payload["blocks"][1]["fields"]
    field_texts = [field["text"] for field in fields]
    actions = payload["blocks"][-1]["elements"]
    assert len(actions) == 2
    labels = {element["text"]["text"] for element in actions}
    assert {"Acknowledge", "Escalate"} == labels
    assert any(
        "Severity" in text and "CRITICAL" in text for text in field_texts
    )


def test_slack_payload_defaults_color_when_unknown():
    incident = sample_incident("unknown")
    notifier = Notifier()
    payload = notifier._build_slack_payload(incident)
    assert payload["attachments"][0]["color"] != ""
    assert payload["blocks"][-1]["type"] != "actions"
