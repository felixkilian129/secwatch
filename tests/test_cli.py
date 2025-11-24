# Creator: Felix
import json

from secwatch.cli import cli
from secwatch.storage import IncidentStorage


def make_incident(incident_id: str, **overrides):
    incident = {
        "id": incident_id,
        "rule": "test_rule",
        "summary": "Example incident",
        "ip": "198.51.100.10",
        "timestamp": "2025-11-06T12:00:00Z",
        "severity": "high",
    }
    incident.update(overrides)
    return incident


def test_cli_incidents_list_table(tmp_path, capsys):
    storage = IncidentStorage(tmp_path)
    storage.persist(make_incident("abc123"))
    storage.persist(make_incident("def456", severity="medium"))

    exit_code = cli(
        [
            "incidents",
            "list",
            "--directory",
            str(tmp_path),
            "--limit",
            "10",
            "--format",
            "table",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "abc123" in captured.out
    assert "def456" in captured.out
    assert "Severity" in captured.out


def test_cli_incidents_list_json(tmp_path, capsys):
    storage = IncidentStorage(tmp_path)
    storage.persist(make_incident("incident01"))

    exit_code = cli(
        [
            "incidents",
            "list",
            "--directory",
            str(tmp_path),
            "--format",
            "json",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload[0]["id"] == "incident01"
    assert payload[0]["rule"] == "test_rule"
    assert "_path" in payload[0]


def test_cli_incidents_show_json(tmp_path, capsys):
    storage = IncidentStorage(tmp_path)
    storage.persist(make_incident("incident42", ip="203.0.113.5"))

    exit_code = cli(
        [
            "incidents",
            "show",
            "incident42",
            "--directory",
            str(tmp_path),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["id"] == "incident42"
    assert payload["ip"] == "203.0.113.5"


def test_cli_incidents_show_missing(tmp_path, capsys):
    exit_code = cli(
        [
            "incidents",
            "show",
            "missing",
            "--directory",
            str(tmp_path),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "not found" in captured.err.lower()


def test_cli_incidents_filter_by_severity(tmp_path, capsys):
    storage = IncidentStorage(tmp_path)
    storage.persist(make_incident("sev-high", severity="high"))
    storage.persist(make_incident("sev-low", severity="low"))

    exit_code = cli(
        [
            "incidents",
            "list",
            "--directory",
            str(tmp_path),
            "--format",
            "json",
            "--severity",
            "high",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert exit_code == 0
    assert len(payload) == 1
    assert payload[0]["id"] == "sev-high"


def test_cli_incidents_filter_since(tmp_path, capsys):
    storage = IncidentStorage(tmp_path)
    storage.persist(
        make_incident("older", timestamp="2025-11-05T10:00:00Z")
    )
    storage.persist(
        make_incident("newer", timestamp="2025-11-07T10:00:00Z")
    )

    exit_code = cli(
        [
            "incidents",
            "list",
            "--directory",
            str(tmp_path),
            "--format",
            "json",
            "--since",
            "2025-11-06T00:00:00",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert exit_code == 0
    incident_ids = {item["id"] for item in payload}
    assert incident_ids == {"newer"}
