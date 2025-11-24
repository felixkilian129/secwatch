# Creator: Felix
from pathlib import Path

import pytest

from secwatch.storage import IncidentStorage

fastapi = pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from secwatch.dashboard import create_app  # noqa: E402


def make_incident(storage: IncidentStorage, incident_id: str, **overrides):
    incident = {
        "id": incident_id,
        "rule": "test_rule",
        "summary": "Example incident",
        "ip": "203.0.113.10",
        "timestamp": "2025-11-07T09:00:00Z",
        "severity": "high",
    }
    incident.update(overrides)
    storage.persist(incident)


def test_dashboard_lists_incidents(tmp_path: Path):
    storage = IncidentStorage(tmp_path)
    make_incident(storage, "abc123", severity="low")
    make_incident(storage, "def456", severity="high")

    app = create_app(tmp_path)
    client = TestClient(app)

    response = client.get("/api/incidents")
    assert response.status_code == 200
    data = response.json()
    incident_ids = {item["id"] for item in data}
    assert incident_ids == {"abc123", "def456"}


def test_dashboard_filters_by_severity(tmp_path: Path):
    storage = IncidentStorage(tmp_path)
    make_incident(storage, "sev1", severity="high")
    make_incident(storage, "sev2", severity="low")

    app = create_app(tmp_path)
    client = TestClient(app)
    response = client.get("/api/incidents", params={"severity": "high"})
    assert response.status_code == 200
    data = response.json()
    assert [item["id"] for item in data] == ["sev1"]


def test_dashboard_get_incident_detail(tmp_path: Path):
    storage = IncidentStorage(tmp_path)
    make_incident(storage, "detail-id", ip="198.51.100.22")

    app = create_app(tmp_path)
    client = TestClient(app)
    response = client.get("/api/incidents/detail-id")
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == "detail-id"
    assert data["ip"] == "198.51.100.22"


def test_dashboard_html_page(tmp_path: Path):
    storage = IncidentStorage(tmp_path)
    make_incident(storage, "abc")

    app = create_app(tmp_path)
    client = TestClient(app)
    response = client.get("/")
    assert response.status_code == 200
    assert "SecWatch Dashboard" in response.text
