"""Web dashboard for browsing SecWatch incidents."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Iterable, Optional

from .storage import IncidentStorage, _parse_datetime

try:
    from fastapi import FastAPI, HTTPException, Query
    from fastapi.responses import HTMLResponse
except ImportError as exc:  # pragma: no cover - optional dependency
    raise ImportError(
        "fastapi is required for the SecWatch dashboard. "
        "Install with `pip install secwatch[web]`."
    ) from exc

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SecWatch Dashboard</title>
  <style>
    body {
      font-family: Arial, sans-serif;
      margin: 0;
      padding: 0;
      background: #f7f7f7;
    }
    header { background: #1f2937; color: #fff; padding: 1rem 2rem; }
    main { padding: 2rem; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 1rem;
      background: #fff;
    }
    th, td {
      padding: 0.75rem;
      border-bottom: 1px solid #e5e7eb;
      text-align: left;
    }
    th { background: #f3f4f6; }
    tr:hover { background: #f9fafb; }
    .severity { font-weight: bold; text-transform: uppercase; }
    .severity-high { color: #b91c1c; }
    .severity-critical { color: #991b1b; }
    .severity-medium { color: #b45309; }
    .severity-low { color: #2563eb; }
    #details {
      margin-top: 2rem;
      white-space: pre-wrap;
      background: #111827;
      color: #f9fafb;
      padding: 1rem;
      border-radius: 4px;
    }
    form { display: flex; gap: 1rem; align-items: center; flex-wrap: wrap; }
    label { font-weight: bold; }
    input, select, button { padding: 0.5rem 0.75rem; }
    button {
      cursor: pointer;
      background: #1f2937;
      color: #fff;
      border: none;
      border-radius: 4px;
    }
  </style>
</head>
<body>
  <header>
    <h1>SecWatch Dashboard</h1>
  </header>
  <main>
    <form id="filters">
      <label for="severity">Severity:</label>
      <select id="severity" name="severity">
        <option value="">All</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
      </select>
      <label for="since">Since (ISO):</label>
      <input
        type="text"
        id="since"
        name="since"
        placeholder="2025-11-06T00:00:00"
      />
      <button type="submit">Apply</button>
    </form>
    <table id="incident-table">
      <thead>
        <tr>
          <th>ID</th>
          <th>Severity</th>
          <th>Timestamp</th>
          <th>IP</th>
          <th>Rule</th>
        </tr>
      </thead>
      <tbody></tbody>
    </table>
    <section id="details" hidden></section>
  </main>
  <script>
    async function loadIncidents(params = {}) {
      const query = new URLSearchParams(params);
      const response = await fetch(`/api/incidents?${query.toString()}`);
      if (!response.ok) {
        alert("Failed to load incidents");
        return;
      }
      const data = await response.json();
      const tbody = document.querySelector("#incident-table tbody");
      tbody.innerHTML = "";
      data.forEach(item => {
        const row = document.createElement("tr");
        const severityClass = (item.severity || "").toLowerCase();
        const severityLabel = severityClass
          ? `severity-${severityClass}`
          : "";
        row.innerHTML = `
          <td><a href="#" data-id="${item.id}">${item.id}</a></td>
          <td class="severity ${severityLabel}">${item.severity || ""}</td>
          <td>${item.timestamp || ''}</td>
          <td>${item.ip || ''}</td>
          <td>${item.rule || ''}</td>
        `;
        tbody.appendChild(row);
      });
    }

    async function loadIncidentDetails(id) {
      const response = await fetch(`/api/incidents/${encodeURIComponent(id)}`);
      if (!response.ok) {
        alert("Incident not found");
        return;
      }
      const data = await response.json();
      const details = document.getElementById("details");
      details.hidden = false;
      details.textContent = JSON.stringify(data, null, 2);
    }

    document.addEventListener("click", event => {
      const link = event.target.closest("a[data-id]");
      if (link) {
        event.preventDefault();
        loadIncidentDetails(link.dataset.id);
      }
    });

    document.getElementById("filters")
      .addEventListener("submit", event => {
      event.preventDefault();
      const severity = document.getElementById("severity").value;
      const since = document.getElementById("since").value;
      const params = {};
      if (severity) params.severity = severity;
      if (since) params.since = since;
      loadIncidents(params);
    });

    loadIncidents();
  </script>
</body>
</html>
"""


def create_app(incident_dir: str | Path) -> FastAPI:
    storage = IncidentStorage(incident_dir)
    app = FastAPI(title="SecWatch Dashboard")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(content=HTML_TEMPLATE)

    @app.get("/api/incidents")
    def list_incidents(
        severity: Optional[str] = Query(default=None),
        since: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=1000),
    ):
        severities: Optional[Iterable[str]] = None
        if severity:
            severities = [severity]
        since_dt: Optional[dt.datetime] = None
        if since:
            since_dt = _parse_datetime(since)
            if since_dt is None:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "Invalid 'since' value. Use ISO format "
                        "YYYY-MM-DDTHH:MM:SS[Z]."
                    ),
                )
        incidents = []
        for incident_id, data, path in storage.iter_incidents(
            severities=severities,
            since=since_dt,
        ):
            incidents.append(
                {
                    "id": incident_id,
                    "severity": data.get("severity"),
                    "timestamp": data.get("timestamp"),
                    "ip": data.get("ip"),
                    "rule": data.get("rule"),
                    "path": str(path),
                }
            )
            if len(incidents) >= limit:
                break
        return incidents

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str):
        try:
            incident = storage.load(incident_id)
        except FileNotFoundError:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            ) from None
        return incident

    return app
