# Creator: Felix
"""Web dashboard for browsing SecWatch incidents."""

from __future__ import annotations

import datetime as dt
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

import yaml
from .storage import IncidentStorage, _parse_datetime

try:
    from fastapi import Body, FastAPI, HTTPException, Query
    from fastapi.responses import HTMLResponse
except ImportError as exc:  # pragma: no cover - optional dependency
    raise ImportError(
        "fastapi is required for the SecWatch dashboard. "
        "Install with `pip install secwatch[web]`."
    ) from exc

logger = logging.getLogger(__name__)


class SettingsManager:
    """Load and persist SecWatch configuration for the GUI."""

    def __init__(self, config_path: str | Path | None) -> None:
        self.config_path = Path(config_path).expanduser() if config_path else None

    @property
    def enabled(self) -> bool:
        return self.config_path is not None

    def read(self) -> Dict[str, Any]:
        if not self.config_path:
            raise FileNotFoundError("Config editing is disabled")
        if not self.config_path.exists():
            raise FileNotFoundError(str(self.config_path))
        with self.config_path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        return data

    def update(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        current = self.read()
        merged = self._merge(current, updates)
        assert self.config_path is not None  # for type checkers
        with self.config_path.open("w", encoding="utf-8") as handle:
            yaml.safe_dump(merged, handle, sort_keys=False)
        logger.info("Updated configuration at %s", self.config_path)
        return merged

    def _merge(self, current: Dict[str, Any], updates: Dict[str, Any]) -> Dict[str, Any]:
        allowed = {
            "logfile",
            "errorlog",
            "incident_dir",
            "ban_command",
            "unban_command",
            "ban_ttl_seconds",
            "alert",
            "detectors_config",
            "log_level",
            "ml",
        }
        merged = dict(current)
        for key, value in updates.items():
            if key not in allowed:
                continue
            if key in {"alert", "ml"}:
                base = current.get(key) if isinstance(current.get(key), dict) else {}
                if isinstance(value, dict):
                    merged[key] = {**base, **value}
                continue
            if key == "ban_ttl_seconds":
                merged[key] = int(value)
                continue
            merged[key] = value

        return self._normalize_types(merged)

    @staticmethod
    def _normalize_types(config: Dict[str, Any]) -> Dict[str, Any]:
        if "ban_ttl_seconds" in config:
            try:
                config["ban_ttl_seconds"] = int(config["ban_ttl_seconds"])
            except (TypeError, ValueError):
                raise ValueError("ban_ttl_seconds must be an integer")

        ml_cfg = config.get("ml")
        if isinstance(ml_cfg, dict):
            if "score_threshold" in ml_cfg:
                try:
                    ml_cfg["score_threshold"] = float(ml_cfg["score_threshold"])
                except (TypeError, ValueError):
                    raise ValueError("ml.score_threshold must be numeric")
            for numeric_key in ("window_seconds", "cooldown_seconds", "threshold"):
                if numeric_key in ml_cfg:
                    try:
                        ml_cfg[numeric_key] = int(ml_cfg[numeric_key])
                    except (TypeError, ValueError):
                        raise ValueError(f"ml.{numeric_key} must be an integer")
        return config


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SecWatch Control Room</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #0b1224;
      --panel: #0f172a;
      --muted: #94a3b8;
      --accent: #00c2a8;
      --border: #1e293b;
      --danger: #fca5a5;
      --success: #befae4;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: 'Space Grotesk', 'Segoe UI', sans-serif;
      background: radial-gradient(circle at 20% 20%, #11203d, #0b1224);
      color: #e2e8f0;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 1.25rem 1.5rem;
      background: linear-gradient(90deg, #0f172a, #0b1b30);
      border-bottom: 1px solid var(--border);
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.25);
    }
    h1 { margin: 0; font-size: 1.4rem; letter-spacing: 0.02em; }
    .pill {
      padding: 0.3rem 0.65rem;
      border: 1px solid var(--border);
      border-radius: 999px;
      font-size: 0.75rem;
      color: var(--muted);
    }
    main {
      padding: 1.5rem;
      display: grid;
      grid-template-columns: 1.1fr 0.9fr;
      gap: 1rem;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1rem 1.25rem;
      box-shadow: 0 16px 32px rgba(0, 0, 0, 0.25);
    }
    .card h2 { margin-top: 0; font-size: 1.05rem; }
    .subtitle { color: var(--muted); font-size: 0.9rem; margin: 0 0 0.5rem 0; }
    .controls {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      flex-wrap: wrap;
      margin-bottom: 0.5rem;
    }
    label { font-size: 0.85rem; color: var(--muted); display: block; margin-bottom: 0.2rem; }
    input, select, button, textarea {
      width: 100%;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: #0b162c;
      color: #e2e8f0;
      padding: 0.6rem 0.75rem;
      font-size: 0.95rem;
    }
    textarea { resize: vertical; min-height: 60px; }
    button {
      cursor: pointer;
      background: var(--accent);
      color: #042527;
      font-weight: 600;
      transition: transform 80ms ease, box-shadow 120ms ease;
      border: none;
    }
    button.secondary {
      background: transparent;
      color: #e2e8f0;
      border: 1px solid var(--border);
    }
    button:hover { transform: translateY(-1px); box-shadow: 0 10px 18px rgba(0, 0, 0, 0.25); }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 0.75rem;
    }
    th, td {
      padding: 0.65rem;
      border-bottom: 1px solid var(--border);
      text-align: left;
      font-size: 0.93rem;
    }
    th { color: var(--muted); font-weight: 500; }
    tr:hover td { background: rgba(255, 255, 255, 0.02); }
    .severity { font-weight: 700; text-transform: uppercase; letter-spacing: 0.02em; }
    .severity-high { color: #fb7185; }
    .severity-critical { color: #f97316; }
    .severity-medium { color: #facc15; }
    .severity-low { color: #38bdf8; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 0.75rem;
    }
    .field { display: flex; flex-direction: column; gap: 0.15rem; }
    .status {
      margin-top: 0.4rem;
      font-size: 0.85rem;
      color: var(--muted);
    }
    #details {
      margin: 1rem 1.5rem 1.5rem 1.5rem;
      white-space: pre-wrap;
      background: #0b162c;
      color: #e2e8f0;
      padding: 1rem 1.25rem;
      border-radius: 12px;
      border: 1px solid var(--border);
      box-shadow: 0 10px 22px rgba(0, 0, 0, 0.25);
    }
    #details[hidden] { display: none; }
    .badge { display: inline-flex; align-items: center; gap: 0.4rem; padding: 0.3rem 0.6rem; background: rgba(0, 194, 168, 0.1); color: var(--accent); border-radius: 999px; font-size: 0.8rem; border: 1px solid var(--border); }
    @media (max-width: 1024px) { main { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>SecWatch Control Room</h1>
      <div class="subtitle">Live incident stream + inline configuration</div>
    </div>
    <div class="pill">Realtime</div>
  </header>
  <main>
    <section class="card">
      <h2>Settings</h2>
      <p class="subtitle">Manage SecWatch configuration without leaving the dashboard.</p>
      <form id="settings-form">
        <div class="grid">
          <div class="field">
            <label for="logfile">Access log path</label>
            <input id="logfile" name="logfile" placeholder="/var/log/apache2/access.log" />
          </div>
          <div class="field">
            <label for="incident_dir">Incident directory</label>
            <input id="incident_dir" name="incident_dir" placeholder="/var/security_incidents" />
          </div>
          <div class="field">
            <label for="ban_command">Ban command</label>
            <input id="ban_command" name="ban_command" placeholder="/usr/local/bin/secwatch-ban.sh {ip}" />
          </div>
          <div class="field">
            <label for="unban_command">Unban command</label>
            <input id="unban_command" name="unban_command" placeholder="/usr/local/bin/secwatch-unban.sh {ip}" />
          </div>
          <div class="field">
            <label for="ban_ttl_seconds">Ban TTL (seconds)</label>
            <input id="ban_ttl_seconds" name="ban_ttl_seconds" type="number" min="60" step="60" />
          </div>
          <div class="field">
            <label for="log_level">Log level</label>
            <select id="log_level" name="log_level">
              <option value="">Default</option>
              <option value="DEBUG">DEBUG</option>
              <option value="INFO">INFO</option>
              <option value="WARNING">WARNING</option>
              <option value="ERROR">ERROR</option>
            </select>
          </div>
          <div class="field">
            <label for="alert_email">Alert email</label>
            <input id="alert_email" name="alert_email" placeholder="admin@example.com" />
          </div>
          <div class="field">
            <label for="slack_webhook">Slack webhook</label>
            <input id="slack_webhook" name="slack_webhook" placeholder="https://hooks.slack.com/..." />
          </div>
          <div class="field">
            <label for="webhook_url">Custom webhook URL</label>
            <input id="webhook_url" name="webhook_url" placeholder="https://example.com/incident" />
          </div>
          <div class="field">
            <label for="ml_model_path">ML model path</label>
            <input id="ml_model_path" name="ml_model_path" placeholder="models/secwatch_anomaly.pt" />
          </div>
          <div class="field">
            <label for="ml_score_threshold">ML score threshold</label>
            <input id="ml_score_threshold" name="ml_score_threshold" type="number" min="0" max="1" step="0.01" />
          </div>
        </div>
        <div class="controls" style="margin-top: 0.75rem;">
          <button type="submit" id="save-settings">Save settings</button>
          <button type="button" class="secondary" id="reload-settings">Reload</button>
          <span class="status" id="settings-status"></span>
        </div>
      </form>
    </section>
    <section class="card">
      <h2>Incidents</h2>
      <div class="controls">
        <div class="field" style="flex: 1;">
          <label for="severity">Severity</label>
          <select id="severity" name="severity">
            <option value="">All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
        <div class="field" style="flex: 1;">
          <label for="since">Since (ISO)</label>
          <input type="text" id="since" name="since" placeholder="2025-11-06T00:00:00" />
        </div>
        <div class="controls" style="align-items: flex-end;">
          <button type="button" id="apply-filters">Apply</button>
          <button type="button" class="secondary" id="refresh-incidents">Refresh</button>
        </div>
      </div>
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
    </section>
  </main>
  <section id="details" hidden>
    <div class="badge">Incident detail</div>
    <pre id="details-content"></pre>
  </section>
  <script>
    const statusEl = document.getElementById("settings-status");

    function setStatus(text, tone = "muted") {
      if (!statusEl) return;
      statusEl.textContent = text;
      statusEl.style.color = tone === "error" ? "var(--danger)" : "var(--muted)";
    }

    async function loadSettings() {
      try {
        const response = await fetch("/api/settings");
        if (response.status === 404) {
          setStatus("Config editing disabled (launch with --config to enable).");
          document.querySelectorAll("#settings-form input, #settings-form select").forEach(el => el.disabled = true);
          const saveBtn = document.getElementById("save-settings");
          const reloadBtn = document.getElementById("reload-settings");
          if (saveBtn) saveBtn.disabled = true;
          if (reloadBtn) reloadBtn.disabled = true;
          return;
        }
        if (!response.ok) {
          setStatus("Could not load settings", "error");
          return;
        }
        const data = await response.json();
        fillSettingsForm(data);
        setStatus("Settings loaded");
      } catch (err) {
        console.error(err);
        setStatus("Failed to load settings", "error");
      }
    }

    function fillSettingsForm(data) {
      const alertCfg = data.alert || {};
      const mlCfg = data.ml || {};
      const setValue = (id, value) => {
        const el = document.getElementById(id);
        if (el && value !== undefined && value !== null) {
          el.value = value;
        }
      };
      setValue("logfile", data.logfile);
      setValue("incident_dir", data.incident_dir);
      setValue("ban_command", data.ban_command);
      setValue("unban_command", data.unban_command);
      setValue("ban_ttl_seconds", data.ban_ttl_seconds);
      setValue("log_level", data.log_level);
      setValue("alert_email", alertCfg.email);
      setValue("slack_webhook", alertCfg.slack_webhook);
      setValue("webhook_url", alertCfg.webhook_url);
      setValue("ml_model_path", mlCfg.model_path);
      setValue("ml_score_threshold", mlCfg.score_threshold);
    }

    function buildSettingsPayload() {
      return {
        logfile: document.getElementById("logfile").value || undefined,
        incident_dir: document.getElementById("incident_dir").value || undefined,
        ban_command: document.getElementById("ban_command").value || undefined,
        unban_command: document.getElementById("unban_command").value || undefined,
        ban_ttl_seconds: document.getElementById("ban_ttl_seconds").value || undefined,
        log_level: document.getElementById("log_level").value || undefined,
        alert: {
          email: document.getElementById("alert_email").value || undefined,
          slack_webhook: document.getElementById("slack_webhook").value || undefined,
          webhook_url: document.getElementById("webhook_url").value || undefined,
        },
        ml: {
          model_path: document.getElementById("ml_model_path").value || undefined,
          score_threshold: document.getElementById("ml_score_threshold").value || undefined,
        }
      };
    }

    async function saveSettings(event) {
      event.preventDefault();
      const payload = buildSettingsPayload();
      try {
        const response = await fetch("/api/settings", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!response.ok) {
          const detail = await response.text();
          setStatus("Save failed: " + detail, "error");
          return;
        }
        setStatus("Settings saved");
      } catch (err) {
        console.error(err);
        setStatus("Save failed", "error");
      }
    }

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
          <td>${item.timestamp || ""}</td>
          <td>${item.ip || ""}</td>
          <td>${item.rule || ""}</td>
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
      const content = document.getElementById("details-content");
      details.hidden = false;
      content.textContent = JSON.stringify(data, null, 2);
      details.scrollIntoView({ behavior: "smooth" });
    }

    document.addEventListener("click", event => {
      const link = event.target.closest("a[data-id]");
      if (link) {
        event.preventDefault();
        loadIncidentDetails(link.dataset.id);
      }
    });

    document.getElementById("apply-filters")
      .addEventListener("click", () => {
        const severity = document.getElementById("severity").value;
        const since = document.getElementById("since").value;
        const params = {};
        if (severity) params.severity = severity;
        if (since) params.since = since;
        loadIncidents(params);
      });

    document.getElementById("refresh-incidents")
      .addEventListener("click", () => loadIncidents());

    document.getElementById("settings-form")
      .addEventListener("submit", saveSettings);

    document.getElementById("reload-settings")
      .addEventListener("click", loadSettings);

    loadSettings();
    loadIncidents();
  </script>
</body>
</html>
"""


def create_app(
    incident_dir: str | Path,
    config_path: str | Path | None = None,
) -> FastAPI:
    storage = IncidentStorage(incident_dir)
    settings = SettingsManager(config_path)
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

    @app.get("/api/settings")
    def get_settings():
        if not settings.enabled:
            raise HTTPException(
                status_code=404,
                detail="Config editing is disabled for this session.",
            )
        try:
            return settings.read()
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    @app.put("/api/settings")
    def update_settings(payload: Dict[str, Any] = Body(default={})):
        if not settings.enabled:
            raise HTTPException(
                status_code=404,
                detail="Config editing is disabled for this session.",
            )
        try:
            return settings.update(payload)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None

    return app
