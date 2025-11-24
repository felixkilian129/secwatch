# SecWatch

SecWatch is an on-host security screening agent that monitors web server logs, detects suspicious activity, and enforces containment actions such as IP bans while archiving incidents for later forensics.

> Status: WIP features live on branch `wip-ml-dashboard-gui` (ML detector + settings dashboard polish). Main remains the stable branch.

## Features

- Real-time parsing of web access logs with rotation awareness.
- Pluggable detection rules (regex-based and status burst detection).
- Incident storage in JSON for easy ingestion into central systems.
- Notification helpers for email, Slack (Block Kit with severity colour coding plus ack/escalate buttons; links currently placeholders), or generic webhooks.
- Severity-tagged alerts for faster triage and prioritisation.
- Optional automated containment via configurable ban/unban commands.
- Optional PyTorch anomaly detector (install with `secwatch[ml]`).
- Dashboard with inline settings editor when launched with `--config`.

## Quick Start

```shell
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install -e .[dev,web,ml]
python -m pytest                  # Optional: python -m flake8 src tests
```

Copy `config/secwatch.yaml.example` to your desired location, adjust the log paths, alert channels, and ban command helpers, then run:

```shell
secwatch run --config path/to/secwatch.yaml
```

Browse incidents from the CLI:

```shell
secwatch incidents list --directory /var/security_incidents --severity high --since 2025-11-01T00:00:00
```

Or launch the web dashboard (requires `[web]` extras; use `--config` to unlock settings editing):

```shell
secwatch dashboard --directory /var/security_incidents --host 0.0.0.0 --port 8000 --config config/secwatch.yaml
```

## Machine Learning Detector

- Keep the `ml` block enabled in `config/secwatch.yaml` (or via the dashboard settings pane) and ensure the `ml_anomaly` rule remains in `config/detectors.yaml`.
- The ML rule consumes request metadata (status, request length, path depth, query usage, user agent length) and scores it using a PyTorch model. A lightweight baseline model is bundled; place your own TorchScript or state_dict at `models/secwatch_anomaly.pt` to override.
- Tune `ml.score_threshold` (0-1), `ml.window_seconds`, and `ml.cooldown_seconds` to make alerts stricter or more permissive. Install dependencies with `python -m pip install -e .[ml]`.

## Project Layout

- `src/secwatch/`: Agent implementation (tailer, parser, detectors, actions, notifier, CLI).
- `config/`: Sample configuration files and detector library.
- `tests/`: Pytest-based unit tests and fixtures.

## CLI Usage

- Start the agent: `secwatch run --config path\to\secwatch.yaml` (default when no subcommand is provided).
- Inspect incidents directory: `secwatch incidents list --directory C:\path\to\incidents`.
- Filter examples:
  - `secwatch incidents list --severity high --since 2025-11-01T00:00:00`
  - `secwatch incidents list --format json --directory /var/security_incidents`
- View a specific incident (JSON): `secwatch incidents show INCIDENT_ID --directory C:\path\to\incidents --format json`.
- Launch web dashboard (requires `pip install secwatch[web]`): `secwatch dashboard --host 0.0.0.0 --port 8000 --directory /var/security_incidents`.

## Local Development

- Install development dependencies: `python -m pip install -e .[dev]`
- Run tests: `python -m pytest`
- Run linting: `flake8 src`

## Packaging

SecWatch is distributed as a standard Python package. The `secwatch` console script is declared in `pyproject.toml`, enabling `python -m pip install .` to expose the CLI.

- Docker image: `packaging/build_docker.sh` builds an image tagged with the current version.
- Debian package: `packaging/build_deb.sh` prepares `.deb` artifacts (requires Debian packaging toolchain).
- See `docs/packaging.md` and the full `docs/install.md` guide for detailed instructions and release checklist.

## Roadmap Highlights

- Incident dashboard to visualise recent activity and drill into stored incidents.
- Slack ack/escalate buttons wired to automation endpoints (ticketing/paging).
- Release automation: CI builds & publishes Docker + Debian artifacts on tags.
- Packaging polish for publishing to internal registries/repositories.

More details: `docs/roadmap.md`. (Prometheus/telemetry integration intentionally deferred.)

---

## Additional Documentation

- `docs/install.md` – Full installation guide (source, Docker, Debian).
- `docs/deploy.md` – Operational deployment checklist.
- `docs/incident_playbook.md` – On-call / incident response workflow.
- `docs/packaging.md` – Packaging pipeline and release process.
- `docs/architecture.md` – High-level design overview.
