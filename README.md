# SecWatch

SecWatch is an on-host security screening agent that monitors web server logs, detects suspicious activity, and enforces containment actions such as IP bans while archiving incidents for later forensics.

## Features

- Real-time parsing of web access logs with rotation awareness.
- Pluggable detection rules (regex-based and status burst detection).
- Incident storage in JSON for easy ingestion into central systems.
- Notification helpers for email, Slack (Block Kit with severity colour coding + ack/escalate buttons—links currently placeholders), or generic webhooks.
- Severity-tagged alerts for faster triage and prioritisation.
- Optional automated containment via configurable ban/unban commands.

## Quick Start

```shell
python -m venv .venv
.venv\Scripts\activate
python -m pip install -e .[dev]
python -m pytest
```

Copy `config/secwatch.yaml.example` to your desired location, adjust the log paths, alert channels, and ban command helpers, then run:

```shell
python -m secwatch.main --config path\to\secwatch.yaml
```

## Project Layout

- `src/secwatch/`: Agent implementation (tailer, parser, detectors, actions, notifier, CLI).
- `config/`: Sample configuration files and detector library.
- `tests/`: Pytest-based unit tests and fixtures.

## Local Development

- Install development dependencies: `python -m pip install -e .[dev]`
- Run tests: `python -m pytest`
- Run linting: `flake8 src`

## Packaging

SecWatch is distributed as a standard Python package. The `secwatch` console script is declared in `pyproject.toml`, enabling `python -m pip install .` to expose the CLI.
