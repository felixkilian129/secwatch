# Creator: Felix
"""Command-line interface for SecWatch."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List

from .main import main as agent_main
from .storage import IncidentStorage, _parse_datetime


def cli(argv: List[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command in (None, "run"):
        return _handle_run(args)

    if args.command == "incidents":
        return _handle_incidents(args)

    if args.command == "dashboard":
        return _handle_dashboard(args)

    parser.print_help()
    return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="SecWatch command-line tool")
    parser.add_argument(
        "--config",
        help="Path to secwatch.yaml (applies to run command)",
    )

    subparsers = parser.add_subparsers(dest="command")

    run_parser = subparsers.add_parser(
        "run",
        help="Start the SecWatch agent (default)",
    )
    run_parser.add_argument(
        "--config",
        help="Path to secwatch.yaml",
    )

    incidents_parser = subparsers.add_parser(
        "incidents",
        help="Inspect stored incidents",
    )
    incidents_sub = incidents_parser.add_subparsers(
        dest="inc_command",
        required=True,
    )

    list_parser = incidents_sub.add_parser(
        "list",
        help="List stored incidents",
    )
    list_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of incidents to display (default: %(default)s)",
    )
    list_parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: %(default)s)",
    )
    list_parser.add_argument(
        "--directory",
        default="/var/security_incidents",
        help="Incident directory (default: %(default)s)",
    )
    list_parser.add_argument(
        "--severity",
        action="append",
        help="Filter by severity (use multiple times for OR logic)",
    )
    list_parser.add_argument(
        "--since",
        help=(
            "Only include incidents on/after ISO timestamp "
            "(e.g. 2025-11-06T00:00:00)"
        ),
    )

    show_parser = incidents_sub.add_parser(
        "show",
        help="Show details for a specific incident",
    )
    show_parser.add_argument("incident_id", help="Incident identifier")
    show_parser.add_argument(
        "--format",
        choices=("json", "table"),
        default="json",
        help="Output format (default: %(default)s)",
    )
    show_parser.add_argument(
        "--directory",
        default="/var/security_incidents",
        help="Incident directory (default: %(default)s)",
    )

    dashboard_parser = subparsers.add_parser(
        "dashboard",
        help="Launch the SecWatch web dashboard",
    )
    dashboard_parser.add_argument(
        "--directory",
        default="/var/security_incidents",
        help="Incident directory (default: %(default)s)",
    )
    dashboard_parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host interface to bind (default: %(default)s)",
    )
    dashboard_parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on (default: %(default)s)",
    )
    dashboard_parser.add_argument(
        "--config",
        help="Path to secwatch.yaml to allow GUI editing",
    )

    return parser


def _handle_run(args: argparse.Namespace) -> int:
    config = getattr(args, "config", None)
    if not config:
        config = getattr(args, "config", None)
    run_args: List[str] = []
    if config:
        run_args.extend(["--config", config])
    return agent_main(run_args or None)


def _handle_incidents(args: argparse.Namespace) -> int:
    storage = IncidentStorage(args.directory)

    if args.inc_command == "list":
        return _incidents_list(
            storage,
            args.limit,
            args.format,
            args.severity,
            args.since,
        )
    if args.inc_command == "show":
        return _incidents_show(storage, args.incident_id, args.format)
    print("Invalid incidents command", file=sys.stderr)
    return 1


def _handle_dashboard(args: argparse.Namespace) -> int:
    try:
        from . import dashboard as dashboard_module
    except ImportError:
        print(
            "Dashboard dependencies not installed. Install with "
            "`pip install secwatch[web]`.",
            file=sys.stderr,
        )
        return 2

    try:
        import uvicorn
    except ImportError:
        print(
            "Uvicorn is required to run the dashboard. "
            "Install with `pip install secwatch[web]`.",
            file=sys.stderr,
        )
        return 2

    app = dashboard_module.create_app(
        args.directory,
        config_path=args.config,
    )
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def _incidents_list(
    storage: IncidentStorage,
    limit: int,
    output_format: str,
    severity_filters: List[str] | None,
    since: str | None,
) -> int:
    since_dt = None
    if since:
        since_dt = _parse_cli_datetime(since)
        if since_dt is None:
            print(
                "Invalid value for --since. Use ISO format "
                "(YYYY-MM-DDTHH:MM:SS).",
                file=sys.stderr,
            )
            return 2

    incidents = list(
        storage.iter_incidents(
            severities=severity_filters,
            since=since_dt,
        )
    )
    if limit:
        incidents = incidents[:limit]

    if not incidents:
        print(f"No incidents found in {storage.directory}")
        return 0

    if output_format == "json":
        payload = [
            _incident_summary(incident_id, data, path)
            for incident_id, data, path in incidents
        ]
        print(json.dumps(payload, indent=2, sort_keys=True, default=str))
        return 0

    headers = ["ID", "Severity", "Timestamp", "IP", "Rule"]
    rows: List[List[str]] = [
        [
            incident_id,
            str(data.get("severity", "")),
            str(data.get("timestamp", "")),
            str(data.get("ip", "")),
            str(data.get("rule", "")),
        ]
        for incident_id, data, _ in incidents
    ]
    _print_table(headers, rows)
    return 0


def _incidents_show(
    storage: IncidentStorage,
    incident_id: str,
    output_format: str,
) -> int:
    try:
        incident = storage.load(incident_id)
    except FileNotFoundError:
        print(
            f"Incident '{incident_id}' not found in {storage.directory}",
            file=sys.stderr,
        )
        return 2

    if output_format == "json":
        print(json.dumps(incident, indent=2, sort_keys=True, default=str))
        return 0

    for key, value in sorted(incident.items()):
        formatted = (
            json.dumps(value, indent=2, sort_keys=True, default=str)
            if isinstance(value, (dict, list))
            else value
        )
        print(f"{key}: {formatted}")
    return 0


def _incident_summary(
    incident_id: str,
    data: Dict[str, Any],
    path: Path,
) -> Dict[str, Any]:
    summary = dict(data)
    summary.setdefault("id", incident_id)
    summary["_path"] = str(path)
    return summary


def _print_table(headers: List[str], rows: Iterable[List[str]]) -> None:
    rows = list(rows)
    widths = [
        max(len(str(col)) for col in [header] + [row[idx] for row in rows])
        for idx, header in enumerate(headers)
    ]
    header_line = "  ".join(
        header.ljust(widths[idx]) for idx, header in enumerate(headers)
    )
    print(header_line)
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print(
            "  ".join(
                str(value).ljust(widths[idx])
                for idx, value in enumerate(row)
            )
        )


def _parse_cli_datetime(value: str) -> dt.datetime | None:
    try:
        return _parse_datetime(value)
    except Exception:
        return None


if __name__ == "__main__":  # pragma: no cover
    sys.exit(cli())
