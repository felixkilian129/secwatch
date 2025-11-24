# Creator: Felix
"""Standalone launcher to run the SecWatch dashboard as a desktop app."""

from __future__ import annotations

import argparse
import threading
import time
import webbrowser

import uvicorn

from secwatch.dashboard import create_app


def _run_server(host: str, port: int, incident_dir: str, config: str | None):
    app = create_app(incident_dir, config_path=config)
    uvicorn.run(app, host=host, port=port, log_level="info")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Launch the SecWatch dashboard as a desktop app"
    )
    parser.add_argument(
        "--directory",
        default="/var/security_incidents",
        help="Incident directory to serve (default: %(default)s)",
    )
    parser.add_argument(
        "--config",
        help="Path to secwatch.yaml to enable settings editing",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Interface to bind (default: %(default)s)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on (default: %(default)s)",
    )
    args = parser.parse_args(argv)

    url = f"http://{args.host}:{args.port}/"
    thread = threading.Thread(
        target=_run_server,
        args=(args.host, args.port, args.directory, args.config),
        daemon=True,
    )
    thread.start()
    time.sleep(1)
    webbrowser.open(url)
    try:
        thread.join()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
