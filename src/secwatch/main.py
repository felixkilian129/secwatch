# Creator: Felix
"""SecWatch agent entrypoint."""

from __future__ import annotations

import logging
import os
import signal
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple

from .actions import ActionResult, BanExecutor
from .detectors import DetectorEngine
from .notifier import Notifier
from .parser import AccessLogParser
from .storage import IncidentStorage
from .tailer import LogTailer

LOGGER = logging.getLogger(__name__)

DEFAULT_CONFIG_LOCATIONS = [
    Path("/etc/secwatch.yaml"),
    Path.cwd() / "config" / "secwatch.yaml",
    Path(__file__).resolve().parent.parent
    / "config"
    / "secwatch.yaml.example",
]


class ConfigError(RuntimeError):
    """Raised when the configuration cannot be loaded."""


def load_yaml(path: Path) -> Dict[str, Any]:
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise ConfigError(
            "PyYAML is required to load configuration files"
        ) from exc

    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def locate_config(config_path: Optional[str]) -> Tuple[Dict[str, Any], Path]:
    if config_path:
        path = Path(config_path).expanduser().resolve()
        if not path.exists():
            raise ConfigError(f"Configuration file not found: {path}")
        return load_yaml(path), path

    for candidate in DEFAULT_CONFIG_LOCATIONS:
        if candidate.exists():
            return load_yaml(candidate), candidate

    raise ConfigError("No configuration file found in default locations")


def resolve_path(base: Path, value: Optional[str]) -> Optional[Path]:
    if not value:
        return None
    path = Path(value)
    if not path.is_absolute():
        path = (base.parent / value).resolve()
    return path


class SecWatchAgent:
    """Coordinate tailing, detection, storage, and alerting."""

    def __init__(self, config: Dict[str, Any], config_path: Path) -> None:
        self.config = config
        self.config_path = config_path
        self.parser = AccessLogParser()
        detectors_config = self._load_detectors_config(config, config_path)
        self.detectors = DetectorEngine(detectors_config)
        incident_dir = config.get("incident_dir", "/var/security_incidents")
        self.storage = IncidentStorage(incident_dir)
        alert_cfg = config.get("alert", {}) or {}
        self.notifier = Notifier(
            email=alert_cfg.get("email"),
            from_email=alert_cfg.get("from"),
            slack_webhook=alert_cfg.get("slack_webhook"),
            webhook_url=alert_cfg.get("webhook_url"),
            smtp_host=alert_cfg.get("smtp_host", "localhost"),
            smtp_port=int(alert_cfg.get("smtp_port", 25)),
            slack_ack_url=alert_cfg.get("slack_ack_url"),
            slack_escalate_url=alert_cfg.get("slack_escalate_url"),
        )
        ban_ttl = int(config.get("ban_ttl_seconds", 3600))
        self.ban_executor = BanExecutor(
            config.get("ban_command"),
            config.get("unban_command"),
            ttl_seconds=ban_ttl,
        )
        logfile = config.get("logfile")
        if not logfile:
            raise ConfigError("Config missing 'logfile'")
        self.tailer = LogTailer(logfile)
        self.errorlog = config.get("errorlog")

    def _load_detectors_config(
        self,
        config: Dict[str, Any],
        config_path: Path,
    ) -> Iterable[Dict[str, Any]]:
        detectors = config.get("detectors")
        if detectors:
            return self._apply_ml_overrides(detectors, config)

        detectors_path = resolve_path(
            config_path,
            config.get("detectors_config"),
        )
        if detectors_path and detectors_path.exists():
            loaded = load_yaml(detectors_path)  # type: ignore[assignment]
            return self._apply_ml_overrides(loaded, config)

        LOGGER.warning(
            "No detectors configured; SecWatch will not raise incidents"
        )
        return []

    @staticmethod
    def _apply_ml_overrides(
        detectors: Iterable[Dict[str, Any]],
        config: Dict[str, Any],
    ) -> Iterable[Dict[str, Any]]:
        ml_cfg = config.get("ml") or {}
        detectors_list = list(detectors)
        if not ml_cfg:
            return detectors_list

        ml_enabled = ml_cfg.get("enabled", True)
        overrides = {
            key: ml_cfg[key]
            for key in (
                "model_path",
                "score_threshold",
                "feature_set",
                "cooldown_seconds",
                "window_seconds",
                "severity",
                "threshold",
                "description",
                "name",
            )
            if key in ml_cfg
        }

        updated: list[Dict[str, Any]] = []
        ml_seen = False
        for detector in detectors_list:
            is_ml_rule = bool(
                str(detector.get("type", "")).lower() == "ml"
                or detector.get("model_path")
            )
            if is_ml_rule:
                ml_seen = True
                if not ml_enabled:
                    continue
                merged = {**detector, **overrides}
                merged.setdefault("type", "ml")
                updated.append(merged)
                continue
            updated.append(detector)

        if ml_enabled and not ml_seen:
            base_rule = {
                "name": overrides.get("name", "ml_anomaly"),
                "type": "ml",
                "description": overrides.get(
                    "description",
                    "PyTorch anomaly detection on access metadata.",
                ),
                "model_path": overrides.get(
                    "model_path",
                    "models/secwatch_anomaly.pt",
                ),
                "score_threshold": overrides.get("score_threshold", 0.65),
                "threshold": int(overrides.get("threshold", 1)),
                "window_seconds": int(overrides.get("window_seconds", 120)),
                "cooldown_seconds": int(
                    overrides.get("cooldown_seconds", 600)
                ),
                "severity": overrides.get("severity", "high"),
            }
            if overrides.get("feature_set"):
                base_rule["feature_set"] = overrides["feature_set"]
            updated.append(base_rule)

        return updated

    def start(self) -> None:
        LOGGER.info("SecWatch agent starting")
        self._register_signal_handlers()
        try:
            self.tailer.follow(self._handle_line)
        except KeyboardInterrupt:
            LOGGER.info("SecWatch agent interrupted; shutting down")

    def _register_signal_handlers(self) -> None:
        if os.name != "nt":
            signal.signal(signal.SIGTERM, self._handle_signal)
            signal.signal(signal.SIGINT, self._handle_signal)

    # pragma: no cover - signal handling
    def _handle_signal(self, signum, frame) -> None:
        LOGGER.info("Received signal %s; stopping tailer", signum)
        self.tailer.stop()

    def _handle_line(self, line: str) -> None:
        entry = self.parser.parse(line)
        if not entry:
            return
        incidents = self.detectors.check(entry)
        for incident in incidents:
            self._process_incident(incident)
        self.ban_executor.expire()

    def _process_incident(self, incident: Dict[str, Any]) -> ActionResult:
        result = ActionResult()
        try:
            path = self.storage.persist(incident)
            result.storage_written = True
            result.context["path"] = str(path)
        except Exception:
            LOGGER.exception(
                "Failed to store incident %s",
                incident.get("rule"),
            )

        try:
            delivered = self.notifier.notify(incident)
            result.notifications_sent = delivered
        except Exception:
            LOGGER.exception(
                "Failed to notify for incident %s",
                incident.get("rule"),
            )

        try:
            if self.ban_executor.ban(
                incident.get("ip"),
                incident.get("summary", ""),
            ):
                result.banned = True
        except Exception:
            LOGGER.exception("Failed to ban %s", incident.get("ip"))
        return result


def configure_logging(config: Dict[str, Any]) -> None:
    level_name = config.get("log_level", "INFO")
    level = getattr(logging, str(level_name).upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def run(config_path: Optional[str] = None) -> None:
    config, path = locate_config(config_path)
    configure_logging(config)
    agent = SecWatchAgent(config, path)
    agent.start()


def main(argv: Optional[list[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="SecWatch agent")
    parser.add_argument("--config", help="Path to secwatch.yaml")
    args = parser.parse_args(argv)
    try:
        run(args.config)
    except ConfigError as exc:
        LOGGER.error("%s", exc)
        return 2
    except Exception:  # pragma: no cover - defensive
        LOGGER.exception("Unexpected error during SecWatch execution")
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
