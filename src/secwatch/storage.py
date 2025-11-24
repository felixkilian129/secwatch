# Creator: Felix
"""Incident storage helpers."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Set, Tuple

logger = logging.getLogger(__name__)


def _parse_datetime(value: Any) -> Optional[dt.datetime]:
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    if isinstance(value, str):
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
            try:
                dt_value = dt.datetime.strptime(value, fmt)
                if fmt.endswith("%z") and dt_value.tzinfo:
                    return dt_value
                return dt_value.replace(tzinfo=dt.timezone.utc)
            except ValueError:
                continue
    return None


class IncidentStorage:
    """Persist incidents to disk in JSON format."""

    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.directory = Path(directory)

    def persist(self, incident: Dict[str, Any]) -> Path:
        self.directory.mkdir(parents=True, exist_ok=True)
        incident_id = incident.get("id") or uuid.uuid4().hex
        filename = f"{incident_id}.json"
        path = self.directory / filename

        data = {**incident, "id": incident_id}

        with path.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True, default=str)
            handle.write("\n")

        logger.debug("Incident stored at %s", path)
        return path

    def list_incidents(self) -> list[Path]:
        if not self.directory.exists():
            return []
        return sorted(self.directory.glob("*.json"), reverse=True)

    def iter_incidents(
        self,
        *,
        severities: Optional[Iterable[str]] = None,
        since: Optional[dt.datetime] = None,
    ) -> Iterable[Tuple[str, Dict[str, Any], Path]]:
        severities_normalized: Optional[Set[str]] = None
        if severities:
            severities_normalized = {s.lower() for s in severities}
        for path in self.list_incidents():
            try:
                with path.open("r", encoding="utf-8") as handle:
                    data = json.load(handle)
            except json.JSONDecodeError:
                logger.warning("Failed to parse incident file %s", path)
                continue
            incident_id = data.get("id") or path.stem
            if severities_normalized:
                severity = str(data.get("severity", "")).lower()
                if severity not in severities_normalized:
                    continue
            if since:
                timestamp = data.get("timestamp")
                parsed = _parse_datetime(timestamp)
                if parsed and parsed < since:
                    continue
            yield incident_id, data, path

    def load(self, incident_id: str) -> Dict[str, Any]:
        path = self.directory / f"{incident_id}.json"
        if not path.exists():
            raise FileNotFoundError(path)
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if "id" not in data:
            data["id"] = incident_id
        return data
