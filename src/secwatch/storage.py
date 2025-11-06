"""Incident storage helpers."""

from __future__ import annotations

import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any, Dict

logger = logging.getLogger(__name__)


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
