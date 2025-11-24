# Creator: Felix
"""Action handlers for SecWatch incidents."""

from __future__ import annotations

import logging
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, Optional

logger = logging.getLogger(__name__)


@dataclass
class BanState:
    expiry: float
    last_reason: str = ""


def _build_command(template: str, ip: str) -> Optional[list[str]]:
    if not template:
        return None

    if "{ip}" in template:
        formatted = template.format(ip=ip)
        return shlex.split(formatted)

    return shlex.split(template) + [ip]


class BanExecutor:
    """Execute ban/unban commands with TTL tracking."""

    def __init__(
        self,
        ban_command: Optional[str],
        unban_command: Optional[str],
        *,
        ttl_seconds: int = 3600,
        clock: Optional[callable] = None,
    ) -> None:
        self.ban_command = ban_command or ""
        self.unban_command = unban_command or ""
        self.ttl_seconds = ttl_seconds
        self.clock = clock or time.time
        self._banned: Dict[str, BanState] = {}

    def ban(self, ip: Optional[str], reason: str) -> bool:
        if not ip:
            logger.debug("Incident missing IP; skipping ban")
            return False

        now = self.clock()
        state = self._banned.get(ip)
        if state and state.expiry > now:
            logger.debug(
                "IP %s already banned until %s",
                ip,
                time.ctime(state.expiry),
            )
            return False

        command = _build_command(self.ban_command, ip)
        if not command:
            logger.info(
                "No ban command configured; would ban %s (%s)",
                ip,
                reason,
            )
            return False

        logger.info("Banning IP %s (%s) via %s", ip, reason, command)
        try:
            subprocess.run(command, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as exc:
            logger.error(
                "Ban command failed for %s: %s",
                ip,
                exc.stderr or exc,
            )
            return False

        self._banned[ip] = BanState(
            expiry=now + self.ttl_seconds,
            last_reason=reason,
        )
        return True

    def unban(self, ip: str) -> bool:
        command = _build_command(self.unban_command, ip)
        if not command:
            logger.info("No unban command configured; would unban %s", ip)
            return False

        logger.info("Unbanning IP %s via %s", ip, command)
        try:
            subprocess.run(command, check=True, capture_output=True, text=True)
        except subprocess.CalledProcessError as exc:
            logger.error(
                "Unban command failed for %s: %s",
                ip,
                exc.stderr or exc,
            )
            return False

        self._banned.pop(ip, None)
        return True

    def expire(self) -> None:
        """Remove expired bans without unbanning automatically."""
        now = self.clock()
        expired = [
            ip for ip, state in self._banned.items() if state.expiry <= now
        ]
        for ip in expired:
            logger.debug("Ban expired for %s", ip)
            self._banned.pop(ip, None)


@dataclass
class ActionResult:
    banned: bool = False
    storage_written: bool = False
    notifications_sent: int = 0
    context: Dict[str, str] = field(default_factory=dict)
