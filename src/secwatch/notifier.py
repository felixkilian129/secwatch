"""Notification helpers for SecWatch."""

from __future__ import annotations

import json
import logging
import smtplib
from email.message import EmailMessage
from typing import Any, Dict, Optional
from urllib import request

logger = logging.getLogger(__name__)


class Notifier:
    """Send incident notifications to configured channels."""

    def __init__(
        self,
        *,
        email: Optional[str] = None,
        from_email: Optional[str] = None,
        slack_webhook: Optional[str] = None,
        webhook_url: Optional[str] = None,
        smtp_host: str = "localhost",
        smtp_port: int = 25,
        http_timeout: int = 5,
    ) -> None:
        self.email = email
        self.from_email = from_email or "secwatch@localhost"
        self.slack_webhook = slack_webhook
        self.webhook_url = webhook_url
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.http_timeout = http_timeout

    def notify(self, incident: Dict[str, Any]) -> int:
        delivered = 0
        if self.email:
            try:
                self._send_email(incident)
                delivered += 1
            except Exception:
                logger.exception("Failed to send email notification")
        if self.slack_webhook:
            if self._post_json(self.slack_webhook, self._build_slack_payload(incident)):
                delivered += 1
        if self.webhook_url:
            if self._post_json(self.webhook_url, incident):
                delivered += 1
        if delivered == 0:
            logger.debug("No notification channels configured or deliveries failed")
        return delivered

    def _send_email(self, incident: Dict[str, Any]) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"SecWatch alert: {incident.get('summary', incident.get('rule'))}"
        msg["From"] = self.from_email
        msg["To"] = self.email
        msg.set_content(json.dumps(incident, indent=2, sort_keys=True, default=str))

        with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as smtp:
            smtp.send_message(msg)
        logger.debug("Sent email notification to %s", self.email)

    def _post_json(self, url: str, payload: Dict[str, Any]) -> bool:
        data = json.dumps(payload).encode("utf-8")
        req = request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=self.http_timeout) as resp:  # nosec: B310
                if 200 <= resp.status < 300:
                    logger.debug("Sent webhook notification to %s", url)
                    return True
                logger.error("Webhook %s returned status %s", url, resp.status)
        except Exception:
            logger.exception("Failed to POST to %s", url)
        return False

    @staticmethod
    def _build_slack_payload(incident: Dict[str, Any]) -> Dict[str, Any]:
        summary = incident.get("summary", "SecWatch incident")
        rule = incident.get("rule", "unknown")
        ip = incident.get("ip", "n/a")
        timestamp = incident.get("timestamp", "")
        return {
            "text": f"*SecWatch alert* `{rule}` for `{ip}` at {timestamp}\n{summary}",
        }
