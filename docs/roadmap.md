# SecWatch Roadmap (Near-Term)

## 1. Incident Dashboard (High Priority)
- Build a lightweight web UI (FastAPI + minimal frontend or static HTML) that reads incidents from `/var/security_incidents`.
- Features: severity filters, search by IP/rule, quick links to raw JSON, status of bans.
- Add authentication or reverse-proxy integration (basic auth/OIDC) before exposing broadly.

## 2. Slack Workflow Automation
- Implement a small webhook service to receive Ack/Escalate button clicks.
- Actions: mark incident as acknowledged, create/open a ticket (Jira/GitHub), trigger paging if needed.
- Post confirmation messages or thread updates in Slack (who acked, escalation ticket URL).

## 3. Release Automation
- Extend GitHub Actions to build & publish Docker and Debian artifacts on tagged releases.
- Automatically bump version metadata or enforce version checks during PR review.
- Attach packaged artifacts/release notes to GitHub releases for Ops pickup.

## 4. Packaging Polish
- Publish Docker image to the internal registry (GHCR or company registry) with semantic tags (`latest`, `vX.Y.Z`).
- Host Debian packages in private repo (aptly/reprepro) and document installation flow.

> NOTE: Telemetry integration (e.g., Prometheus exporter) is explicitly out of scope for this iteration.
