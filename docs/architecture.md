# SecWatch Architecture Overview

SecWatch operates as a lightweight agent that runs alongside web servers, continuously inspecting log activity and orchestrating containment.

## Components

- **Log Tailer (`secwatch.tailer`)** – Follows access/error logs with rotation detection.
- **Parser (`secwatch.parser`)** – Converts raw log lines to structured events.
- **Detector Engine (`secwatch.detectors`)** – Applies rule sets to identify suspicious behavior.
- **Actions (`secwatch.actions`)** – Executes containment and coordinates notifications.
- **Incident Storage (`secwatch.storage`)** – Persists incidents to the configured archive directory.
- **Notifier (`secwatch.notifier`)** – Sends alerts to email, Slack, or generic webhooks.
- **CLI/Daemon (`secwatch.main`)** – Main event loop with signal handling.

## Data Flow

```text
log files --> tailer --> parser --> detector engine --> incident --> storage
                                               \--> notifications
                                               \--> ban executor
```

## Privilege Model

- Run the agent under a dedicated `secwatch` system user.
- Grant only required capabilities (e.g., `CAP_NET_ADMIN` for iptables via systemd unit).
- Ban/unban helpers execute via sudoers restrictions to prevent arbitrary command execution.

## Extensibility

- Detection rules defined in YAML allow rapid tuning without code changes.
- Additional transport (e.g., forwarding to SIEM) can be added by extending `Notifier`.
- Support for multiple log sources can be achieved by instantiating multiple tailers or using syslog forwarding.
