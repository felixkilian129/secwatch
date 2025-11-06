# SecWatch Incident Playbook

## 1. Alert Receipt

- Notification arrives via Slack/email/webhook from SecWatch.
- Confirm alert metadata: severity, rule, offending IP, timestamp, incident file path.
- If alerted via Slack, use the _Acknowledge_ button once you take ownership; use _Escalate_ to trigger the next-level workflow when needed. (Buttons point to in-progress automation—confirm they are wired before relying on them.)
- Quickly inspect recent events with the CLI if you do not have filesystem access: `secwatch incidents list --directory /var/security_incidents`.
- Narrow incident review with filters when needed, e.g. `secwatch incidents list --severity high --since 2025-11-01T00:00:00`.
- Prefer a visual overview? Launch the dashboard (requires `secwatch[web]`): `secwatch dashboard --directory /var/security_incidents`.

## 2. Initial Triage

1. Access the incident record:
 ```bash
  sudo cat /var/security_incidents/<incident_id>.json
  ```
2. Determine if the source IP belongs to a trusted network. If internal, escalate immediately to security engineering.
3. Review associated log entries to confirm malicious behavior.
4. Prioritise follow-up based on severity:
   - **Critical/High** – Immediate containment and escalation.
   - **Medium/Low** – Monitor, collect context, and schedule review unless behaviour escalates.

## 3. Containment

- Verify that the offending IP is already banned:
  ```bash
  sudo iptables -L INPUT -n | grep <ip>
  ```
- If not banned, run `sudo /usr/local/bin/secwatch-ban.sh <ip>`.
- For compromised hosts, snapshot the VM or stop affected services as per infrastructure policy.

## 4. Forensics & Evidence

- Preserve `/var/security_incidents` and relevant log files.
- Capture `whois` and reverse DNS information for the attacker.
- If credentials or data exposure is suspected, trigger the broader incident response plan.

## 5. Recovery

- Once threat is mitigated, remove the IP block only after review:
  ```bash
  sudo /usr/local/bin/secwatch-unban.sh <ip>
  ```
- Apply patches or configuration changes that mitigate the root cause.

## 6. Post-Incident

- Update detector thresholds if false positive.
- Document the incident details in the ticketing system.
- Share learnings during weekly security sync.
