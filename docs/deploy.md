# SecWatch Deployment Guide

## Prerequisites

- Python 3.11+ installed on target hosts.
- Access to web server log files (`/var/log/apache2/access.log`, etc.).
- Ability to manage firewall rules (iptables or ufw).
- Slack webhook or SMTP relay credentials if alerting is required.

## Installation Steps

1. **Create Service Account**
   ```bash
   sudo useradd --system --home /opt/secwatch --shell /usr/sbin/nologin secwatch
   sudo install -d -o secwatch -g secwatch /opt/secwatch
   ```

2. **Deploy Files**
   ```bash
   sudo git clone <private_repo_url> /opt/secwatch
   cd /opt/secwatch
   sudo python3 -m pip install -e .
   ```

3. **Configure**
   ```bash
   sudo install -o secwatch -g secwatch -m 640 config/secwatch.yaml.example /etc/secwatch.yaml
   sudo install -o secwatch -g secwatch -m 640 config/detectors.yaml /etc/secwatch-detectors.yaml
   sudoedit /etc/secwatch.yaml
   ```
   Update log paths, alert settings, and ban command references (`/usr/local/bin/secwatch-ban.sh`). Provide `alert.slack_webhook` if Slack notifications are desired. Optional workflow URLs:
   - `alert.slack_ack_url` – link to acknowledge the incident (e.g., internal ticket update endpoint).
   - `alert.slack_escalate_url` – link to escalate (e.g., pager/ticket creation flow).
   - _Note: These workflow endpoints are placeholders—wire them to your automation stack._

4. **Ban Helper Scripts**
   ```bash
   sudo install -o root -g root -m 750 tools/secwatch-ban.sh /usr/local/bin/secwatch-ban.sh
   sudo install -o root -g root -m 750 tools/secwatch-unban.sh /usr/local/bin/secwatch-unban.sh
   ```

5. **sudoers Entry**
   ```bash
   echo "secwatch ALL=(root) NOPASSWD: /usr/local/bin/secwatch-ban.sh, /usr/local/bin/secwatch-unban.sh" | sudo tee /etc/sudoers.d/secwatch
   ```

6. **Incident Directory**
   ```bash
   sudo install -d -o secwatch -g admin -m 750 /var/security_incidents
   ```

7. **Systemd Service**
   ```bash
   sudo install -o root -g root -m 644 systemd/secwatch.service /etc/systemd/system/secwatch.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now secwatch
   ```

8. **Verify**
   ```bash
   sudo systemctl status secwatch
   sudo journalctl -u secwatch -n 50
   ```
9. **Operational checks**
   ```bash
   # List latest incidents for quick validation
   secwatch incidents list --directory /var/security_incidents --limit 5
   # Only show high severity this week
   secwatch incidents list --directory /var/security_incidents --severity high --since "$(date -Is -d '7 days ago')"
   # Launch dashboard locally (requires web extra dependencies)
   secwatch dashboard --directory /var/security_incidents --host 0.0.0.0 --port 8000
   ```

### Installing from Debian Package

If you built the `.deb` via `packaging/build_deb.sh`:

```bash
sudo dpkg -i secwatch_<version>_all.deb
sudo systemctl enable --now secwatch
```

The package creates the service account, incident directory, installs the systemd unit, and drops the example config at `/etc/secwatch.yaml` (only if missing).

## Optional Integrations

- **AIDE**: Run `tools/init_aide.sh` to bootstrap file integrity monitoring.
- **Fail2Ban**: Import `ci/fail2ban/apache-secwatch.conf` as a jail for extended protections.
- **SIEM Forwarding**: Sync `/var/security_incidents` into central logging (e.g., via rsyslog or filebeat).

## Rollback

1. `sudo systemctl stop secwatch`
2. Remove installed scripts and sudoers entry.
3. Optionally `sudo userdel secwatch` if no longer required.
