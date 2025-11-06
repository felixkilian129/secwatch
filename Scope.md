# SecWatch — Enterprise-grade Internal Security Screening Tool

**Repository:** Private GitHub repo (suggested name: `secwatch`)

**Purpose:** On-host security screening stack for web servers. Continuously monitors web and system logs, detects scanning and exploitation attempts, enforces containment (IP ban), performs file-integrity checks, stores incidents for forensics, and provides alerting + CI/CD rollout to private GitHub.

---

## Contents of this document

1. Goals & Non-Goals
2. High-level architecture
3. Repository layout (files to include)
4. Core components & code snippets (ready-to-use)
5. Deployment / Rollout plan to GitHub (private repo) + CI
6. Secrets & security considerations
7. Testing & QA
8. Maintenance, monitoring & on-call playbook
9. Checklist for handover to operations

---

## 1 — Goals & Non-Goals

**Goals**

* Reliable on-host detection (low false positives)
* Containment via iptables/ufw or integration with Fail2Ban
* File integrity using AIDE (or optional use of in-repo lightweight integrity)
* Incident collection and secure archival
* Alerting to Slack/Email and optional webhook
* CI pipeline for tests + packaging
* Clean, documented rollout to a private GitHub repository

**Non-Goals for v1**

* Replacement of enterprise SIEM (instead: optional forwarding)
* Full UI (only CLI & JSON incidents); optional Grafana integration later

---

## 2 — High-level architecture

```
[Webserver Apache/Nginx]  (access.log, error.log)
           |
       log files
           v
[SecWatch Agent (Python daemon)]  -----> Agent Actions:
    - real-time log parsing (tail + parsing)
    - matching detection rules
    - ban/unban via iptables/ufw
    - write incidents to /var/security_incidents
    - send alerts (Slack / Email)
    - optional forward to Loki/ELK

[Auxiliary Tasks]
 - AIDE cron/systemd timer -> file integrity checks
 - Fail2Ban (optional) for more complex jails
 - Systemd unit to ensure startup
 - Packaging: deb / docker (optional)
```

Security model: Principle of least privilege; the agent runs as a dedicated system user for reading logs and performing network containment via sudo-capable helper scripts or using a privileged systemd unit. All stored incidents are only readable by admin group.

---

## 3 — Repository layout (suggested)

```
secwatch/
├── README.md
├── LICENSE
├── .gitignore
├── docs/
│   ├── architecture.md
│   ├── deploy.md
│   └── incident_playbook.md
├── src/
│   ├── secwatch/
│   │   ├── __init__.py
│   │   ├── main.py          # daemon entrypoint
│   │   ├── tailer.py        # tail/follow implementation
│   │   ├── parser.py        # log parsing helpers
│   │   ├── detectors.py     # detection rules
│   │   ├── actions.py       # ban/unban, archive
│   │   ├── notifier.py      # slack/email
│   │   └── storage.py       # incident store
│   └── cli.py
├── systemd/
│   └── secwatch.service
├── packaging/
│   ├── Dockerfile
│   └── deb/ (optional packaging scripts)
├── config/
│   ├── secwatch.yaml       # default config file
│   └── detectors.yaml      # detection rules and thresholds
├── tools/
│   └── init_aide.sh
├── tests/
│   ├── test_parser.py
│   ├── test_detectors.py
│   └── fixtures/
└── ci/
    └── github-actions.yaml
```

---

## 4 — Core components & ready-to-use snippets

### 4.1 `secwatch` configuration (config/secwatch.yaml)

```yaml
# secwatch.yaml
logfile: /var/log/apache2/access.log
errorlog: /var/log/apache2/error.log
incident_dir: /var/security_incidents
ban_command: /usr/local/bin/secwatch-ban.sh
unban_command: /usr/local/bin/secwatch-unban.sh
ban_ttl_seconds: 3600
alert:
  email: admin@example.com
  slack_webhook: "https://hooks.slack.com/services/XXX/YYY/ZZZ"
detectors:
  - name: suspicious_path
    pattern: "(\\.env|phpinfo\\.php|composer(\\.json)?|config(\\.php)?|server\\.js|\\.git|wp-login\\.php)"
    threshold: 1
  - name: many_404
    pattern: "status:404"
    count: 10
    window: 60
```

### 4.2 `secwatch` Python layout (src/secwatch/main.py) — short version

```python
# src/secwatch/main.py
from secwatch.tailer import follow
from secwatch.parser import parse_apache
from secwatch.detectors import DetectorEngine
from secwatch.actions import ban_ip, archive_incident
from secwatch.notifier import Notifier
from ruamel.yaml import YAML
import time, os

cfg_path = '/etc/secwatch/secwatch.yaml'

def load_config(path):
    yaml = YAML()
    with open(path) as f:
        return yaml.load(f)


def run():
    cfg = load_config(cfg_path)
    detectors = DetectorEngine(cfg['detectors'])
    notifier = Notifier(cfg['alert'])

    for line in follow(cfg['logfile']):
        entry = parse_apache(line)
        if not entry:
            continue
        alert = detectors.check(entry)
        if alert:
            ip = entry['ip']
            ban_ip(ip, reason=alert['reason'])
            archive_incident(ip, entry, cfg['incident_dir'])
            notifier.notify(ip, alert)

if __name__ == '__main__':
    run()
```

> Full implementation files will be added to the `src/secwatch` package on request — parser should support Combined Log Format and Nginx default access format.

### 4.3 Ban helper scripts (secure, owned by root)

**/usr/local/bin/secwatch-ban.sh**

```bash
#!/bin/bash
IP="$1"
/sbin/iptables -I INPUT -s "$IP" -j DROP
# optionally log
logger -t secwatch "Banned $IP"
```

**/usr/local/bin/secwatch-unban.sh**

```bash
#!/bin/bash
IP="$1"
/sbin/iptables -D INPUT -s "$IP" -j DROP
logger -t secwatch "Unbanned $IP"
```

Make executable and owned by root:

```bash
sudo chown root:root /usr/local/bin/secwatch-ban.sh
sudo chmod 700 /usr/local/bin/secwatch-ban.sh
```

### 4.4 Systemd unit (systemd/secwatch.service)

```ini
[Unit]
Description=SecWatch daemon
After=network.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/bin/python3 /opt/secwatch/src/secwatch/main.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

### 4.5 Fail2Ban filter example (ci/fail2ban/apache-secwatch.conf)

```ini
[Definition]
failregex = ^<HOST> -.*"(GET|POST).*(phpinfo\.php|\.env|composer|server\.js|/admin/|/wp-login\.php).*".*
ignoreregex =
```

### 4.6 Tests (tests/test_detectors.py) — pytest style

```python
from secwatch.detectors import DetectorEngine

sample_cfg = [{"name":"suspicious","pattern":"(\\.env|phpinfo\\.php)","threshold":1}]

def test_detector_simple():
    d = DetectorEngine(sample_cfg)
    entry = {'ip':'1.2.3.4','request':'GET /engomo/phpinfo.php HTTP/1.1','status': '200'}
    alert = d.check(entry)
    assert alert and alert['name']=='suspicious'
```

---

## 5 — Deployment / Rollout plan to private GitHub

### Repo creation (on your GitHub account / org)

1. Create private repo `secwatch` (no README). Set branch protection rules for `main`.
2. Locally initialize:

```bash
git init
git remote add origin git@github.com:YOUR_ORG/secwatch.git
# add files, commit
git add .
git commit -m "Initial secwatch scaffold"
git push -u origin main
```

3. Protect secrets via GitHub Actions secrets: `SECWATCH_SLACK_WEBHOOK`, `SECWATCH_ALERT_EMAIL`.

### CI / GitHub Actions (ci/github-actions.yaml)

* Lint (flake8)
* Unit tests (pytest)
* Build package (optional Docker build)
* On tag: create release artifact (tar.gz)

Minimal action file available under `ci/` (will be added).

### Packaging & Distribution

* Option A: Debian package for internal apt repo (recommended for fleet rollout)
* Option B: Docker image for containerized deployment (if server env supports)

---

## 6 — Secrets & security considerations

* **Never store secrets** in repo. Use GitHub Secrets or external vault (HashiCorp Vault, AWS Secrets Manager).
* `secwatch.yaml` should be templated; deploy with configuration management (Ansible/Chef/Puppet). Add example `secwatch.yaml.example` to repo with placeholders.
* Agent should run with minimal privileges; only ban helper scripts need root. Use `sudoers` to limit allowed commands if running agent as non-root. Example sudoers line:

```
secwatch ALL=(ALL) NOPASSWD: /usr/local/bin/secwatch-ban.sh, /usr/local/bin/secwatch-unban.sh
```

* Lock down incident dir: `chown root:admin /var/security_incidents && chmod 750`

---

## 7 — Testing & QA

* Unit tests for parser + detectors (pytest)
* Integration test to simulate log lines and assert ban command executed (use monkeypatch for subprocess)
* End-to-end smoke test: run in container that tails a test log file, push simulated scan lines and confirm ban and incident file creation

---

## 8 — Maintenance & On-call Playbook (short)

* Alert receives via Slack/email. First responder checks `/var/security_incidents` and whois for IP.
* If source is internal, follow escalation procedure.
* If suspicious, snapshot VM, create forensic copy, escalate to security team.
* Weekly: review top 20 incidents, tune detectors to reduce false positives.

---

## 9 — Handover checklist for operations

* [ ] Private GitHub repo created & access granted
* [ ] CI secrets configured
* [ ] Systemd unit installed and enabled
* [ ] Ban helper scripts created and `sudoers` entry provided (if needed)
* [ ] AIDE configured & baseline created
* [ ] Slack webhook & alert email tested
* [ ] Incident archival storage and retention policy defined

---

## Next steps I can deliver now (pick one or multiple):

1. Full implementation of `src/secwatch` modules (parser, detectors, actions, notifier) with unit tests.
2. GitHub Actions CI workflow YAML.
3. Debian packaging scripts and Dockerfile.
4. A ready-to-run `secwatch` tarball (packaging) with systemd unit and helper scripts.
5. A PDF rollout / handover document for your boss (German or English).

