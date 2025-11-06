# SecWatch Installation Guide

This guide walks through installing SecWatch from source, Docker, or Debian packages, and covers optional components such as the Slack/web dashboard extras.

---

## 1. Prerequisites

| Component | Requirement |
|-----------|-------------|
| Operating System | Linux is recommended for production (systemd, iptables support). Development can occur on macOS/Windows with Python 3.11+. |
| Python | 3.11 or later with `pip`. |
| Build Tools (optional) | `git`, `make`-style shell, Debian toolchain (`dpkg-dev`, `debhelper`, `dh-python`) if building `.deb`. |
| Docker (optional) | Docker/Podman for image-based deployments. |

Ensure you have access to web server logs (e.g., `/var/log/apache2/access.log`) and permissions to manage firewall rules if you plan to enable automated bans.

---

## 2. Install From Source

### 2.1 Clone and Set Up Virtual Environment

```bash
git clone https://github.com/Lucifer66609/secwatch.git
cd secwatch
python -m venv .venv
source .venv/bin/activate  # On Windows use: .venv\Scripts\activate
```

### 2.2 Install Dependencies

- Core agent only:

  ```bash
  python -m pip install -e .
  ```

- Development + web dashboard tooling (recommended):

  ```bash
  python -m pip install -e .[dev,web]
  ```

The extras include:

- `dev`: `pytest`, `flake8` for testing/linting.
- `web`: `fastapi`, `uvicorn`, `httpx` for the dashboard/API.

### 2.3 Validate Installation

```bash
python -m pytest          # Run unit tests
python -m flake8 src tests  # Optional lint
```

### 2.4 Configure

Copy the sample configuration and tune it for your environment:

```bash
cp config/secwatch.yaml.example /etc/secwatch.yaml
cp config/detectors.yaml /etc/secwatch-detectors.yaml
sudo chown secwatch:secwatch /etc/secwatch*.yaml  # adjust user/group as needed
```

Key fields:

- `logfile`, `errorlog`: Point to your web server logs.
- `ban_command`, `unban_command`: Scripts for containment (see `tools/`).
- `alert`: Email/Slack/webhook targets.

### 2.5 Run the Agent

```bash
secwatch run --config /etc/secwatch.yaml
```

Run as a service using the provided systemd unit (see `docs/deploy.md` for full steps).

### 2.6 Launch the Dashboard (Optional)

```bash
secwatch dashboard --directory /var/security_incidents --host 0.0.0.0 --port 8000
```

Visit http://localhost:8000/ for the UI. Install with `[web]` extra beforehand.

---

## 3. Install Via Docker

### 3.1 Build or Pull the Image

To build locally (tags with version from `pyproject.toml`):

```bash
packaging/build_docker.sh                   # defaults to IMAGE_NAME=secwatch
# or specify registry/tag
IMAGE_NAME=registry.local/secwatch \
packaging/build_docker.sh 0.1.0
```

### 3.2 Run the Container

```bash
docker run -d \
  --name secwatch \
  -v /etc/secwatch.yaml:/etc/secwatch.yaml:ro \
  -v /var/security_incidents:/var/security_incidents \
  -v /var/log/apache2:/var/log/apache2:ro \
  secwatch:0.1.0
```

Adjust log mounts for your server. `secwatch dashboard` is available inside the container (expose port 8000 if needed).

---

## 4. Install Via Debian Package

### 4.1 Build Package

Requires Debian tooling:

```bash
sudo apt install devscripts debhelper dh-python pybuild-plugin-pyproject
packaging/build_deb.sh
```

Artifacts appear in the project parent directory (e.g., `../secwatch_0.1.0-1_all.deb`).

### 4.2 Install Package

```bash
sudo dpkg -i ../secwatch_0.1.0-1_all.deb
```

This step:

- Creates the `secwatch` system user.
- Installs configs under `/usr/share/secwatch/config/`.
- Installs tools + systemd unit.
- Ensures `/var/security_incidents` exists.

### 4.3 Enable Service

```bash
sudo systemctl enable --now secwatch
sudo systemctl status secwatch
```

Modify `/etc/secwatch.yaml` after installation and restart the service.

---

## 5. Post-Installation Checklist

1. **Configuration**  
   - Update log file paths, alert recipients, and ban scripts in `/etc/secwatch.yaml`.  
   - Populate Slack webhook/ack/escalate URLs if using Slack.

2. **Security Hardening**  
   - Limit permissions on `/var/security_incidents` (`chmod 750`).  
   - Restrict sudoers entry for ban/unban scripts.

3. **Testing**  
   - Replay sample malicious requests (e.g., curl) and verify incidents are generated.  
   - Use `secwatch incidents list` and the dashboard to confirm visibility.

4. **Automation**  
   - Integrate with your configuration management or CI/CD pipeline.  
   - Consider setting up the release workflow to build/publish Docker & Debian artifacts on tags.

For deeper operational guidance (incident response, on-call procedures), see `docs/incident_playbook.md` and `docs/deploy.md`.
