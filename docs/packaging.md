# Packaging SecWatch

## Docker Image

Build a container image using the helper script (requires Docker):

```bash
packaging/build_docker.sh                # tags image as secwatch:<version>
# or specify a custom tag/name
IMAGE_NAME=myregistry/secwatch packaging/build_docker.sh 0.1.0

# Run the container (mount config/incidents for persistence)
docker run --rm \
  -v /etc/secwatch.yaml:/etc/secwatch.yaml:ro \
  -v /var/security_incidents:/var/security_incidents \
  secwatch:0.1.0
```

Key files:

- `packaging/Dockerfile` – production-ready image definition (non-root, includes sample config).
- `.dockerignore` – keeps build context lean.
- Dashboard dependencies are bundled via the `web` extra, enabling `secwatch dashboard` inside the container.

## Debian Package

Requirements: `dpkg-dev`, `debhelper`, `dh-python`, `pybuild-plugin-pyproject`.

```bash
sudo apt install devscripts debhelper dh-python pybuild-plugin-pyproject
packaging/build_deb.sh
```

Artifacts land in the parent directory (e.g., `../secwatch_0.1.0-1_all.deb`).

What the package does:

- Installs the Python package via `pybuild`.
- Drops example configs under `/usr/share/secwatch/config/`.
- Installs tools + systemd unit, creates the `secwatch` system user, and sets up `/var/security_incidents`.
- Pulls in FastAPI/Uvicorn dependencies so the dashboard is available out-of-the-box.

Deploy with:

```bash
sudo dpkg -i ../secwatch_0.1.0-1_all.deb
sudo systemctl start secwatch
```

## Release Checklist

1. Update `pyproject.toml` version and changelog.
2. Run tests: `python -m pytest`, `flake8`.
3. Build Docker image & push to registry.
4. Build Debian package; sign and upload to your repo or artifact store.
5. Tag the release in Git and update documentation as needed.
