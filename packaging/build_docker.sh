#!/usr/bin/env bash
# Build SecWatch Docker image with optional tag argument.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

DEFAULT_TAG="$(python - <<'PY'
import tomllib
from pathlib import Path
data = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
print(data["project"]["version"])
PY
)"

IMAGE_NAME=${IMAGE_NAME:-secwatch}
IMAGE_TAG=${1:-${DEFAULT_TAG}}

echo "Building ${IMAGE_NAME}:${IMAGE_TAG}"
docker build \
  -f packaging/Dockerfile \
  -t "${IMAGE_NAME}:${IMAGE_TAG}" \
  .

echo "Built image ${IMAGE_NAME}:${IMAGE_TAG}"
