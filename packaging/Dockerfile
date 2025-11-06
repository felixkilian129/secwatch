FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECWATCH_CONFIG=/etc/secwatch.yaml

WORKDIR /opt/secwatch

COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config

RUN pip install --upgrade pip && \
    pip install -e . && \
    adduser --system --home /opt/secwatch --no-create-home secwatch && \
    mkdir -p /var/security_incidents && \
    chown secwatch:secwatch /var/security_incidents

USER secwatch

CMD ["python", "-m", "secwatch.main", "--config", "/etc/secwatch.yaml"]
