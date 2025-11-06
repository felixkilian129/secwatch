FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECWATCH_CONFIG=/etc/secwatch.yaml

WORKDIR /opt/secwatch

RUN addgroup --system secwatch && \
    adduser --system --ingroup secwatch --home /opt/secwatch secwatch && \
    mkdir -p /var/security_incidents && \
    chown secwatch:secwatch /var/security_incidents

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir ".[web]"

COPY config ./config
RUN cp config/secwatch.yaml.example /etc/secwatch.yaml && \
    chown secwatch:secwatch /etc/secwatch.yaml

USER secwatch

ENTRYPOINT ["secwatch"]
CMD ["run", "--config", "/etc/secwatch.yaml"]
