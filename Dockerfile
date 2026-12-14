FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off \
    XDG_CACHE_HOME=/cache \
    TRIVY_CACHE_DIR=/cache/trivy

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY scripts/install-tools.py /tmp/install-tools.py
RUN python /tmp/install-tools.py --dest /usr/local/bin --cache /tmp/tools-cache \
    && rm -rf /tmp/tools-cache /tmp/install-tools.py

RUN pip install --no-cache-dir semgrep==1.189.0

WORKDIR /opt/gatewright
COPY pyproject.toml ./
COPY config ./config
COPY src ./src
RUN pip install --no-cache-dir --no-deps .

RUN useradd --create-home --shell /usr/sbin/nologin gatewright \
    && mkdir -p /cache /work /out \
    && chown -R gatewright:gatewright /cache /work /out

USER gatewright
WORKDIR /work

ENTRYPOINT ["gatewright"]
CMD ["--help"]
