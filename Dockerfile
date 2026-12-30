# syntax=docker/dockerfile:1
# OpsDeck runs as an unprivileged user with a read-only root filesystem.
FROM python:3.12-slim-bookworm

ARG UID=1000
ARG GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/home/opsdeck \
    OPSDECK_HOST=0.0.0.0 \
    OPSDECK_PORT=8787

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      openssh-client \
      tini \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid "${GID}" opsdeck \
 && useradd --uid "${UID}" --gid "${GID}" --create-home --shell /usr/sbin/nologin opsdeck

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY generate_config.py ./
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh \
 && mkdir -p /app/inventory /home/opsdeck/.ssh \
 && chmod 700 /home/opsdeck/.ssh \
 && chown -R opsdeck:opsdeck /app /home/opsdeck/.ssh

USER opsdeck
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/auth/status', timeout=3)"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["python3", "app/server.py"]
