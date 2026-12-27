# syntax=docker/dockerfile:1
# UCP-TRUST server image. Build from the repository root:
#   docker build -f deploy/Dockerfile -t ucp-trust:dev .
#   docker build -f deploy/Dockerfile --build-arg INSTALL_SOFTHSM=true -t ucp-trust:dev-hsm .   (development HSM)
ARG PYTHON=python:3.13-slim-trixie

FROM ${PYTHON} AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
COPY deploy/requirements-runtime.txt /tmp/requirements.txt
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt

FROM ${PYTHON}
ARG INSTALL_SOFTHSM=false
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/venv/bin:$PATH UCP_DATA_DIR=/data
RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-client $(if [ "$INSTALL_SOFTHSM" = "true" ]; then echo softhsm2; fi) \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin ucp \
 && mkdir -p /data /var/lib/ucp-hsm/tokens \
 && chown ucp:ucp /data /var/lib/ucp-hsm/tokens
COPY --from=build /venv /venv
WORKDIR /app
COPY contracts ./contracts
COPY kernel ./kernel
COPY adapters ./adapters
COPY policy ./policy
COPY modules/ucp ./modules/ucp
COPY modules/serve.py modules/backup.py ./modules/
COPY --chmod=755 deploy/docker-entrypoint.sh /usr/local/bin/ucp-entrypoint
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/v1/health', timeout=2)" || exit 1
ENTRYPOINT ["/usr/local/bin/ucp-entrypoint"]
CMD ["--profile", "sqlite", "--data", "/data", "--host", "0.0.0.0", "--port", "8080"]
