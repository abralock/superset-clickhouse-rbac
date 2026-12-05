# Superset 4.1.1 + ClickHouse driver, built so the final image needs no
# internet access at runtime (ship it into the air-gapped network with
# `docker save` / `docker load`, or mirror it from ghcr.io).

ARG SUPERSET_VERSION=4.1.1

# --- Stage 1: download wheels (this is the only stage that touches PyPI) ---
FROM apache/superset:${SUPERSET_VERSION} AS wheels
USER root
# Superset 4.1.1 declares clickhouse-connect>=0.5.14,<1.0 as its ClickHouse extra.
# The upstream image ships without a Postgres driver, which the metadata DB needs.
ARG CLICKHOUSE_CONNECT_SPEC="clickhouse-connect>=0.5.14,<1.0"
ARG PSYCOPG2_SPEC="psycopg2-binary==2.9.10"
RUN pip download --no-cache-dir -d /wheels "${CLICKHOUSE_CONNECT_SPEC}" "${PSYCOPG2_SPEC}"

# --- Stage 2: install offline from the downloaded wheels ---------------------
FROM apache/superset:${SUPERSET_VERSION}
USER root
COPY --from=wheels /wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index --find-links /tmp/wheels clickhouse-connect psycopg2-binary \
    && rm -rf /tmp/wheels

COPY superset_config.py /app/pythonpath/superset_config.py
COPY bootstrap.sh /app/docker/bootstrap.sh
RUN chmod +x /app/docker/bootstrap.sh

ENV SUPERSET_CONFIG_PATH=/app/pythonpath/superset_config.py
USER superset
