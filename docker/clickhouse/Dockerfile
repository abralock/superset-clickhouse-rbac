# ClickHouse 25.8 LTS with current Ubuntu security patches applied.
# (24.8 runs on Ubuntu 20.04, which is end-of-life and flagged by scanners.)
ARG CLICKHOUSE_VERSION=25.8
FROM clickhouse/clickhouse-server:${CLICKHOUSE_VERSION}
RUN set -eux; export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get -y upgrade; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*

# Run as the unprivileged service user (no root at runtime). The entrypoint
# writes users/config into these dirs when creating CLICKHOUSE_USER.
RUN mkdir -p /etc/clickhouse-server/users.d /etc/clickhouse-server/config.d \
             /var/lib/clickhouse /var/log/clickhouse-server \
 && chown -R clickhouse:clickhouse /etc/clickhouse-server /var/lib/clickhouse /var/log/clickhouse-server \
 && chmod -R u+w /etc/clickhouse-server
USER clickhouse
