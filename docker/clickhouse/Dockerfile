# ClickHouse 25.8 LTS with current Ubuntu security patches applied.
# (24.8 runs on Ubuntu 20.04, which is end-of-life and flagged by scanners.)
ARG CLICKHOUSE_VERSION=25.8
FROM clickhouse/clickhouse-server:${CLICKHOUSE_VERSION}
ARG CLICKHOUSE_VERSION
# The base image ships ClickHouse's own apt repo, so a plain `apt-get upgrade`
# would silently replace the LTS server with the newest release. Hold every
# installed clickhouse-* package first, then fail the build unless the server
# still reports the pinned version.
RUN set -eux; export DEBIAN_FRONTEND=noninteractive; \
    ch_pkgs="$(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'clickhouse*' | awk '$1 == "ii" {print $2}')"; \
    test -n "$ch_pkgs"; \
    apt-mark hold $ch_pkgs; \
    apt-get update; \
    apt-get -y upgrade; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*; \
    v="$(clickhouse local --query 'SELECT version()')"; \
    echo "clickhouse version: $v"; \
    case "$v" in "${CLICKHOUSE_VERSION}."*) ;; *) echo "expected ClickHouse ${CLICKHOUSE_VERSION}.x, got $v" >&2; exit 1;; esac

# Run as the unprivileged service user (no root at runtime). The entrypoint
# writes users/config into these dirs when creating CLICKHOUSE_USER.
RUN mkdir -p /etc/clickhouse-server/users.d /etc/clickhouse-server/config.d \
             /var/lib/clickhouse /var/log/clickhouse-server \
 && chown -R clickhouse:clickhouse /etc/clickhouse-server /var/lib/clickhouse /var/log/clickhouse-server \
 && chmod -R u+w /etc/clickhouse-server
USER clickhouse
