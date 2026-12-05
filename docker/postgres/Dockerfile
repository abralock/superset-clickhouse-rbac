# Postgres for Superset's metadata DB, with current Alpine security patches.
ARG POSTGRES_VERSION=17-alpine
FROM postgres:${POSTGRES_VERSION}
# The upstream entrypoint drops root via `gosu`, a Go binary built with an old
# Go toolchain (many Go stdlib CVEs). Replace it with Alpine's `su-exec`, a tiny
# C program with the same `<user> <command...>` interface, and delete gosu so
# layer-based scanners no longer see it.
RUN set -eux; \
    apk upgrade --no-cache; \
    apk add --no-cache su-exec; \
    grep -q 'exec gosu ' /usr/local/bin/docker-entrypoint.sh; \
    sed -i 's/exec gosu /exec su-exec /' /usr/local/bin/docker-entrypoint.sh; \
    ! grep -q 'gosu' /usr/local/bin/docker-entrypoint.sh; \
    rm -f /usr/local/bin/gosu

# Run as the unprivileged service user (no root at runtime).
USER postgres
