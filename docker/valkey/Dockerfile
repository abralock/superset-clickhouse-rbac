# Valkey (BSD-licensed, Redis-compatible) for Superset's cache, with current
# Alpine security patches. Replaces Redis, whose 7.4+/8 licences (RSAL/SSPL/AGPL)
# are commonly blocked by corporate licence scanners.
ARG VALKEY_VERSION=8-alpine
FROM valkey/valkey:${VALKEY_VERSION}
RUN apk upgrade --no-cache

# Run as the unprivileged service user (no root at runtime).
USER valkey
