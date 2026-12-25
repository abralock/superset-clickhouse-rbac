# Hardened Superset + ClickHouse image for an air-gapped network.
#
# Build context is the REPO ROOT:  docker build -f docker/superset/Dockerfile .
# Building needs internet (Debian security updates + PyPI). The resulting
# image needs nothing at runtime: ship it with `docker save`/`docker load`
# or mirror it from ghcr.io.
#
# Hardening (keeps corporate image scanners green, see AGENTS.md §Security):
#   * Debian packages upgraded to the latest security patches
#   * build-only packages removed (kernel/libc/libpq/libssl headers, compilers, curl)
#   * vulnerable Python packages upgraded (requirements-security.txt)
#   * pip/uv/wheel tooling not needed at runtime upgraded or removed
#
# The image also carries the RBAC scripts and all docs (/app/docs/AGENTS.md).

ARG SUPERSET_VERSION=6.1.0

# --- Stage 1: download wheels (the only stage that touches PyPI) -------------
FROM apache/superset:${SUPERSET_VERSION} AS wheels
USER root
COPY docker/superset/requirements-security.txt /tmp/requirements-security.txt
RUN /usr/local/bin/pip download --no-cache-dir --only-binary=:all: \
        --python-version 3.10 -d /wheels -r /tmp/requirements-security.txt \
    && /usr/local/bin/pip download --no-cache-dir --only-binary=:all: \
        -d /wheels-system "uv>=0.13.4" "setuptools>=84.2.1"

# --- Stage 2: runtime image ---------------------------------------------------
FROM apache/superset:${SUPERSET_VERSION}
USER root

# OS: patch everything, then drop packages that are only needed to compile.
RUN set -eux; export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get -y upgrade; \
    # Compilers/headers, curl, and system Kerberos/LDAP/NIS libs: nothing at
    # runtime links them (psycopg2-binary bundles its own libpq/krb5).
    for p in linux-libc-dev libc6-dev libpq-dev libpq5 libssl-dev libecpg-dev libecpg-compat3 \
             libecpg6 libpgtypes3 build-essential gcc gcc-12 cpp cpp-12 libgcc-12-dev \
             curl libcurl4 libldap-dev libldap2-dev libldap-2.5-0 \
             libgssapi-krb5-2 libkrb5-3 libk5crypto3 libkrb5support0 \
             libsasl2-modules-gssapi-mit libnsl2 libtirpc3; do \
        if dpkg -s "$p" >/dev/null 2>&1; then echo "$p"; fi; \
    done | xargs -r apt-get -y purge; \
    apt-get -y autoremove --purge; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*

# Python: drivers + security upgrades into Superset's venv, offline from stage 1.
COPY --from=wheels /wheels /tmp/wheels
COPY --from=wheels /wheels-system /tmp/wheels-system
COPY docker/superset/requirements-security.txt /tmp/requirements-security.txt
RUN set -eux; \
    uv pip install --python /app/.venv/bin/python --no-index --find-links /tmp/wheels \
        -r /tmp/requirements-security.txt; \
    uv pip uninstall --python /app/.venv/bin/python wheel dnspython pillow; \
    /usr/local/bin/pip install --no-cache-dir --no-index --find-links /tmp/wheels-system \
        --upgrade uv setuptools; \
    /usr/local/bin/pip uninstall -y wheel || true; \
    rm -rf /tmp/wheels /tmp/wheels-system /tmp/requirements-security.txt /root/.cache

# pillow is removed (see requirements-security.txt). Superset already guards its
# PIL imports in utils/screenshots.py and utils/pdf.py; apply the same guard to
# the one unguarded import so the app boots without it. Fails the build if the
# upstream line changes, so a version bump can't silently skip this.
RUN /app/.venv/bin/python - <<'EOF'
from pathlib import Path
f = Path("/app/superset/utils/screenshot_utils.py")
src = f.read_text()
old = "from PIL import Image\n"
assert src.count(old) == 1, f"unexpected PIL import layout in {f}; review the pillow patch"
f.write_text(src.replace(old, "try:\n    from PIL import Image\nexcept ModuleNotFoundError:  # pillow removed for CVE hygiene\n    Image = None  # type: ignore[assignment]\n"))
print("patched", f)
EOF

COPY docker/superset/superset_config.py /app/pythonpath/superset_config.py
COPY docker/superset/bootstrap.sh /app/docker/bootstrap.sh
COPY superset/ /app/rbac/
# Everything needed to understand / redeploy the project, readable offline.
COPY AGENTS.md README.md docker-compose.yml .env.example Makefile /app/docs/
COPY clickhouse/ /app/docs/clickhouse/
COPY docker/superset/ /app/docs/docker/superset/
COPY superset/ /app/docs/superset/
COPY docs/ /app/docs/docs/
COPY airflow/ /app/docs/airflow/
COPY defectdojo/ /app/docs/defectdojo/
COPY keycloak/ /app/docs/keycloak/
COPY docker-compose.defectdojo.yml docker-compose.keycloak.yml docker-compose.airflow.yml /app/docs/
RUN chmod +x /app/docker/bootstrap.sh /app/docs/clickhouse/initdb/01_schema.sh

HEALTHCHECK --interval=15s --timeout=5s --retries=20 \
  CMD ["/app/.venv/bin/python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8088/health', timeout=4).status == 200 else 1)"]

LABEL org.opencontainers.image.documentation="/app/docs/AGENTS.md"
ENV SUPERSET_CONFIG_PATH=/app/pythonpath/superset_config.py
USER superset
