# Hardened DefectDojo app image (uwsgi, celery, initializer) for the test DefectDojo.
#
# Build context is THIS directory:
#   docker build --platform linux/amd64 -t repo-scan-defectdojo:dev docker/defectdojo
# amd64 only (upstream publishes no other platform). Building needs internet
# (Debian security updates + PyPI); the image needs nothing at runtime.
#
# Hardening (0 fixable HIGH/CRITICAL, see AGENTS.md §8):
#   * Debian packages upgraded to the latest security patches
#   * Keycloak add-on (keycloak/) and mozilla-django-oidc added for Keycloak sign-in (requirements-security.txt)
#   * pip removed at the end: its vendored libraries are the only findings left
# Upstream WORKDIR, ENTRYPOINT, CMD and entrypoint scripts are kept unchanged.
#
# The build fails in seconds if requirements-security.txt was reviewed for
# another DefectDojo version, and at the end on broken dependency constraints
# (pip check), on Django system-check errors, or if the added library would
# need a new migration.

ARG DEFECTDOJO_VERSION=3.6.201
FROM defectdojo/defectdojo-django:${DEFECTDOJO_VERSION}
ARG DEFECTDOJO_VERSION
USER root

# Version guard first, so a version bump without reviewing the pins fails in
# seconds: the pins were chosen for the version named on the reviewed-for line.
COPY requirements-security.txt /tmp/requirements-security.txt
RUN set -eu; \
    reviewed="$(sed -n 's/^# reviewed-for: *\([^ ]*\) *$/\1/p' /tmp/requirements-security.txt)"; \
    installed="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' /app/dojo/__init__.py)"; \
    if [ "$reviewed" != "$DEFECTDOJO_VERSION" ] || [ "$installed" != "$DEFECTDOJO_VERSION" ]; then \
        echo "requirements-security.txt was reviewed for ${reviewed:-<none>}, image is ${DEFECTDOJO_VERSION} (dojo.__version__ ${installed:-<none>}): review the pins"; \
        exit 1; \
    fi

# OS: patch everything.
RUN set -eux; export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get -y upgrade; \
    apt-get -y autoremove --purge; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*

# Python: the OIDC client, binary wheels only (the image has no compiler).
RUN set -eux; \
    pip install --no-cache-dir --no-deps --only-binary=:all: --disable-pip-version-check \
        -r /tmp/requirements-security.txt; \
    rm -rf /root/.cache /tmp/requirements-security.txt

# The Keycloak add-on (sign-in is off unless DD_KEYCLOAK_ENABLED=true). The
# checks below run with it disabled, but the app is installed, so
# makemigrations --check covers its migration.
COPY keycloak/dojo_keycloak /app/dojo_keycloak
COPY keycloak/local_settings.py /app/dojo/settings/local_settings.py

# Checks. The settings need a secret key, an AES key and a database URL to
# load; nothing here connects to the database. Values exist only for this RUN.
RUN set -eu; \
    pip check; \
    export PYTHONDONTWRITEBYTECODE=1 \
        DD_SECRET_KEY=build-time-check-only \
        DD_CREDENTIAL_AES_256_KEY=build-time-check-only-aes-key-00 \
        DD_DATABASE_URL=postgresql://check:check@127.0.0.1:5432/check; \
    python manage.py check; \
    python manage.py makemigrations --check --dry-run

# Remove pip (keep this the last RUN). Five findings of the stock image sit in
# libraries vendored inside pip, not in anything DefectDojo imports: msgpack
# (CVE-2026-114613, GHSA-6v7p-g79w-8964), setuptools (CVE-2025-47273) and
# urllib3 (CVE-2026-97687, CVE-2026-97689). Nothing needs pip at runtime. The
# unit-test overlay (tests/defectdojo/Dockerfile.unittests) restores it with
# ensurepip.
RUN pip uninstall -y pip \
    && if python -m pip --version >/dev/null 2>&1; then echo "pip is still installed"; exit 1; fi

USER 1001
