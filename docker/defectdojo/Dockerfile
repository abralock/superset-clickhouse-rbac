# Hardened DefectDojo app image (uwsgi, celery, initializer) for the test DefectDojo.
#
# Build context is THIS directory:
#   docker build --platform linux/amd64 -t repo-scan-defectdojo:dev docker/defectdojo
# amd64 only (upstream publishes no other platform). Building needs internet
# (Debian security updates + PyPI); the image needs nothing at runtime.
#
# Hardening (0 fixable HIGH/CRITICAL, see AGENTS.md §8):
#   * Debian packages upgraded to the latest security patches
#   * vulnerable Python packages upgraded to exact pins (requirements-security.txt)
#   * one library patch forced by the Django 5.2 upgrade (django-tagulous, below)
# Upstream WORKDIR, ENTRYPOINT, CMD and entrypoint scripts are kept unchanged.
#
# The build fails in seconds if requirements-security.txt was reviewed for
# another DefectDojo version, and at the end on broken dependency constraints
# (pip check), on Django system-check errors, or if the upgraded libraries
# would need a new migration.

ARG DEFECTDOJO_VERSION=2.40.3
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

# Python: security upgrades, binary wheels only (the image has no compiler).
# /tmp/wheels is left over from the upstream build (128 wheels, including the
# vulnerable Django 5.1.2, urllib3 1.26.18, cryptography 43.0.3 ...). Nothing
# uses it at runtime; it is removed so the old vulnerable code is not shipped.
RUN set -eux; \
    pip install --no-cache-dir --no-deps --only-binary=:all: --disable-pip-version-check \
        -r /tmp/requirements-security.txt; \
    rm -rf /root/.cache /tmp/wheels /tmp/requirements-security.txt

# Patch forced by Django 5.2: django-tagulous 2.1.0 (DefectDojo's pin) wraps
# django.core.serializers.python._get_model, which Django 5.2 replaced with
# Deserializer._get_model_from_node. Unpatched, every `loaddata` fails with
# AttributeError, including the one in migration dojo.0106_role_model, so a
# fresh database cannot be migrated. Same fix as tagulous 2.2.0 and as the
# tagulous fork DefectDojo 2.54 pins for its own move to Django 5.2. Each
# replaced line is asserted, so another tagulous version fails the build here.
RUN python - <<'EOF'
import tagulous
from pathlib import Path
f = Path(tagulous.__file__).parent / "serializers" / "base.py"
src = f.read_text()
for old, new in [
    ("    old_get_model = serializer._get_model\n",
     "    old_get_model = serializer.Deserializer._get_model_from_node  # Django 5.2\n"),
    ("    serializer._get_model = _get_model\n",
     "    serializer.Deserializer._get_model_from_node = staticmethod(_get_model)  # Django 5.2\n"),
]:
    assert src.count(old) == 1, f"unexpected tagulous serializer layout in {f}; review the Django 5.2 patch"
    src = src.replace(old, new)
f.write_text(src)
print("patched", f)
EOF

# Checks. The serializer line loads the tagulous serializers patched above, as
# `loaddata` does. The settings need a secret key, an AES key and a database
# URL to load; nothing here connects to the database. Values exist only for
# this RUN.
RUN set -eu; \
    pip check; \
    export PYTHONDONTWRITEBYTECODE=1 \
        DD_SECRET_KEY=build-time-check-only \
        DD_CREDENTIAL_AES_256_KEY=build-time-check-only-aes-key-00 \
        DD_DATABASE_URL=postgresql://check:check@127.0.0.1:5432/check; \
    python manage.py check; \
    python manage.py shell -c 'from django.core import serializers; serializers.get_public_serializer_formats(); from django.core.serializers import python; python.Deserializer._get_model_from_node("dojo.role")'; \
    python manage.py makemigrations --check --dry-run

USER 1001
