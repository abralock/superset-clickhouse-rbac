#!/usr/bin/env bash
# Run the Keycloak add-on tests inside a DefectDojo image.
#
#   tests/defectdojo/run_keycloak_tests.sh IMAGE [TEST_LABEL ...]
#
# Starts a throwaway network and repo-scan-postgres ($PG_IMAGE overrides), mounts
# tests/defectdojo/keycloak read-only at /app/keycloak_tests and runs
# `manage.py test keycloak_tests` with the add-on enabled. Exits with the test
# result. KEYCLOAK_SRC_DIR=<path to docker/defectdojo/keycloak> mounts the add-on
# and its local_settings.py over the image's copies (faster than rebuilding).
set -euo pipefail
if [ "$#" -lt 1 ]; then
    echo "usage: $0 IMAGE [TEST_LABEL ...]" >&2
    exit 2
fi
image=$1
shift
labels="${*:-keycloak_tests}"
here="$(cd "$(dirname "$0")" && pwd)"
pg_image="${PG_IMAGE:-${IMAGE_REGISTRY:-ghcr.io/abralock}/repo-scan-postgres:${IMAGE_TAG:-latest}}"
name="ddkc-$$-$RANDOM"
net="$name-net"
db="$name-db"
cleanup() {
    docker rm -fv "$name-app" "$db" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

extra=()
if [ -n "${KEYCLOAK_SRC_DIR:-}" ]; then
    extra=(-v "$KEYCLOAK_SRC_DIR/dojo_keycloak:/app/dojo_keycloak:ro"
           -v "$KEYCLOAK_SRC_DIR/local_settings.py:/app/dojo/settings/local_settings.py:ro")
fi

docker network create "$net" >/dev/null
docker run -d --name "$db" --network "$net" \
    -e POSTGRES_DB=defectdojo -e POSTGRES_USER=defectdojo -e POSTGRES_PASSWORD=defectdojo \
    "$pg_image" >/dev/null

# /app is read-only for uid 1001: no bytecode, tests mounted read-only. The
# test runner creates its own test database (the postgres user is a superuser).
docker run --rm --name "$name-app" --network "$net" --entrypoint bash \
    -v "$here/keycloak:/app/keycloak_tests:ro" ${extra[@]+"${extra[@]}"} \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e DD_DATABASE_URL="postgresql://defectdojo:defectdojo@$db:5432/defectdojo" \
    -e DD_SECRET_KEY=unit-tests-only-not-a-secret \
    -e DD_CREDENTIAL_AES_256_KEY=unit-tests-only-aes-key-00000000 \
    -e DD_CELERY_BROKER_URL= -e DD_CELERY_BROKER_SCHEME=memory -e DD_CELERY_BROKER_PATH= \
    -e DD_CACHE_URL= \
    -e DD_KEYCLOAK_ENABLED=true \
    -e DD_KEYCLOAK_ISSUER=https://kc.example/realms/corp \
    -e DD_KEYCLOAK_CLIENT_ID=defectdojo \
    -e DD_KEYCLOAK_CLIENT_SECRET=test-secret \
    -e DD_KEYCLOAK_GROUP_MAP=/app/keycloak_tests/sample_group_map.yml \
    "$image" -c "/wait-for-it.sh $db:5432 -t 120 --strict && cd /app && python manage.py test $labels -v 2 --no-input"
