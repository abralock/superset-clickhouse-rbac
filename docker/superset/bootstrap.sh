#!/usr/bin/env bash
# One-shot initialisation: migrate the metadata DB, create the admin user,
# sync built-in roles/permissions. Safe to run repeatedly.
set -euo pipefail

superset db upgrade

superset fab create-admin \
  --username "${SUPERSET_ADMIN_USER:-admin}" \
  --firstname Superset --lastname Admin \
  --email "${SUPERSET_ADMIN_EMAIL:-admin@example.local}" \
  --password "${SUPERSET_ADMIN_PASSWORD:?SUPERSET_ADMIN_PASSWORD is required}" || true

superset init
echo "bootstrap complete"
