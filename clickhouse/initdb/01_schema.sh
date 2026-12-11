#!/bin/bash
# Runs once on first start of the ClickHouse container.
# Tables, view and the dd_sync user come from the shared migration (also run
# later by `make migrate`); this file only adds the Superset read-only user.
set -euo pipefail

/opt/repo-scan/migrations/001_defectdojo.sh

clickhouse client -n --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" <<SQL
-- Read-only account used by Superset. readonly=2 blocks writes but still
-- lets the driver set per-query settings.
CREATE USER IF NOT EXISTS ${CLICKHOUSE_SUPERSET_USER}
  IDENTIFIED WITH sha256_password BY '${CLICKHOUSE_SUPERSET_PASSWORD}'
  SETTINGS readonly = 2;
GRANT SELECT ON security.* TO ${CLICKHOUSE_SUPERSET_USER};
SQL
