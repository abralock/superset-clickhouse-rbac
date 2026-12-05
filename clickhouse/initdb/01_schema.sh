#!/bin/bash
# Runs once on first start of the ClickHouse container.
set -euo pipefail

clickhouse client -n --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" <<SQL
CREATE DATABASE IF NOT EXISTS security;

-- One row per finding produced by a repository scan.
-- division / product_suite are denormalised onto every row so Superset RLS
-- can filter on them directly, and they lead the sort key so the RLS
-- predicate also prunes data.
CREATE TABLE IF NOT EXISTS security.repo_scan_results
(
    scanned_at     DateTime,
    division       LowCardinality(String),
    product_suite  LowCardinality(String),
    repo           String,
    scanner        LowCardinality(String),
    severity       LowCardinality(String),
    rule_id        String,
    file_path      String,
    status         LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(scanned_at)
ORDER BY (division, product_suite, repo, scanned_at);

-- Source of truth for which product suite belongs to which division.
CREATE TABLE IF NOT EXISTS security.product_suites
(
    division       LowCardinality(String),
    product_suite  LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY (division, product_suite);

-- Read-only account used by Superset. readonly=2 blocks writes but still
-- lets the driver set per-query settings.
CREATE USER IF NOT EXISTS ${CLICKHOUSE_SUPERSET_USER}
  IDENTIFIED WITH sha256_password BY '${CLICKHOUSE_SUPERSET_PASSWORD}'
  SETTINGS readonly = 2;
GRANT SELECT ON security.* TO ${CLICKHOUSE_SUPERSET_USER};
SQL
