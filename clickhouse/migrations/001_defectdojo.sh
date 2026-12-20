#!/bin/bash
# Idempotent. Creates security.defectdojo_findings (and adds columns added later),
# the dd_sync user and the security.repo_scan_results view; renames a legacy
# repo_scan_results TABLE.
# Called by initdb/01_schema.sh on a fresh volume and by `make migrate`.
set -euo pipefail

CH_HOST="${CLICKHOUSE_HOST:-localhost}"
ch() {
  clickhouse client -n --host "$CH_HOST" --user "$CLICKHOUSE_USER" \
    --password "$CLICKHOUSE_PASSWORD" "$@"
}

ch --query "CREATE DATABASE IF NOT EXISTS security"

# Legacy table -> repo_scan_results_legacy (kept, never dropped). No-op when the
# name is already the view, or does not exist.
legacy_engine="$(ch --query "SELECT engine FROM system.tables WHERE database='security' AND name='repo_scan_results'")"
if [ -n "$legacy_engine" ] && [ "$legacy_engine" != "View" ]; then
  ch --query "RENAME TABLE security.repo_scan_results TO security.repo_scan_results_legacy"
fi

ch <<SQL
-- Source of truth: which product suite belongs to which division.
-- product_suite must equal the DefectDojo Product Type name exactly.
CREATE TABLE IF NOT EXISTS security.product_suites
(
    division       LowCardinality(String),
    product_suite  LowCardinality(String)
)
ENGINE = MergeTree
ORDER BY (division, product_suite);

-- Written only by the DefectDojo sync. The sort key is finding_id ONLY: with
-- division in the key, a moved Product would leave a stale row under the old
-- division. Correctness never depends on merges (see the view).
CREATE TABLE IF NOT EXISTS security.defectdojo_findings
(
    finding_id          UInt64,
    division            LowCardinality(String),
    product_suite       LowCardinality(String),
    product_id          UInt64,
    product             LowCardinality(String),
    repo                String,
    source              LowCardinality(String) DEFAULT '',
    defect_type         LowCardinality(String),
    title               String,
    severity            LowCardinality(String),
    status              LowCardinality(String),
    active              Bool,
    verified            Bool,
    false_p             Bool,
    is_mitigated        Bool,
    risk_accepted       Bool,
    out_of_scope        Bool,
    cwe                 UInt32,
    vulnerability_ids   Array(String),
    component_name      String,
    component_version   String,
    file_path           String,
    line                UInt32,
    found_at            DateTime('UTC'),
    created_at          DateTime('UTC'),
    last_status_update  Nullable(DateTime('UTC')),
    mitigated_at        Nullable(DateTime('UTC')),
    finding_url         String,
    synced_at           DateTime64(3, 'UTC'),
    is_deleted          UInt8
)
ENGINE = ReplacingMergeTree(synced_at, is_deleted)
ORDER BY finding_id;

-- Added after the first DefectDojo release: source system of the repo (from the
-- finding's scm:<name> tag). Existing rows read '' until the sync rewrites them
-- (the next full sync rewrites all). Must run before the view below uses it.
ALTER TABLE security.defectdojo_findings
    ADD COLUMN IF NOT EXISTS source LowCardinality(String) DEFAULT '' AFTER repo;

-- Latest version of each finding, tombstones dropped. GROUP BY + argMax, never
-- FINAL: an outer RLS filter on division can then only apply after grouping.
CREATE OR REPLACE VIEW security.repo_scan_results AS
SELECT
    finding_id,
    argMax(division, synced_at)           AS division,
    argMax(product_suite, synced_at)      AS product_suite,
    argMax(product_id, synced_at)         AS product_id,
    argMax(product, synced_at)            AS product,
    argMax(repo, synced_at)               AS repo,
    argMax(source, synced_at)             AS source,
    argMax(defect_type, synced_at)        AS defect_type,
    argMax(title, synced_at)              AS title,
    argMax(severity, synced_at)           AS severity,
    argMax(status, synced_at)             AS status,
    argMax(active, synced_at)             AS active,
    argMax(verified, synced_at)           AS verified,
    argMax(false_p, synced_at)            AS false_p,
    argMax(is_mitigated, synced_at)       AS is_mitigated,
    argMax(risk_accepted, synced_at)      AS risk_accepted,
    argMax(out_of_scope, synced_at)       AS out_of_scope,
    argMax(cwe, synced_at)                AS cwe,
    argMax(vulnerability_ids, synced_at)  AS vulnerability_ids,
    argMax(component_name, synced_at)     AS component_name,
    argMax(component_version, synced_at)  AS component_version,
    argMax(file_path, synced_at)          AS file_path,
    argMax(line, synced_at)               AS line,
    argMax(found_at, synced_at)           AS found_at,
    argMax(created_at, synced_at)         AS created_at,
    argMax(last_status_update, synced_at) AS last_status_update,
    argMax(mitigated_at, synced_at)       AS mitigated_at,
    argMax(finding_url, synced_at)        AS finding_url
FROM security.defectdojo_findings
GROUP BY finding_id
HAVING argMax(is_deleted, synced_at) = 0;

CREATE USER IF NOT EXISTS ${CLICKHOUSE_SYNC_USER}
  IDENTIFIED WITH sha256_password BY '${CLICKHOUSE_SYNC_PASSWORD}';
GRANT INSERT, SELECT ON security.defectdojo_findings TO ${CLICKHOUSE_SYNC_USER};
GRANT SELECT ON security.product_suites TO ${CLICKHOUSE_SYNC_USER};
SQL
