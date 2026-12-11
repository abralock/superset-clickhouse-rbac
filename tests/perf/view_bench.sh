#!/bin/bash
# Cost of the security.repo_scan_results view (GROUP BY finding_id + argMax), spec 6.2.
# NOT run in CI. Needs the stack up; run from the repo root:
#
#   tests/perf/view_bench.sh                 # 1M and 5M findings
#   tests/perf/view_bench.sh 200000          # any sizes
#   RUNS=7 tests/perf/view_bench.sh          # more runs per query (default 3)
#
# Works only in a scratch database `perf` (created, then dropped) as the ClickHouse
# admin from .env; never touches `security`. The table + view DDL is copied from the
# live security objects, so the benchmark follows any schema change.
# Data per size N: N findings, ~10% with an extra superseded (older) version, ~2% whose
# latest version is a tombstone. Merges are stopped, so every version stays on disk
# (worst case: the view, not a background merge, removes the superseded rows).
set -euo pipefail

cd "$(dirname "$0")/../.."
set -a; . ./.env; set +a
if [ $# -gt 0 ]; then SIZES=("$@"); else SIZES=(1000000 5000000); fi
RUNS=${RUNS:-3}
# Extra client settings for the timed queries, e.g.
#   BENCH_ARGS="--max_bytes_ratio_before_external_group_by 0" tests/perf/view_bench.sh
read -r -a BENCH_ARGS <<< "${BENCH_ARGS:-}"

ch() {
  docker compose exec -T clickhouse clickhouse client --user "$CLICKHOUSE_USER" \
    --password "$CLICKHOUSE_PASSWORD" "$@"
}
cleanup() { ch -q "DROP DATABASE IF EXISTS perf SYNC" || true; }
trap cleanup EXIT

Q_AGG="SELECT division, product_suite, count() FROM perf.repo_scan_results
       WHERE division = 'payments' GROUP BY ALL"
Q_RAW="SELECT finding_link, severity, title, product_suite, product, repo, defect_type, found_at
       FROM (SELECT *, concat('<a href=\"', finding_url, '\" target=\"_blank\">#',
                              toString(finding_id), '</a>') AS finding_link
             FROM perf.repo_scan_results)
       WHERE division = 'payments' AND status = 'open' ORDER BY finding_id LIMIT 1000"

# One version of findings 1..N (columns in table order: INSERT SELECT is positional).
row_select() {  # $1 = synced_at expression, $2 = is_deleted expression, $3 = WHERE
  cat <<SQL
SELECT
  number + 1 AS finding_id,
  ['payments','retail','enterprise','platform','data'][(number % 5) + 1] AS division,
  [['gateway','billing','fraud'],['storefront','loyalty'],['erp','hr-portal'],
   ['ci-cd','observability','identity'],['warehouse','ml-platform']][(number % 5) + 1]
    [(intDiv(number, 5) % 2) + 1] AS product_suite,
  number % 500 AS product_id,
  concat('product-', toString(number % 500)) AS product,
  concat('repo-', toString(number % 4000)) AS repo,
  ['Trivy Scan','Semgrep JSON Report','Gitleaks Scan','Checkov Scan','Dependency Check Scan']
    [(number % 7 % 5) + 1] AS defect_type,
  concat('CVE-2025-', toString(cityHash64(number) % 50000), ': openssl 3.0.', toString(number % 9)) AS title,
  ['critical','high','medium','low','info'][(cityHash64(number, 1) % 5) + 1] AS severity,
  ['open','open','open','mitigated','false_positive','risk_accepted'][(cityHash64(number, 2) % 6) + 1] AS status,
  status = 'open' AS active, 1 AS verified, status = 'false_positive' AS false_p,
  status = 'mitigated' AS is_mitigated, status = 'risk_accepted' AS risk_accepted,
  0 AS out_of_scope, 79 AS cwe, [concat('CVE-2025-', toString(number % 50000))] AS vulnerability_ids,
  'openssl' AS component_name, '3.0.1' AS component_version, 'package-lock.json' AS file_path,
  number % 900 AS line,
  toDateTime('2026-06-01 00:00:00', 'UTC') + toIntervalDay(number % 180) AS found_at,
  found_at AS created_at, found_at + toIntervalHour(1) AS last_status_update,
  NULL AS mitigated_at,
  concat('https://defectdojo.example/finding/', toString(number + 1)) AS finding_url,
  $1 AS synced_at, $2 AS is_deleted
FROM numbers({N:UInt64}) WHERE $3
SQL
}

median() { sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }

bench() {  # $1 = label, $2 = query; prints the median of $RUNS runs and peak memory
  local times=() t tag="view_bench-$N-$1" errors=0 since
  since=$(date +%s)
  for _ in $(seq "$RUNS"); do
    t=$( { ch --time --format Null --use_query_cache 0 --log_comment "$tag" \
           ${BENCH_ARGS[@]+"${BENCH_ARGS[@]}"} -q "$2" >/dev/null; } 2>&1 | tail -1) || true
    if [[ "$t" =~ ^[0-9.]+$ ]]; then times+=("$t"); else errors=$((errors + 1)); fi
  done
  mem=$(ch -q "SYSTEM FLUSH LOGS"; ch --param_t="$tag" --param_s="$since" -q "
        SELECT formatReadableSize(max(memory_usage)) FROM system.query_log
        WHERE type = 'QueryFinish' AND log_comment = {t:String} AND event_time >= {s:UInt32}")
  printf '  %-30s median %ss  (runs: %s)  peak memory %s%s\n' "$1" \
    "$(printf '%s\n' "${times[@]+"${times[@]}"}" | median)" "${times[*]+"${times[*]}"}" "$mem" \
    "$([ "$errors" -gt 0 ] && echo "  FAILED RUNS: $errors (see system.query_log, log_comment '$tag')")"
}

for N in "${SIZES[@]}"; do
  cleanup
  ch -q "CREATE DATABASE perf"
  ch -q "$(ch -q "SHOW CREATE TABLE security.defectdojo_findings FORMAT TSVRaw" \
           | sed 's/security\.defectdojo_findings/perf.defectdojo_findings/')"
  ch -q "$(ch -q "SHOW CREATE TABLE security.repo_scan_results FORMAT TSVRaw" \
           | sed 's/security\./perf./g')"
  ch -q "SYSTEM STOP MERGES perf.defectdojo_findings"
  start=$(date +%s)
  # Versions: original (all), newer copy for ~10% (supersedes it), tombstone for ~2%.
  ch --param_N="$N" -q "INSERT INTO perf.defectdojo_findings
    $(row_select "toDateTime64('2026-12-01 00:00:00', 3, 'UTC')" 0 1)"
  ch --param_N="$N" -q "INSERT INTO perf.defectdojo_findings
    $(row_select "toDateTime64('2026-12-02 00:00:00', 3, 'UTC')" 0 "number % 10 = 3")"
  ch --param_N="$N" -q "INSERT INTO perf.defectdojo_findings
    $(row_select "toDateTime64('2026-12-03 00:00:00', 3, 'UTC')" 1 "number % 50 = 7")"
  echo "== N=$N findings: $(ch -q "SELECT count() FROM perf.defectdojo_findings") table rows, \
$(ch -q "SELECT count() FROM perf.repo_scan_results") live in view, \
$(ch -q "SELECT formatReadableSize(sum(bytes_on_disk)) FROM system.parts WHERE database='perf' AND active") on disk \
(generated in $(( $(date +%s) - start ))s)"
  bench "aggregate (division=payments)" "$Q_AGG"
  bench "raw table LIMIT 1000" "$Q_RAW"
done
