#!/usr/bin/env bash
# Run DefectDojo's own unit tests (/app/unittests) inside a DefectDojo image.
#
#   tests/defectdojo/run_unittests.sh IMAGE OUTFILE [TEST_LABEL ...]
#
# Builds the overlay image, starts a throwaway Docker network + Postgres (this repo's
# repo-scan-postgres image, or $PG_IMAGE), runs IMAGE like upstream's unit-tests.sh
# but without `makemigrations`, with the same environment for every image, and writes to OUTFILE the sorted,
# unique ids of the failing/erroring tests, one per line, normalised from
# Django's `test_name (module.Class.test_name)` to `module.Class.test_name`
# (a failing subTest keeps its description: `module.Class.test_name (param='v')`,
# so a new failing subtest of a test that already fails is still new).
# The full suite output goes to OUTFILE.log. Prints the suite's summary line
# (`Ran N tests in ...`) and the wall time.
#
# Exit 0 even if tests fail; exit != 0 only if the suite could not run (no
# database, migrate failed, no `Ran N tests` summary, 0 tests ran).
# TEST_LABEL (default `unittests`) narrows the run, e.g. for debugging the
# runner: `unittests.test_utils`.
#
# The image is first extended by Dockerfile.unittests (the release image has no
# unittests/, tests/, docs/ or requirements-dev.txt; they come from the source tag,
# checksum-verified, never dojo/). Environment as in upstream's unit-test CI
# (docker-compose.override.unit_tests_cicd.yml of 3.6.201): DD_DEBUG=True,
# DD_LOG_LEVEL=ERROR, an in-process (memory) Celery broker, no cache backend,
# DD_V3_FEATURE_LOCATIONS=False, no product-grade debounce, and a go-httpbin
# container reachable as `webhook.endpoint` for the webhook notification tests.
# Upstream CI bind-mounts the source checkout as a writable /app, and the suite
# writes into it; in the image /app is owned by root, so the suite runs as root,
# for every image alike. Running as uid 1001 is the smoke test's job.
# Upstream's PYTHONWARNINGS=error is NOT set: a deprecation warning of an
# upgraded library is not a functional failure.
# The suite runs with --parallel (as upstream's main phase does).
set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "usage: $0 IMAGE OUTFILE [TEST_LABEL ...]" >&2
    exit 2
fi
image=$1
outfile=$2
shift 2
labels="${*:-unittests}"
log="$outfile.log"
here="$(cd "$(dirname "$0")" && pwd)"
pg_image="${PG_IMAGE:-${IMAGE_REGISTRY:-ghcr.io/abralock}/repo-scan-postgres:${IMAGE_TAG:-latest}}"

name="ddut-$$-$RANDOM"
net="$name-net"
db="$name-db"
web="$name-webhook"
app="$name-app"
overlay="$name-overlay"
# Same image and digest as upstream's unit-test CI (3.6.201).
webhook_image="mccutchen/go-httpbin:2.18.3@sha256:3992f3763e9ce5a4307eae0a869a78b4df3931dc8feba74ab823dd2444af6a6b"

cleanup() {
    docker rm -f "$app" "$web" "$db" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
    docker rmi "$overlay" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start=$(date +%s)
echo "== DefectDojo unit tests: image $image, postgres $pg_image, labels: $labels"

docker build --quiet --platform linux/amd64 --build-arg BASE_IMAGE="$image" \
    -t "$overlay" -f "$here/Dockerfile.unittests" "$here" >/dev/null

docker network create "$net" >/dev/null
docker run -d --name "$db" --network "$net" \
    -e POSTGRES_DB=defectdojo -e POSTGRES_USER=defectdojo -e POSTGRES_PASSWORD=defectdojo \
    "$pg_image" >/dev/null
docker run -d --name "$web" --network "$net" --network-alias webhook.endpoint \
    "$webhook_image" >/dev/null

# The test runner creates and drops its own database test_defectdojo; the
# POSTGRES_USER of the image is a superuser, so it may. /wait-for-it.sh runs
# without `-- CMD`: it would exec only the first word of CMD.
set +e
docker run --name "$app" --network "$net" \
    --user 0:0 --entrypoint bash \
    -e DD_DATABASE_URL="postgresql://defectdojo:defectdojo@$db:5432/defectdojo" \
    -e DD_SECRET_KEY=unit-tests-only-not-a-secret \
    -e DD_CREDENTIAL_AES_256_KEY=unit-tests-only-aes-key-00000000 \
    -e DD_DEBUG=True \
    -e DD_LOG_LEVEL=ERROR \
    -e DD_CELERY_BROKER_URL= \
    -e DD_CELERY_BROKER_SCHEME=memory \
    -e DD_CELERY_BROKER_PATH= \
    -e DD_CACHE_URL= \
    -e DD_JIRA_EXTRA_ISSUE_TYPES=Vulnerability \
    -e DD_V3_FEATURE_LOCATIONS=False \
    -e DD_PRODUCT_GRADE_DEBOUNCE_SECONDS=0 \
    -e DD_SETTINGS_CACHE_L1_TTL=30 \
    "$overlay" -c "/wait-for-it.sh $db:5432 -t 120 --strict \
        && cd /app && python manage.py test $labels -v 2 --no-input --parallel" \
    >"$log" 2>&1
rc=$?
set -e
end=$(date +%s)

# Failure headers of unittest's final report, e.g.
#   FAIL: test_x (unittests.test_a.TestA.test_x)
#   ERROR: test_y (unittests.test_b.TestB.test_y) (param='v')   <- subTest
#   ERROR: setUpClass (unittests.test_c.TestC)
#   ERROR: unittests.tools.test_d (unittest.loader._FailedTest.unittests.tools.test_d)
# The id is the first parenthesised group plus whatever follows it (a subTest
# description). The log can contain binary bytes (parser test output): -a / LC_ALL=C.
LC_ALL=C sed -n -E 's/^(FAIL|ERROR): [^ ]+ \(([^)]+)\)(.*)$/\2\3/p' "$log" \
    | LC_ALL=C sed -E 's/[[:space:]]+$//' | LC_ALL=C sort -u >"$outfile"

summary=$(grep -a -E '^Ran [0-9]+ tests? in ' "$log" | tail -n 1 || true)
result=$(grep -a -E '^(OK|FAILED)( \(.*\))?$' "$log" | tail -n 1 || true)
echo "== container exit code $rc"
echo "== ${summary:-no 'Ran N tests' summary} ${result}"
echo "== failing/erroring test ids: $(wc -l <"$outfile" | tr -d ' ') -> $outfile (log: $log)"
echo "== wall time: $((end - start)) s"

ran=$(printf '%s\n' "$summary" | sed -n -E 's/^Ran ([0-9]+) .*/\1/p')
if [ -z "$ran" ] || [ "$ran" -eq 0 ]; then
    echo "ERROR: the test suite did not run; last lines of $log:" >&2
    tail -n 40 "$log" >&2
    exit 1
fi
exit 0
