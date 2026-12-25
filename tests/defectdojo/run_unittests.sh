#!/usr/bin/env bash
# Run DefectDojo's own unit tests (/app/unittests) inside a DefectDojo image.
#
#   tests/defectdojo/run_unittests.sh IMAGE OUTFILE [TEST_LABEL ...]
#
# Builds the overlay image, starts a throwaway Docker network + Postgres (this repo's
# repo-scan-postgres image, or $PG_IMAGE), runs IMAGE like upstream's unit-tests.sh
# but without `makemigrations`, in the same three phases (below; all three must finish),
# with the same environment for every image, and writes to OUTFILE the sorted,
# unique ids of the failing/erroring tests, one per line, normalised from Django's
# `test_name (module.Class.test_name)` to `module.Class.test_name`
# (a failing subTest keeps its description: `module.Class.test_name (param='v')`,
# so a new failing subtest of a test that already fails is still new). Memory
# addresses in a description (`<object object at 0x7f...>`) become ` at 0x...`,
# or the same failure would count as new on every run.
# The full suite output goes to OUTFILE.log. Prints the suite's summary line
# (`Ran N tests in ...`) and the wall time.
#
# Exit 0 even if tests fail; exit != 0 only if the suite could not run (no
# database, migrate failed, a phase without a `Ran N tests` line, 0 tests ran in total).
# TEST_LABEL (default `unittests`) narrows the run, e.g. for debugging the
# runner: `unittests.test_utils`.
#
# The image is first extended by Dockerfile.unittests (the release image has no
# unittests/, tests/, docs/, scripts/, components/*.json|lock or requirements-dev.txt;
# they come from the source tag, checksum-verified, never dojo/). Environment as in upstream's unit-test CI
# (docker-compose.override.unit_tests_cicd.yml of 3.6.201): DD_DEBUG=False,
# DD_LOG_LEVEL=ERROR, an in-process (memory) Celery broker, no cache backend,
# DD_V3_FEATURE_LOCATIONS=False, DD_ALLOWED_HOSTS=* (upstream's docker-compose.yml
# default, which the CI override inherits), no product-grade debounce, and a go-httpbin
# container reachable as `webhook.endpoint` for the webhook notification tests.
# Upstream CI bind-mounts the source checkout as a writable /app, and the suite
# writes into it; in the image /app is owned by root, so the suite runs as root,
# for every image alike. Running as uid 1001 is the smoke test's job.
# Upstream's PYTHONWARNINGS=error is NOT set: a deprecation warning is
# not a functional failure.
# Three phases, as upstream's docker/entrypoint-unit-tests.sh (3.6.201): (1) --parallel
# without the tags non-parallel, transactional, performance; (2) --tag non-parallel;
# (3) --tag transactional (both without performance). All three always run, even
# after failures; the ids of all three are merged. A phase that crashes prints no
# `Ran N tests` line, which fails the script. A narrow TEST_LABEL may match 0 tests
# in a tag phase (`Ran 0 tests`): that is fine. Each phase makes and drops its own test
# database (no --keepdb), on purpose: what one phase leaves behind cannot make a test of
# the next one fail or pass.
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
    docker rm -fv "$app" "$web" "$db" >/dev/null 2>&1 || true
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
    -e DD_DEBUG=False \
    -e DD_ALLOWED_HOSTS='*' \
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
        && cd /app \
        && { python manage.py test $labels -v 2 --no-input --parallel --exclude-tag=non-parallel --exclude-tag=transactional --exclude-tag=performance; \
             python manage.py test $labels -v 2 --no-input --tag=non-parallel --exclude-tag=performance; \
             python manage.py test $labels -v 2 --no-input --tag=transactional --exclude-tag=performance; }" \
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
    | LC_ALL=C sed -E -e 's/[[:space:]]+$//' -e 's/ at 0x[0-9a-fA-F]+/ at 0x.../g' \
    | LC_ALL=C sort -u >"$outfile"

summary_lines=$(grep -a -E '^Ran [0-9]+ tests? in ' "$log" || true)
phases=$(printf '%s' "$summary_lines" | grep -c . || true)
ran=$(printf '%s\n' "$summary_lines" | sed -n -E 's/^Ran ([0-9]+) .*/\1/p' | awk '{s+=$1} END {print s+0}')
result=$(grep -a -E '^(OK|FAILED)( \(.*\))?$' "$log" | paste -sd' ' - || true)
echo "== container exit code $rc"
echo "== phases with a 'Ran N tests' line: $phases of 3; total tests run: ${ran:-0}; ${result}"
echo "== failing/erroring test ids: $(wc -l <"$outfile" | tr -d ' ') -> $outfile (log: $log)"
echo "== wall time: $((end - start)) s"

if [ "$phases" -ne 3 ] || [ -z "$ran" ] || [ "$ran" -eq 0 ]; then
    echo "ERROR: the test suite did not run completely (a phase crashed or no test ran); last lines of $log:" >&2
    tail -n 40 "$log" >&2
    exit 1
fi
exit 0
