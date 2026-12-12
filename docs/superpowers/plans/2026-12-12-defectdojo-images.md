# Hardened DefectDojo Images Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build, test, scan and release DefectDojo 2.40.3 as two hardened images (`repo-scan-defectdojo`,
`repo-scan-defectdojo-nginx`) with 0 fixable HIGH/CRITICAL findings, used by default by the test DefectDojo and
shipped in a separate air-gap tarball.

**Architecture:** Two thin Dockerfiles `FROM` the official 2.40.3 images: OS upgrade plus exactly-pinned Python
security upgrades, with build-time checks. DefectDojo's own unit test suite runs on upstream (baseline, recorded once)
and hardened images in a separate workflow; the existing end-to-end tests and a new UI smoke test run on the hardened
images in CI. The release builds them amd64-only and attaches `airgap-defectdojo-amd64.tar.gz`.

**Tech Stack:** Docker / Compose v2, GitHub Actions, Trivy 0.77.0, DefectDojo 2.40.3 (Debian 12, Python 3.11.9;
nginx on Alpine), pytest + requests (integration tests, run by `make test-integration` in `python:3.12-slim`).

**Spec:** `docs/superpowers/specs/2026-12-12-defectdojo-images-design.md`

## Global Constraints

- Image names: `ghcr.io/abralock/repo-scan-defectdojo` (from `defectdojo/defectdojo-django`) and
  `ghcr.io/abralock/repo-scan-defectdojo-nginx` (from `defectdojo/defectdojo-nginx`); registry/tag follow
  `IMAGE_REGISTRY` / `IMAGE_TAG` like the other images.
- `ARG DEFECTDOJO_VERSION=2.40.3` in both Dockerfiles. Stay on 2.40.3.
- Gate: `trivy image -q --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`, Trivy
  `aquasec/trivy:0.77.0`. 0 fixable HIGH/CRITICAL. Unfixed findings allowed (user confirmed the corporate scanner
  blocks only fixable ones).
- **No hiding findings:** no `.trivyignore`, no allowlists, no deleting package metadata of a package that stays.
- Runtime user uid **1001** in both images (as upstream). Keep upstream entrypoints/scripts (`/entrypoint-*.sh`,
  `/wait-for-it.sh`) unchanged.
- Python upgrades: exact pins (`==`) in `docker/defectdojo/requirements-security.txt`, each with a comment naming
  the CVEs it fixes. Build fails on `pip check`, `manage.py check`, `manage.py makemigrations --check --dry-run`.
- DefectDojo code patches only when an upgraded library forces them, each asserting the exact upstream line
  (pattern: pillow patch in `docker/superset/Dockerfile`) and listed in AGENTS.md §8. **No new migrations / schema
  changes.** If a fix needs one, or a large patch: **stop, report BLOCKED with package, CVEs, what breaks.**
- amd64 only for the two DefectDojo images. The four existing images keep amd64 + arm64.
- Production download `airgap-images-amd64.tar.gz` keeps exactly the four existing images.
- Commits: author is the repo-local git config (GitHub noreply address); never commit `.env`; messages end with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and
  `Claude-Session: https://claude.ai/code/session_01UTmTr1YbHbY3DQ44uU5TuA`. Never push to `main`, never force-push.
- Host-side Python helpers (`tests/defectdojo/compare_unittests.py`) must run on Python 3.8 (`make test-unit`
  uses `python:3.8-slim-bookworm`); stdlib only.
- The DefectDojo images are amd64-only; on Apple Silicon they run under emulation (slow). Long suites (DefectDojo's
  unit tests) run in GitHub Actions (Task 2), not locally.

## Review Focus

1. **Version bump without reviewing pins** (someone sets `DEFECTDOJO_VERSION=2.40.4`): the build must fail
   with a message saying the pins were reviewed for another version. Comparing the ARG with `dojo.__version__`
   proves nothing (both follow the ARG), so `requirements-security.txt` carries a `# reviewed-for: 2.40.3` line and
   the build asserts it equals `DEFECTDOJO_VERSION` and `dojo.__version__`. Test in Task 1.
2. **Existing DefectDojo data volume** (a test machine that ran the upstream images, then switches to the hardened
   ones): DefectDojo must start without migrating anything. Covered by `makemigrations --check` (Task 1) and an
   explicit restart check in Task 3.
3. **Static files / UI assets** served by the hardened nginx (CSS/JS the login page references): a page that
   answers 200 but loads without styling or scripts is broken for a manager. Smoke test asserts one referenced
   static asset returns 200 (Task 4).
4. **Background work after an import** (Celery on upgraded libraries, writing as uid 1001 into the media volume):
   the smoke import waits until the imported findings are visible through the API, not just for the HTTP 201 (Task 4).
5. **A new DefectDojo CVE published later** must fail only the DefectDojo job, not the main job (Task 5 asserts
   the main job's scan step does not scan `DD_IMAGES`).

---

### Task 1: Hardened DefectDojo app image (feasibility spike)

**Files:**
- Create: `docker/defectdojo/Dockerfile`
- Create: `docker/defectdojo/requirements-security.txt`

**Interfaces:**
- Produces: image buildable with `docker build --platform linux/amd64 -t repo-scan-defectdojo:dev docker/defectdojo`;
  build arg `DEFECTDOJO_VERSION` (default `2.40.3`); first non-comment header line of
  `requirements-security.txt`: `# reviewed-for: 2.40.3`.

- [ ] **Step 1: Baseline scan of the upstream image**

Run: `docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache aquasec/trivy:0.77.0 image -q --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format table defectdojo/defectdojo-django:2.40.3`
Expected: fails the gate (≈423 Debian + ≈107 Python findings). Use the Python rows to choose pins: lowest fixed
version per package that resolves every listed CVE.

- [ ] **Step 2: Write `requirements-security.txt` and the Dockerfile**

`requirements-security.txt`: header comment explaining the file, the line `# reviewed-for: 2.40.3`, then one `pkg==ver`
per vulnerable package with a `# CVE-...` comment. Dockerfile: `ARG DEFECTDOJO_VERSION=2.40.3`,
`FROM defectdojo/defectdojo-django:${DEFECTDOJO_VERSION}`, `USER root`, `apt-get update && apt-get upgrade -y` with
apt lists cleaned, `pip install --no-cache-dir -r requirements-security.txt`, then the checks (Step 3), then
`USER 1001`. Keep `WORKDIR`, `ENTRYPOINT` and `CMD` as upstream (do not redeclare unless needed).

- [ ] **Step 3: Build-time checks in the Dockerfile**

In one `RUN`, failing the build on any error:
- `reviewed-for` value == `DEFECTDOJO_VERSION` == version in `/app/dojo/__init__.py` (`__version__`), else
  `echo "requirements-security.txt was reviewed for X, image is Y: review the pins" && exit 1`;
- `pip check`;
- `python manage.py check`;
- `python manage.py makemigrations --check --dry-run`.
`check` / `makemigrations` need settings without a database: set dummy `DD_SECRET_KEY`, `DD_CREDENTIAL_AES_256_KEY`
and a `DD_DATABASE_URL` only for this `RUN` (env on the command, not `ENV`).

- [ ] **Step 4: Build and gate**

Run: `docker build --platform linux/amd64 -t repo-scan-defectdojo:dev docker/defectdojo`
Expected: build succeeds. Then the Step 1 Trivy command with `--exit-code 1` on `repo-scan-defectdojo:dev`.
Expected: exit 0 (0 fixable HIGH/CRITICAL). If a pin breaks `pip check` / `check` / `makemigrations`, try the next
fixed version, then a forced code patch per Global Constraints; if neither works without a schema change or a large
patch, **report BLOCKED** (package, CVEs, error) and stop.

- [ ] **Step 5: Version-bump guard (Review Focus 1)**

Run: `docker build --platform linux/amd64 --build-arg DEFECTDOJO_VERSION=2.40.2 docker/defectdojo`
Expected: FAIL with the "reviewed for 2.40.3" message (if 2.40.2 is not on Docker Hub, use any other existing 2.40.x
tag and record which).

- [ ] **Step 6: Runtime user and entrypoints**

Run: `docker inspect --format '{{.Config.User}} {{json .Config.Entrypoint}}' repo-scan-defectdojo:dev`
Expected: `1001 ["/entrypoint-uwsgi.sh"]` (same as upstream).

- [ ] **Step 7: Commit**

```bash
git add docker/defectdojo
git commit -m "feat(defectdojo): hardened DefectDojo 2.40.3 app image"
```

### Task 2: DefectDojo unit tests on upstream vs hardened

**Files:**
- Create: `tests/defectdojo/run_unittests.sh` (bash)
- Create: `tests/defectdojo/compare_unittests.py` (stdlib only)
- Create: `tests/unit/test_compare_unittests.py`
- Create: `tests/fixtures/defectdojo-unittest-baseline-2.40.3.txt`
- Create: `.github/workflows/defectdojo-unittests.yml`

**Interfaces:**
- Consumes: Task 1's Dockerfile (`docker/defectdojo`).
- Produces: `run_unittests.sh IMAGE OUTFILE` writes the sorted, unique ids of failing/erroring tests (one per line,
  Django's `test_name (module.Class.test_name)` form normalised to `module.Class.test_name`) and exits 0 even if
  tests fail (exit ≠ 0 only if the suite could not run). `compare_unittests.py BASELINE RESULT` exits 1 and prints
  the new failures if RESULT has ids not in BASELINE; prints ids that now pass as information.

- [ ] **Step 1: Failing tests for the comparison**

```python
# tests/unit/test_compare_unittests.py
def test_new_failure_fails(tmp_path): ...      # baseline {a}, result {a,b} -> exit 1, "b" in output
def test_same_failures_pass(tmp_path): ...     # baseline {a,b}, result {a,b} -> exit 0
def test_fixed_failures_pass(tmp_path): ...    # baseline {a,b}, result {a} -> exit 0, "a" not reported as new, "b" reported as now passing
def test_blank_lines_ignored(tmp_path): ...    # trailing newline / blank lines are not ids
```
Call the script via `subprocess.run([sys.executable, "tests/defectdojo/compare_unittests.py", base, res])`.

- [ ] **Step 2: Run, expect FAIL** — `make test-unit` → the four tests fail (script missing).

- [ ] **Step 3: Implement `compare_unittests.py`**, then `make test-unit` → all pass (existing 103 + 4).

- [ ] **Step 4: Implement `run_unittests.sh`**

Starts a throwaway network + Postgres (`${IMAGE_REGISTRY:-ghcr.io/abralock}/repo-scan-postgres:${IMAGE_TAG:-latest}`,
or the locally built one), runs IMAGE with an entrypoint equivalent to `/app/unit-tests.sh` **without**
`makemigrations` (`/wait-for-it.sh <db>:5432 -- python manage.py migrate && python manage.py test unittests -v 2`),
the same env for every image (`DD_DATABASE_URL`, dummy `DD_SECRET_KEY` / `DD_CREDENTIAL_AES_256_KEY`, and whatever
else the suite needs, e.g. Redis or eager Celery — find out from the first run), parses `FAIL:` / `ERROR:` lines,
writes OUTFILE, removes its containers and network on exit (`trap`). Print the suite's summary line
(`Ran N tests ...`) and the wall time.

- [ ] **Step 5: Workflow `.github/workflows/defectdojo-unittests.yml`**

Triggers: `pull_request` with `paths: [docker/defectdojo/**, docker/defectdojo-nginx/**, tests/defectdojo/**,
.github/workflows/defectdojo-unittests.yml]`, `workflow_dispatch` with input `record_baseline` (boolean, default
false), `schedule` weekly (`0 3 * * 1`). One job, `timeout-minutes: 120`, actions pinned by SHA as in `ci.yml`.
Steps: checkout; `cp .env.example .env`; `docker compose build postgres` (for the Postgres image); build Task 1's
image; `run_unittests.sh` on it; `compare_unittests.py tests/fixtures/defectdojo-unittest-baseline-2.40.3.txt
result.txt`; upload `result.txt` and the log as an artifact. When `record_baseline` is true it instead runs on
`defectdojo/defectdojo-django:2.40.3` and uploads the baseline file without comparing.

- [ ] **Step 6: Record the baseline and run the comparison in GitHub Actions**

Push the branch and open a **draft** PR against `main` (title "Hardened DefectDojo images (WIP)"). To get the
baseline before the workflow is on `main`, temporarily run the baseline on the upstream image in the PR run too
(a step guarded by `if: hashFiles('tests/fixtures/defectdojo-unittest-baseline-2.40.3.txt') == ''`), download the
artifact, commit it as `tests/fixtures/defectdojo-unittest-baseline-2.40.3.txt`, push.
Expected on the next run: compare step exits 0. Record the suite size and both runtimes in the task report.
If the hardened image has new failures that a forced code patch cannot fix: **report BLOCKED** and stop.

- [ ] **Step 7: Commit** (`tests/defectdojo`, `tests/unit/test_compare_unittests.py`, the baseline, the workflow):
`test(defectdojo): run DefectDojo's unit tests on upstream vs hardened image`.

### Task 3: Hardened nginx image and wiring into compose / Makefile

**Files:**
- Create: `docker/defectdojo-nginx/Dockerfile`
- Modify: `docker-compose.defectdojo.yml` (image defaults, `build:`), `Makefile` (`DD_IMAGES`, `scan-defectdojo`,
  `save-defectdojo`, `build`, `scan`), `.env.example` (DefectDojo image comments)

**Interfaces:**
- Consumes: Task 1 Dockerfile.
- Produces: Makefile variable `DD_IMAGES := repo-scan-defectdojo repo-scan-defectdojo-nginx`; targets
  `scan-defectdojo` (Trivy gate over `DD_IMAGES`), `save-defectdojo` (writes `airgap-defectdojo-amd64.tar.gz`
  from `$(REGISTRY)/<image>:$(TAG)`, `--platform linux/amd64`); `make scan` = `scan-images scan-defectdojo scan-repo`;
  `make build` also builds the two DefectDojo images. Compose defaults:
  `${DD_DJANGO_IMAGE:-${IMAGE_REGISTRY:-ghcr.io/abralock}/repo-scan-defectdojo:${IMAGE_TAG:-latest}}` and the same
  for nginx with `repo-scan-defectdojo-nginx`.

- [ ] **Step 1: nginx Dockerfile** — `ARG DEFECTDOJO_VERSION=2.40.3`,
`FROM defectdojo/defectdojo-nginx:${DEFECTDOJO_VERSION}`, `USER root`, `RUN apk upgrade --no-cache`, `USER 1001`.
Build amd64 and run the Trivy gate. Expected: exit 0.

- [ ] **Step 2: Compose and Makefile**

`build:` (context + `platforms: [linux/amd64]`) only on `dd-initializer` (django image) and `defectdojo-nginx`; the
other django services keep the same `image:` and no `build:`. `.env.example`: keep `DD_DJANGO_IMAGE` /
`DD_NGINX_IMAGE` **commented out** with an explanation (defaults now the hardened images; set them only for the
internal-registry route), because the release pins only `IMAGE_TAG` in the bundled `.env.example`. `make save`
unchanged (four images).

- [ ] **Step 3: Verify the names resolve**

Run: `docker compose -f docker-compose.yml -f docker-compose.defectdojo.yml --profile defectdojo config --images | sort -u`
Expected: contains `ghcr.io/abralock/repo-scan-defectdojo:latest` and `ghcr.io/abralock/repo-scan-defectdojo-nginx:latest`,
no `defectdojo/defectdojo-*`. With `DD_DJANGO_IMAGE=x/y:1` in the environment: `x/y:1` appears instead.
Run: `make -n save | grep -c defectdojo` → `0`; `make -n save-defectdojo` lists both images.

- [ ] **Step 4: End-to-end on the hardened images (isolated project)**

Use a separate compose project (`-p ddhard`, own `--env-file` with `DD_PORT=8091`, ClickHouse host port removed by an
override with `ports: !reset []`) so the user's running stack is untouched. Build, start, seed, `sync-full`.
Expected: seed `findings=2000`, sync `"written": 2000`. Then **Review Focus 2**: stop the DefectDojo services, start
them again on the same volumes; `dd-initializer` exits 0 and its log shows no migration applied
(`No migrations to apply`). Remove the project with `down -v` afterwards.

- [ ] **Step 5: Commit** — `feat(defectdojo): hardened nginx image; test DefectDojo uses the hardened images`.

### Task 4: UI smoke test

**Files:**
- Create: `tests/integration/test_defectdojo_smoke.py`
- Create: `tests/fixtures/defectdojo-smoke-report.json` (a small report in a format DefectDojo 2.40 imports, e.g.
  `Generic Findings Import`, 3 findings with unique titles prefixed `SMOKE-`)

**Interfaces:**
- Consumes: `tests/integration/dd.py` (`dd_login(username, password) -> Dd`, `dd_admin() -> Dd`, `API`),
  `conftest.py` guard via `MUTATES_DEFECTDOJO = True`; seeded user `payments_manager` / `DD_DEMO_USER_PASSWORD`
  (Writer on gateway/billing/fraud); web base URL = `DD_API_URL` (in-network `http://defectdojo-nginx:8080`).

- [ ] **Step 1: Write the tests**

```python
MUTATES_DEFECTDOJO = True

def test_ui_login(web): ...            # GET /login, POST form with csrfmiddlewaretoken -> redirected to /dashboard, 200
def test_static_asset_served(web): ... # a <link rel=stylesheet> or <script src> href from /login -> 200, non-empty (Review Focus 3)
@pytest.mark.parametrize("path", ["/dashboard", "/product/type", "/product", "/finding/open",
                                  PRODUCT, ENGAGEMENT, TEST, FINDING, CLOSE_FORM])
def test_page_ok(web, path): ...       # 200, no "Server Error" / Django traceback text; ids picked at run time from the API (a gateway finding)
def test_import_scan(dd): ...          # POST /api/v2/import-scan/ (scan_type, engagement of a gateway product, file) -> 201; poll /api/v2/findings/?title=SMOKE-... until 3 found, timeout 120 s (Review Focus 4)
def test_false_positive_via_ui(web, dd): ... # as payments_manager: GET /finding/<id>/close, POST the form with false_p ticked + a note -> redirect; API shows false_p True, active False
```
Each test that changes data restores it in `finally` (reopen the finding via API, delete the imported test).

- [ ] **Step 2: Run against the upstream images first** (proves the test itself is correct): isolated project as
in Task 3 Step 4 but with `DD_DJANGO_IMAGE=defectdojo/defectdojo-django:2.40.3` / `DD_NGINX_IMAGE=defectdojo/defectdojo-nginx:2.40.3`;
the `TESTPY` command from the `Makefile` with `--network ddhard_default` and `--env-file` set to the isolated
project's env file, running `pytest -q tests/integration/test_defectdojo_smoke.py`. Expected: PASS.

- [ ] **Step 3: Run against the hardened images** — same command. Expected: PASS. Then the full
`make test-integration` on the hardened isolated project. Expected: all pass (48 + smoke tests).

- [ ] **Step 4: Commit** — `test(defectdojo): UI smoke test (pages, import, false positive via the form)`.

### Task 5: CI

**Files:**
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: Makefile targets from Task 3 (`scan-images`, `scan-repo`, `scan-defectdojo`), compose `build:` sections.

- [ ] **Step 1: Main job** — `Build images` also builds the DefectDojo images
(`docker compose -f docker-compose.yml -f docker-compose.defectdojo.yml --profile defectdojo build`); the scan step
runs `make scan-images scan-repo` (**not** `make scan`, Review Focus 5); the end-to-end step is unchanged and now
runs on the hardened images; header comment updated (DefectDojo images are built, scanned in their own job, and
released; Airflow stays test-only).

- [ ] **Step 2: New job `defectdojo-images`** (parallel, `timeout-minutes: 45`): checkout, `cp .env.example .env`,
build the two images, `make scan-defectdojo`.

- [ ] **Step 3: Verify** — `docker run --rm -v "$PWD":/repo -w /repo rhysd/actionlint:latest` → no errors; push;
both jobs and (if paths match) the unit-test workflow green on the draft PR.

- [ ] **Step 4: Commit** — `ci: build, scan and test the hardened DefectDojo images`.

### Task 6: Release

**Files:**
- Modify: `.github/workflows/release.yml`

- [ ] **Step 1: Matrix** — add `platforms` to every entry: the four existing ones
`linux/amd64,linux/arm64`; new entries `repo-scan-defectdojo` (context `docker/defectdojo`) and
`repo-scan-defectdojo-nginx` (context `docker/defectdojo-nginx`) with `linux/amd64`. The push step uses
`${{ matrix.platforms }}`; same scan gate. Header comment: six images.

- [ ] **Step 2: Bundle** — after the existing four-image `docker save` (unchanged), pull and save the two DefectDojo
images into `airgap-defectdojo-amd64.tar.gz`; `SHA256SUMS` lists all three archives; upload all four assets.

- [ ] **Step 3: Verify** — actionlint clean; run the bundle script's image-list part locally with `echo` instead of
`docker save` to show the two lists (production four, DefectDojo two).

- [ ] **Step 4: Commit** — `release: publish the hardened DefectDojo images and their air-gap tarball`.

### Task 7: Docs

**Files:**
- Modify: `AGENTS.md` (§2 containers + test-only table, §3 layout, §5 "Inside the air gap" option A now loads
  `airgap-defectdojo-amd64.tar.gz` and needs only `AIRFLOW_IMAGE` from the internal registry; internal-registry
  DefectDojo becomes the alternative; §7 `DD_DJANGO_IMAGE` / `DD_NGINX_IMAGE` defaults; §8 a "DefectDojo images"
  part: what was changed and why, each Python pin group, every code patch, the version-bump procedure
  (`DEFECTDOJO_VERSION`, `reviewed-for`, rescan, rerun the three test sets, `record_baseline`); §9 rows for the
  build's `reviewed-for` failure and a new-CVE failure of the `defectdojo-images` job)
- Modify: `README.md` (images table: six images, DefectDojo two amd64-only and test-only; air-gap steps: the third
  tarball for test machines; layout)

- [ ] **Step 1: Write the docs** from the final code (exact names, targets, file names).
- [ ] **Step 2: Verify** — `grep -n "repo-scan-defectdojo" AGENTS.md README.md` shows every section above;
`grep -nE "never shipped|not shipped" AGENTS.md README.md` no longer claims the DefectDojo images are not shipped
(Airflow still is).
- [ ] **Step 3: Commit** — `docs: hardened DefectDojo images`.
