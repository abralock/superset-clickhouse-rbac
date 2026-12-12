# Hardened Airflow 3.4.1 Image Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a hardened Airflow 3.4.1 image (`repo-scan-airflow`, 0 fixable HIGH/CRITICAL) that the sandbox uses by
default, with DAGs that run on both Airflow 3.4.1 and the corporate 2.10.

**Architecture:** A thin Dockerfile `FROM apache/airflow:slim-3.4.1-<python>`, plus a pinned `setuptools`. The DAG file
switches to `airflow.sdk` imports with a 2.10 fallback. The sandbox compose file moves to Airflow 3 (simple auth
manager, new health endpoint). CI parses the DAGs on both versions, runs a real task on the hardened image, and scans
the image in its own job. The release adds `airgap-airflow-amd64.tar.gz`.

**Tech Stack:** Airflow 3.4.1 slim (Task SDK, simple auth manager, `airflow standalone`), Airflow 2.10.5 (parse
check), Docker Compose v2, GitHub Actions, Trivy 0.77.0.

**Spec:** `docs/superpowers/specs/2026-12-12-airflow3-image-design.md`

## Global Constraints

- Image name `ghcr.io/abralock/repo-scan-airflow`; registry and tag follow `IMAGE_REGISTRY` / `IMAGE_TAG`.
- `ARG AIRFLOW_VERSION=3.4.1`; base `apache/airflow:slim-${AIRFLOW_VERSION}-python<X.Y>`, where `<X.Y>` is the
  Python version that `slim-3.4.1` itself points to (check it with `docker run --rm apache/airflow:slim-3.4.1 python --version`).
- Gate: `trivy image -q --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`, `aquasec/trivy:0.77.0`,
  **0 fixable**. No `.trivyignore`, no allowlists, no deleting the metadata of a package that stays.
- Runs as the base image's `airflow` user (uid 50000). Upstream entrypoint unchanged.
- Python pins are exact (`==`) in `docker/airflow/requirements-security.txt`, each commented with the CVEs it fixes.
  The first header line is `# reviewed-for: 3.4.1`. The build fails unless that value equals `AIRFLOW_VERSION` and
  `airflow.__version__`. Install with `--no-deps`, then run `pip check`.
- Platforms: amd64 + arm64 for this image (release). The DefectDojo images stay amd64-only, and the four production
  images are unchanged.
- The DAGs must import and run on **Airflow 3.4.1 and 2.10.5**. `airflow/dags/dd_sync/` must not change behaviour and
  stays Python 3.8 + `requests` (`make test-unit` must stay green).
- The production tarball `airgap-images-amd64.tar.gz` keeps exactly its four images. The Airflow image ships in
  `airgap-airflow-amd64.tar.gz`.
- `make scan` scans the Airflow image only when it is loaded locally (same rule as the DefectDojo images). An explicit
  `make scan-airflow` fails when it is missing.
- Commits: author is the repo-local git config. Never commit `.env`. Messages end with a truthful `Co-Authored-By:`
  line for the model that wrote them and `Claude-Session: https://claude.ai/code/session_01UTmTr1YbHbY3DQ44uU5TuA`.
  Never push to `main`, never force-push. A **draft** PR from `feat/airflow3-image` is allowed.
- The user's local demo stack (`repo-scan-dashboard-*` containers and volumes) must not be touched. Use an isolated
  compose project for runtime checks.

## Review Focus

1. **The corporate 2.10 must still work.** The DAG file must import and both DAGs must be found on
   `apache/airflow:2.10.5`, not only on 3.4.1. Task 2 runs the parse check on both images, and CI keeps both (Task 4).
2. **The task really runs on Airflow 3.** Reading connections and the variable inside a task goes through the Task SDK
   in Airflow 3, and direct DB access fails at run time, not at parse time. Task 3 proves it with
   `airflow dags test defectdojo_sync_incremental` against a seeded, synced stack, and checks the task log for a
   successful sync summary.
3. **Login works with the configured password,** not a random generated one: `admin` / `AIRFLOW_ADMIN_PASSWORD`
   reaches the UI (Task 3 checks it through the API login/token endpoint).
4. **The health wait is not fooled by HTTP 200.** `/api/v2/monitor/health` answers 200 even when the scheduler is
   down, so the wait must read the body (metadatabase and scheduler healthy). Task 3 tests this.
5. **Old `.env` files** with `AIRFLOW_IMAGE=apache/airflow:2.10.5` (copied from r4/r5's `.env.example`) silently keep
   2.10. The docs tell users to remove it (Task 5), and `.env.example` leaves it commented out (Task 3).

---

### Task 1: Hardened Airflow image

**Files:**
- Create: `docker/airflow/Dockerfile`
- Create: `docker/airflow/requirements-security.txt`

**Interfaces:**
- Produces: `docker build -t repo-scan-airflow:dev docker/airflow` (build arg `AIRFLOW_VERSION`, default `3.4.1`).

- [ ] **Step 1: Baseline scan.** Run Trivy on `apache/airflow:slim-3.4.1-python<X.Y>`. Use
  `--image-src remote --platform linux/amd64` if a local scan hits a containerd "content digest not found" error.
  Expected: 1 fixable (`setuptools` 70.3.0 → 78.1.1); record the exact rows.
- [ ] **Step 2: Write the Dockerfile and requirements.**
  - The `reviewed-for` guard runs in an early `RUN`, before pip.
  - `USER root` is needed only if the base requires it for the install; otherwise install as `airflow` into the
    image's own Python environment (follow the base image's documented way of adding packages).
  - Pin `setuptools` (`--no-deps`), then `pip check`, then `airflow version`.
  - End on the base's user (`airflow`, uid 50000).
- [ ] **Step 3: Build and gate.** Build for amd64 and run the Trivy gate on it: exit 0. Then build for arm64 once
  (`--platform linux/arm64`) and confirm the build succeeds.
- [ ] **Step 4: Version guard.** Build with `--build-arg AIRFLOW_VERSION=3.4.0`. Expected: it fails fast with the
  "reviewed for 3.4.1" message.
- [ ] **Step 5: User and entrypoint.** `docker inspect` shows the same `User` and `Entrypoint` as the base image.
- [ ] **Step 6: Commit.** Message: `feat(airflow): hardened Airflow 3.4.1 slim image`.

### Task 2: DAGs on Airflow 3 and 2.10

**Files:**
- Modify: `airflow/dags/defectdojo_clickhouse_sync.py`
- Modify: `Makefile` (`dag-check`)

**Interfaces:**
- Consumes: Task 1 image `repo-scan-airflow:dev`.
- Produces:
  - `make dag-check AIRFLOW_IMAGE=<image>` works for both `apache/airflow:2.10.5` and the hardened 3.4.1 image.
  - It prints `dag-check OK`.
  - It fails on any `DeprecatedImportWarning` raised by our DAG file.

- [ ] **Step 1: Make dag-check stricter (the failing test).**
  - `dag-check` parses the DAG folder (with the `DagBag` import that works on both versions) and asserts both DAG ids.
  - It treats warnings whose `filename` is our DAG file as errors.
  - Run it on `repo-scan-airflow:dev`. Expected: FAIL on the `airflow.decorators` deprecation.
- [ ] **Step 2: Update the imports.**
  - `dag` / `task` come from `airflow.sdk` (Airflow 3), with a fallback to `airflow.decorators` (2.10).
  - Connections and the variable go through the Airflow 3 API (`airflow.sdk` `BaseHook` / `Variable`, or whatever
    Airflow 3.4.1 documents for tasks), with the 2.10 fallback.
  - Keep `settings_from_airflow` as the single place that reads them.
- [ ] **Step 3: Parse check on both versions.** `make dag-check AIRFLOW_IMAGE=repo-scan-airflow:dev` and
  `make dag-check AIRFLOW_IMAGE=apache/airflow:2.10.5` both print `dag-check OK`. `make test-unit` passes (107).
- [ ] **Step 4: Commit.** Message: `feat(airflow): DAGs use the Airflow 3 SDK with a 2.10 fallback`.

### Task 3: Sandbox on Airflow 3

**Files:**
- Modify: `docker-compose.airflow.yml`, `Makefile` (`airflow-demo`, `AIRFLOW_IMAGE` default, `AF_IMAGES`,
  `scan-airflow`, `save-airflow`, `scan`, `build`), `.env.example`

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces:
  - Compose default image `${AIRFLOW_IMAGE:-${IMAGE_REGISTRY:-ghcr.io/abralock}/repo-scan-airflow:${IMAGE_TAG:-latest}}`,
    with a `build:` pointing at `docker/airflow`.
  - Makefile: `AF_IMAGES := repo-scan-airflow`.
  - Target `scan-airflow`: the gate over `AF_IMAGES`; fails if the image is missing.
  - Target `save-airflow`: writes `airgap-airflow-amd64.tar.gz`.
  - `make scan`: adds the Airflow image only when it is loaded, using the same `docker image inspect` rule as the
    DefectDojo images.
  - `make build`: also builds the Airflow image.
  - `dag-check` default `AIRFLOW_IMAGE` becomes the hardened image.

- [ ] **Step 1: Compose for Airflow 3.**
  - Keep `standalone`.
  - Set up the simple auth manager with user `admin:admin`, whose password comes from `AIRFLOW_ADMIN_PASSWORD`
    (for example by writing the passwords file at start).
  - Keep the 2.10 user-creation variables, so the `AIRFLOW_IMAGE=apache/airflow:2.10.5` override still works.
  - Keep `AIRFLOW_CONN_*` and `AIRFLOW_VAR_*`.
  - `.env.example`: `AIRFLOW_IMAGE` commented out, with an explanation.
- [ ] **Step 2: Health wait.** `make airflow-demo` polls `/api/v2/monitor/health` and treats Airflow as up only when
  the body reports the metadatabase and the scheduler healthy (Review Focus 4). With an `AIRFLOW_IMAGE` on 2.10, it
  falls back to `/health`.
- [ ] **Step 3: Isolated end-to-end run.**
  - Use a separate compose project with its own env file and ports, and the ClickHouse host port removed by an
    override (`ports: !reset []`).
  - Steps:
    1. Bring up the stack, DefectDojo, seed and `sync-full`.
    2. `make airflow-demo`-equivalent.
    3. `airflow dags test defectdojo_sync_incremental`.
  - Expected:
    - the task succeeds;
    - its log shows the sync summary JSON;
    - a login with `admin` / `AIRFLOW_ADMIN_PASSWORD` gets a token from the API;
    - the health wait passed only after the scheduler was healthy.
  - Repeat the DAG test with the `AIRFLOW_IMAGE=apache/airflow:2.10.5` override. Expected: it succeeds too.
  - Remove the project with `down -v`.
- [ ] **Step 4: Commit.** Message: `feat(airflow): sandbox runs the hardened Airflow 3.4.1 image`.

### Task 4: CI and release

**Files:**
- Modify: `.github/workflows/ci.yml`, `.github/workflows/release.yml`

- [ ] **Step 1: CI.**
  - Main job:
    - builds the Airflow image too;
    - runs `make dag-check` on the hardened image and on `apache/airflow:2.10.5`;
    - keeps the "Airflow task run" step, now on the hardened image.
  - New job `airflow-image`: build it and run `make scan-airflow`.
  - The main job's scan step stays `make scan-images scan-repo`.
- [ ] **Step 2: Release.**
  - Matrix entry `repo-scan-airflow`, context `docker/airflow`, platforms `linux/amd64,linux/arm64`, the same gate.
  - Bundle: pull and save it into `airgap-airflow-amd64.tar.gz` (amd64).
  - `SHA256SUMS` covers all four archives; upload all five assets.
  - The production and DefectDojo archives are unchanged.
- [ ] **Step 3: Verify.**
  - actionlint is clean.
  - Push to a draft PR. Expected: CI green, both jobs; the "Airflow task run" log shows the task succeeded.
  - Echo-check the release bundle lists.
- [ ] **Step 4: Commit.** Message: `ci: build, scan and run the hardened Airflow image; release it`.

### Task 5: Docs

**Files:**
- Modify: `AGENTS.md` (§2 containers / test-only table, §3 layout, §5 sandbox and air-gap steps, a new
  "Moving the corporate Airflow from 2.10 to 3" part, §7 `AIRFLOW_IMAGE`, §8 the image and its pin, §9 rows), `README.md`

- [ ] **Step 1: Write the docs from the final code.**
  - The air-gap sandbox loads three tarballs and needs no internal registry.
  - Upgrade note: remove an explicit `AIRFLOW_IMAGE=apache/airflow:2.10.5` from an old `.env`.
  - The moving-to-3 section covers:
    - the DAG works on both versions;
    - what changes for the corporate Airflow: connections and the variable stay the same, the import paths are
      already handled, and the login system changes;
    - how to test on the sandbox first.
- [ ] **Step 2: Verify.**
  - `grep -n "repo-scan-airflow\|airgap-airflow" AGENTS.md README.md` shows every section above.
  - No remaining claim that Airflow is not shipped or must come from the internal registry, except as an alternative.
- [ ] **Step 3: Commit.** Message: `docs: hardened Airflow 3.4.1 image`.
