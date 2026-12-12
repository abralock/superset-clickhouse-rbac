# Hardened Airflow 3.4.1 image for the sandbox: design

Date: 2026-12-12. Status: approved by the user (2026-12-12).

## Intent

The user's sandbox should run the whole stack from our own scanned images, with nothing pulled from the corporate
internal registry. After v6.1.0-r5, Airflow is the only missing piece. The user also plans to move the corporate
Airflow from 2.10 to Airflow 3, so the sandbox runs **Airflow 3.4.1** (newest) as a rehearsal. The corporate network
stays on 2.10 until it moves, so the DAGs must keep working on both.

## Facts (measured 2026-12-12, Trivy 0.77.0, `--ignore-unfixed --severity HIGH,CRITICAL`)

| Image | Fixable HIGH/CRITICAL | Compressed size |
|---|---|---|
| `apache/airflow:2.10.5` | 352 (incl. Airflow's own CVEs, fixed only in 2.11.1+/3.x) | |
| `apache/airflow:3.4.1` | 7 (6 Java libraries in `ray`'s `ray_dist.jar`, `setuptools` 70.3.0) | 679 MB |
| `apache/airflow:slim-3.4.1` | **1** (`setuptools` 70.3.0 → 78.1.1) | 303 MB |

Our two DAGs (`defectdojo_sync_incremental`, `defectdojo_sync_full`) already load on 3.4.1 with no import errors.
The only warnings are `DeprecatedImportWarning` for `airflow.decorators.dag` / `task` (use `airflow.sdk`).
Running a task on Airflow 3 is not yet proven. Airflow 3 tasks may not access the metadata DB directly, and the DAG
reads `BaseHook.get_connection` and `Variable.get`.

## Goals

1. Image `ghcr.io/abralock/repo-scan-airflow`, built from `apache/airflow:slim-3.4.1` (the explicit Python tag that
   `slim-3.4.1` points to), with **0 fixable HIGH/CRITICAL**. Built for amd64 + arm64 (the base is multi-arch). Runs as
   the image's own `airflow` user. `ARG AIRFLOW_VERSION=3.4.1`. A `reviewed-for` guard like the DefectDojo image.
2. **DAGs work on Airflow 3.4.1 and 2.10.** Use the Airflow 3 imports (`airflow.sdk`) with a fallback to the 2.10
   ones. No `DeprecatedImportWarning` on 3.4.1. The sync logic (`dd_sync`) is unchanged and stays Python 3.8 +
   `requests`.
3. **Proven by a real task run** on the hardened 3.4.1 image in CI (`airflow dags test defectdojo_sync_incremental`
   against the stack), plus a DAG parse check on both 3.4.1 and 2.10.5.
4. The sandbox's `docker-compose.airflow.yml` defaults to the hardened image. `AIRFLOW_IMAGE` still overrides it,
   and the 2.10 override keeps working. Airflow 3's login (simple auth manager) gives `admin` /
   `AIRFLOW_ADMIN_PASSWORD`. `make airflow-demo` waits on Airflow 3's health endpoint.
5. Release: the image is scanned and pushed like the others. A separate asset `airgap-airflow-amd64.tar.gz` holds
   it. The production tarball is unchanged.
6. Docs: AGENTS.md / README describe the image, the new asset, the sandbox flow without the internal registry, and a
   short "moving the corporate Airflow from 2.10 to 3" section.

## Non-goals

- Migrating the corporate Airflow (the user's project; we only make the DAGs ready and document it).
- Hardening Airflow 2.x (cannot reach 0) or the full (non-slim) 3.4.1 image.
- Production Airflow concerns (executors, HA, external DB). The sandbox uses `airflow standalone`.

## Anti-goals

- DAGs that work on 3.4.1 but break on the corporate 2.10 (or the reverse).
- Hiding findings (no ignore files, no deleting package metadata of a package that stays).
- Changing what production runs.

## Approaches

1. **Slim 3.4.1 + pinned setuptools** (chosen): one finding, half the size, no add-ons we don't use.
2. Full 3.4.1, remove or upgrade `ray`: 7 findings, twice the size. Rejected.
3. Build Airflow from pip on our own base: more work, no gain. Rejected.

## Decisions (my calls, stated to the user)

- Separate asset `airgap-airflow-amd64.tar.gz`, following the DefectDojo pattern, because production never loads it.
- `make scan` scans the Airflow image only when it is loaded locally, the same rule as the DefectDojo images
  (prints a skipped line otherwise). `make scan-airflow` called explicitly fails when the image is missing.
- `.env.example` leaves `AIRFLOW_IMAGE` commented out so the release's `IMAGE_TAG` pin selects the hardened image.
  The docs tell r4/r5 users to remove an explicit `AIRFLOW_IMAGE=apache/airflow:2.10.5`.
- CI: the Airflow image gets its own build-and-scan job (like `defectdojo-images`), so a new Airflow CVE fails only
  that job.

## Left to the builder

- How the admin password reaches the simple auth manager (for example by writing the passwords file from
  `AIRFLOW_ADMIN_PASSWORD` at container start).
- The exact health check: the body of `/api/v2/monitor/health` decides health, not the HTTP code.
- Whether `airflow.sdk.BaseHook` / `airflow.sdk.Variable` (3.x) or other APIs are the right Airflow 3 calls; prove them
  with the task run.
