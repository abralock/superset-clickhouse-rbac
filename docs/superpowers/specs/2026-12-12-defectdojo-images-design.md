# Hardened DefectDojo images in the air-gap bundle: design

Date: 2026-12-12. Status: for approval (builder check done).

## Intent

Ship DefectDojo 2.40.3 as two hardened images that we build, scan and publish ourselves, next to the four existing
ones. The user wants it **easy** (one download holds everything a test machine needs, with no dependency on the
corporate internal registry) and **under their control** (they decide which DefectDojo version and which patches go
in).

Today (v6.1.0-r4) the test DefectDojo in `docker-compose.defectdojo.yml` runs on the upstream images
`defectdojo/defectdojo-django:2.40.3` and `defectdojo/defectdojo-nginx:2.40.3`, or on copies from the internal
registry (`DD_DJANGO_IMAGE`, `DD_NGINX_IMAGE`). The upstream images cannot enter the air gap: the corporate scanner
blocks any image with fixable vulnerabilities, and a Trivy scan (`--ignore-unfixed --severity HIGH,CRITICAL`) finds:

| Image | Fixable HIGH/CRITICAL | Where |
|---|---|---|
| `defectdojo/defectdojo-django:2.40.3` | 530 (34 CRITICAL) | 423 Debian 12 OS packages; 107 Python packages |
| `defectdojo/defectdojo-nginx:2.40.3` | 48 (4 CRITICAL) | all Alpine OS packages |

The 107 Python findings include upgrades that cross minor or major versions: Django 5.1.2 → 5.2.x,
urllib3 1.26.18 → 2.x, Pillow 11.0.0 → 13.x, oauthlib 3.2.2 → 4.x, cryptography 43 → 49, pyOpenSSL 24 → 26,
lxml 5 → 6, djangorestframework 3.15 → 3.18, plus GitPython, PyJWT, sqlparse, asteval, certifi, setuptools.
Some of those can break DefectDojo. The scan lists every package; the builder takes the exact list from a fresh
scan at build time, not from this table.

## Goals

1. Two new images, `ghcr.io/abralock/repo-scan-defectdojo` (from `defectdojo-django`) and
   `ghcr.io/abralock/repo-scan-defectdojo-nginx` (from `defectdojo-nginx`), each with **0 fixable HIGH/CRITICAL**
   findings, under the same gate as the other images (`make scan`, CI, release).
2. **Still DefectDojo 2.40.3**, the version the corporate network runs, so a test on it predicts production.
3. **Proven not broken**: DefectDojo's own unit test suite, our end-to-end sync tests, and a new UI smoke test
   pass on the hardened image (details under Testing).
4. The version is **one build setting** (`DEFECTDOJO_VERSION`, default `2.40.3`) the user controls.
5. The test compose file uses the hardened images **by default**; the `DD_DJANGO_IMAGE` / `DD_NGINX_IMAGE`
   overrides from r4 keep working (internal registry route).
6. The release attaches them for the air gap, and the docs (AGENTS.md, README) describe them.

## Non-goals

- **Airflow.** Airflow 2.10.5 cannot reach 0: Airflow's own CVEs are fixed only in 2.11.1 or 3.x, and the Werkzeug
  fix needs a version Airflow 2.x does not support. Airflow stays on the internal-registry route (`AIRFLOW_IMAGE`).
- **Replacing the corporate DefectDojo.** These images are for test machines. No production concerns (HTTPS,
  backups, high availability, upgrades of a long-lived DefectDojo database) are in scope.
- **Kubernetes / the corporate Helm chart.** The images are run only through `docker-compose.defectdojo.yml` on
  test machines. Keeping upstream's entrypoints means Helm would probably work, but it is not tested.
- **Another DefectDojo version** (the newest release) and **arm64 builds**: upstream publishes amd64 only, and
  the air gap is amd64.
- **Changing DefectDojo's code or configuration** beyond what an upgraded library forces.

## Anti-goals (a failure even if it technically works)

- An image that passes the scanner but breaks DefectDojo (a page that errors, a parser that no longer imports, a
  background task that fails). Passing the scan by breaking the product is worse than not shipping.
- Getting to 0 by hiding findings: no Trivy ignore files, no allowlists, no deleting package metadata so the scanner
  cannot see a vulnerable package that is still there.
- Changing what the existing four images, the sync, or production deployments do.

## Constraints

- Same scan rule as the existing images: `trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed
  --exit-code 1`, Trivy 0.77.0 (as in `Makefile` / `ci.yml` / `release.yml`). Findings with no fix available
  are reported but do not fail the build, as for the Superset image (AGENTS.md §8). Confirmed by the user
  (2026-12-12): the corporate scanner blocks only **fixable** vulnerabilities.
- Non-root at runtime: keep upstream's uid 1001 (both images run as 1001 today).
- Keep upstream's entrypoints and scripts (`/entrypoint-uwsgi.sh`, `/entrypoint-initializer.sh`,
  `/entrypoint-celery-*.sh`, `/wait-for-it.sh`, `/entrypoint-nginx.sh`): the compose file and the corporate Helm
  chart call them.
- Base facts: the django image is Debian 12 with Python 3.11.9 and packages in `/usr/local/lib/python3.11/site-packages`,
  pip 24.0, no compiler; the app is in `/app` with `requirements.txt`, `unittests/` (DefectDojo's test suite)
  and `unit-tests.sh`. The nginx image is Alpine.
- Building happens in GitHub Actions with internet access; nothing is built inside the air gap.
- CI job timeout is 90 minutes today; the existing job already uses most of it.

## Approaches considered

1. **Patch the official 2.40.3 images** (chosen by the user): `FROM` the upstream image, upgrade OS packages,
   upgrade only the vulnerable Python packages, gate on the scan, prove with tests. Stays on 2.40.3; same technique
   as the hardened Superset image. Risk: library jumps such as Django 5.1 → 5.2.
2. **Package the newest DefectDojo release:** far fewer findings, but no longer the version production runs, so a
   passing test proves less. Rejected.
3. **Rebuild 2.40.3 from source with updated requirements:** the same library risk plus more work; only gains an
   arm64 build, which the air gap does not need. Rejected.

## Design

### Images

`docker/defectdojo/Dockerfile` (django image):

- `ARG DEFECTDOJO_VERSION=2.40.3`, `FROM defectdojo/defectdojo-django:${DEFECTDOJO_VERSION}`, `USER root`.
- `apt-get update && apt-get upgrade -y`, then clean the apt lists (as in `docker/superset/Dockerfile`).
- `pip install` the upgraded Python packages from `docker/defectdojo/requirements-security.txt`. Each line
  carries a comment naming the CVEs it fixes, like `docker/superset/requirements-security.txt`. Exact pins.
- Build-time checks that fail the build:
  - `pip check` (no broken dependency constraints);
  - `python manage.py check` (Django system checks);
  - `python manage.py makemigrations --check --dry-run` (the upgraded libraries do not require new database
    migrations; if one does, that is a finding to resolve, not to suppress);
  - the installed DefectDojo version equals `DEFECTDOJO_VERSION` (read from `dojo/__init__.py`), so a version bump
    without reviewing the pins fails loudly.
  These need settings that work without a database (for example a dummy `DD_SECRET_KEY` and
  `DD_DATABASE_URL`); the builder finds what `check` and `makemigrations` require.
- `USER 1001` at the end.

`docker/defectdojo-nginx/Dockerfile`: `ARG DEFECTDOJO_VERSION=2.40.3`,
`FROM defectdojo/defectdojo-nginx:${DEFECTDOJO_VERSION}`, `USER root`, `apk upgrade --no-cache`, `USER 1001`.

**When an upgrade breaks DefectDojo (my call):** small code patches to DefectDojo are allowed when an upgraded
library forces them (a renamed import, a changed call signature), done the same way as the pillow patch in
`docker/superset/Dockerfile`: the Dockerfile asserts the exact upstream line before replacing it, so a version
bump fails loudly, and AGENTS.md §8 lists every patch with its reason. **Not allowed:** new database migrations
or any other change to DefectDojo's database schema, because the test DefectDojo must keep the schema of the
corporate 2.40.3. If a vulnerable package cannot be upgraded without a schema change or a large patch, **stop and
report to the user** with the package, the CVEs and what breaks. Do not ship, and do not suppress.

**Feasibility first (my call):** the riskiest jump is Django 5.1 → 5.2 (Django 5.1 is out of support, so its fixes
exist only in 5.2.x, and DefectDojo 2.40.3 never shipped on 5.2). The plan's first task is a spike: build the
hardened django image and run DefectDojo's unit tests on it, before any CI, release or docs work. If the spike
hits the stop condition above, the work stops there and goes back to the user.

### Where they plug in

- `Makefile`: a separate list `DD_IMAGES = repo-scan-defectdojo repo-scan-defectdojo-nginx`. `make scan` scans
  both lists; `make save` keeps saving only `IMAGES` (the production tarball), and a new `make save-defectdojo`
  writes `airgap-defectdojo-amd64.tar.gz`.
- `docker-compose.defectdojo.yml`: defaults become
  `DD_DJANGO_IMAGE=${IMAGE_REGISTRY}/repo-scan-defectdojo:${IMAGE_TAG}` and
  `DD_NGINX_IMAGE=${IMAGE_REGISTRY}/repo-scan-defectdojo-nginx:${IMAGE_TAG}` with `build:` sections pointing at
  the two Dockerfiles, so `docker compose ... build` builds them like the other images. `.env.example` shows the new
  defaults.
- `ci.yml` (my call): a **separate job** `defectdojo-images` builds and scans the two images, so a newly
  published DefectDojo CVE shows up as that job failing, not as the existing job failing on unrelated changes.
  The existing job builds the two images too (it needs them for the end-to-end step, which now runs on them) but
  its scan step keeps scanning only the four production images.
- `release.yml`: the matrix gains the two images with **amd64 only** (a per-entry platforms value; the other four
  stay amd64 + arm64). Same scan gate before push. Tags `:<release>` and `:latest`.
- **Air-gap assets (my call):** the two images go into a **separate** file, `airgap-defectdojo-amd64.tar.gz`, and
  `SHA256SUMS` covers it. A production install keeps downloading only `airgap-images-amd64.tar.gz` (unchanged,
  918 MB); a test machine loads both. Reason: about 1 GB that production never needs, and production must never
  start a test DefectDojo by accident.

### Testing

All three must pass on the hardened image; the first also runs on the upstream image as the baseline.

1. **DefectDojo's own unit tests** (`python manage.py test unittests`, as `/app/unit-tests.sh` runs them, against a
   Postgres from our `repo-scan-postgres` image). Run on the upstream 2.40.3 image and on the hardened image; the
   hardened image must have **no failures or errors that the upstream image does not also have**. Runs as a
   separate CI workflow (its own timeout, for example 120 minutes) so the existing job keeps its budget. **When
   (my call):** on pull requests that change `docker/defectdojo/**` or `docker/defectdojo-nginx/**`, on
   `workflow_dispatch`, and weekly. The upstream baseline (the list of tests failing on the upstream image) is
   recorded once in the repo (`tests/fixtures/`) and recomputed only when `DEFECTDOJO_VERSION` changes. The
   builder measures the runtime and records it.
2. **Existing end-to-end tests**: `make defectdojo-up defectdojo-seed sync-full rbac verify test-integration`
   on the hardened images (unchanged step, new default images).
3. **New UI smoke test** (`tests/integration/test_defectdojo_smoke.py`), against the running test DefectDojo:
   - log in through the web login form as a seeded user;
   - every main page answers 200 without a server error: dashboard, product type list, product list, one product,
     one engagement, one test, finding list, one finding, the close-finding form;
   - import a small sample scan report through `POST /api/v2/import-scan/` (a format DefectDojo 2.40 parses, with
     the file under `tests/fixtures/`); the findings appear (this exercises the parsers and Celery);
   - mark one finding false positive **through the UI form**, exactly as a manager would, then confirm through the
     API that it is `false_p=true`;
   - same safety guard as the other DefectDojo-mutating tests: refuses to run unless the `DD_API_URL` host is
     `defectdojo-nginx`.

### Release consistency (my call)

`release.yml` rebuilds the images instead of promoting the ones CI tested. For these two images that is
acceptable because every Python package in `requirements-security.txt` is pinned exactly, so the release build gets
the same Python code CI tested; only Debian/Alpine patch-level packages can differ, and the scan gate still runs
before push. The release does not rerun the tests.

### Docs

AGENTS.md: §2 (containers; DefectDojo images now shipped as test images), §3 (layout), §5 (air-gap test option A
now loads `airgap-defectdojo-amd64.tar.gz`; internal registry becomes the alternative), §7 (`DD_*_IMAGE` defaults),
§8 (what was changed and why for the two images, and the version-bump procedure). README: images table, air-gap
steps. Release notes for the next release.

## Left to the builder

- The exact upgrade pins (from a fresh scan, lowest fixed version that keeps `pip check` and the tests green).
- How to give `manage.py check` / `makemigrations` the settings they need at build time.
- The sample scan report format and file.
- Whether DefectDojo's unit tests need extra services (Redis, Celery) or settings to run in CI.

## Open after this work

- Release `v6.1.0-r5` (user's decision after merge).
- Bumping DefectDojo later: change `DEFECTDOJO_VERSION`, rebuild, rescan, review `requirements-security.txt`, rerun
  the three test sets.
