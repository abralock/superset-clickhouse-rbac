# DefectDojo 3.6 with Keycloak Sign-in Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run the test DefectDojo on 3.6.201 with "Login with Keycloak", with access decided by Keycloak groups, while the sync keeps working against 2.40 and 3.6.

**Architecture:** A Django app `dojo_keycloak`, baked into our DefectDojo image and wired in through `local_settings.py`, subclasses `mozilla-django-oidc`. It stores which Keycloak identity owns an account and which memberships it granted. The sync and the seed detect the DefectDojo generation from API responses.

**Tech Stack:** DefectDojo 3.6.201 (Django 5.2.20, Python 3.14), mozilla-django-oidc 5.0.2, Keycloak 26.4, PostgreSQL 17, Docker Compose, pytest (repo tests), Django test runner (add-on tests).

**Spec:** `docs/superpowers/specs/2026-12-25-defectdojo-3-keycloak-design.md`

## Global Constraints

- DefectDojo version: exactly `3.6.201`, both images, `linux/amd64` only.
- Never edit DefectDojo's own source files; use `local_settings.py`, `EXTRA_URL_PATTERNS`, template dirs, signals.
- Gate: Trivy 0.77.0, `--ignore-unfixed`, HIGH/CRITICAL = 0. No `.trivyignore`. No new packages beyond `mozilla-django-oidc==5.0.2`.
- Sync code (`airflow/dags/dd_sync/`) stays Python 3.8 compatible, standard library + `requests` only.
- Keycloak sign-in is off unless `DD_KEYCLOAK_ENABLED=true`.
- `is_superuser` is never granted from Keycloak. Accounts are never matched by username or email.
- AGENTS.md §4.4 invariants stay untouched.
- Never touch the running `repo-scan-dashboard` containers or volumes. The Docker VM has 8 GB, mostly used: locally run only the DefectDojo + Keycloak subset, under `docker compose -p dd36` with other ports. The full stack runs in CI.
- Commit as `2835194+abralock@users.noreply.github.com`. Never push or open a PR without the user's go-ahead (Task 8).

## Facts found while planning

- Stock `defectdojo-django:3.6.201` has 5 fixable HIGH, all in pip's vendored copies; removing pip gives 0 (probed). Stock nginx has 0.
- `mozilla-django-oidc` does **not** check `iss` or `aud`, sets no HTTP timeout, and its `get_user()` accepts deactivated accounts. We must do all three.
- DefectDojo creates an API token when someone merely opens the API key page. v2 and v3 both read the DRF `Token` table, so blocking the `Token` save covers both.
- On a fresh database DefectDojo loads a schema snapshot, then runs `migrate`; the add-on's migration is applied there.

## File Structure

```
docker/defectdojo/Dockerfile                    modify: 3.6.201, add-on, remove pip, drop the tagulous patch
docker/defectdojo/requirements-security.txt     rewrite: reviewed-for 3.6.201, one line: mozilla-django-oidc
docker/defectdojo/keycloak/local_settings.py    copied to /app/dojo/settings/local_settings.py
docker/defectdojo/keycloak/dojo_keycloak/       copied to /app/dojo_keycloak
    apps.py          app config: URLs, token guard
    conf.py          reads DD_KEYCLOAK_*, validates, activate(settings)
    group_map.py     parse the mapping file (no Django models)
    models.py, migrations/0001_initial.py   KeycloakIdentity, KeycloakGrant
    access.py        apply groups to an account
    backend.py       token checks, account link
    views.py, urls.py, middleware.py, signals.py
    templates/dojo/login.html, templatetags/keycloak_login.py
docker/defectdojo-nginx/Dockerfile              modify: version
tests/defectdojo/keycloak/                      add-on tests (mounted, not in the image)
tests/defectdojo/run_keycloak_tests.sh          runs them in the image with a throwaway Postgres
tests/defectdojo/Dockerfile.unittests           overlay: DefectDojo's own tests on any image
keycloak/realm.json, keycloak/groups.yaml       test realm and mapping
docker-compose.keycloak.yml                     test Keycloak + the DD_KEYCLOAK_* variables
tests/integration/test_keycloak_login.py        sign-in against a real Keycloak
airflow/dags/dd_sync/{defectdojo,sync}.py, defectdojo/seed.py, tests/…   both DefectDojo generations
```

## Review Focus

1. **Keycloak is unreachable or slow when someone signs in:** back to the login page with "Keycloak is not available, try again or use a local login" within 10 seconds, never a 500. (Task 3)
2. **The sign-in is replayed, double-clicked or opened from a stale tab** (state missing from the session): login page with "Sign-in expired, please try again", not a 400 page. (Task 3)
3. **The operator breaks the mapping file while DefectDojo runs:** sign-in is refused with a logged error; existing access is not changed. (Task 3)
4. **Keycloak sends groups as full paths** (`/dojo-payments`, its mapper's default): they match `dojo-payments`. (Task 2)
5. **A Keycloak user tries to give themselves a password** (change password, forgot password), which would avoid Keycloak: not possible. (Task 4)

---

### Task 1: Hardened images on 3.6.201 and DefectDojo's own tests

**Files:**
- Modify: `docker/defectdojo/Dockerfile`, `docker/defectdojo/requirements-security.txt`, `docker/defectdojo-nginx/Dockerfile`, `docker-compose.defectdojo.yml`, `tests/defectdojo/run_unittests.sh`, `.github/workflows/defectdojo-unittests.yml`
- Create: `tests/defectdojo/Dockerfile.unittests`
- Delete: `tests/defectdojo/decode_vcr_cassettes.py` (3.6 has re-recorded cassettes), `tests/fixtures/defectdojo-unittest-baseline-2.40.3.txt`

**Interfaces:**
- Produces: image `repo-scan-defectdojo` on 3.6.201 without pip; `run_unittests.sh IMAGE OUTFILE [LABEL…]` unchanged in use.

- [ ] **Step 1:** Set `DEFECTDOJO_VERSION=3.6.201` in both Dockerfiles. Replace the requirements file with a header (`# reviewed-for: 3.6.201`), one pin `mozilla-django-oidc==5.0.2`, and a comment that 3.6.201 needs no security pins. Keep the version guard, `apt-get upgrade`, `manage.py check` and `makemigrations --check --dry-run`. Remove the tagulous patch, its serializer check and the `/tmp/wheels` removal.
- [ ] **Step 2:** After `pip check`, remove pip (`pip uninstall -y pip`) with a comment naming the 5 findings (msgpack CVE-2026-114613 and GHSA-6v7p-g79w-8964, setuptools CVE-2025-47273, urllib3 CVE-2026-97687 and CVE-2026-97689, all vendored inside pip).
- [ ] **Step 3:** Compose: rename the volumes to `dd36_postgres` and `dd36_media`, so an existing 2.40 volume is neither opened nor migrated. Compare services and entrypoints with `docker-compose.yml` of tag 3.6.201 and adopt what 3.6 needs. Allow `DD_KEYCLOAK_*` to be added by a later compose file.
- [ ] **Step 4: Build and scan.** Run: `docker compose -p dd36 -f docker-compose.yml -f docker-compose.defectdojo.yml --profile defectdojo build dd-initializer defectdojo-nginx`, then `make scan-defectdojo`. Expected: exit 0, no findings. (Local Docker: if Trivy cannot export the image, scan a `docker save` tarball with `--input`.)
- [ ] **Step 5: Overlay.** `Dockerfile.unittests` takes `ARG BASE_IMAGE`; adds the source tag with `ADD --checksum=sha256:8ea334bd145ad4b008b0d83788d3b652ee5347f906bd936dd024f35e463d4fa0 https://github.com/DefectDojo/django-DefectDojo/archive/refs/tags/3.6.201.tar.gz`; copies `unittests/`, `tests/`, `docs/`, `docker/`, `requirements-dev.txt` into `/app` (never `dojo/`); restores pip with `python -m ensurepip`; installs `requirements-dev.txt`. `run_unittests.sh` builds it on the given image, uses the environment of that tag's `docker-compose.override.unit_tests_cicd.yml` (memory broker, `DD_V3_FEATURE_LOCATIONS=False`, `DD_PRODUCT_GRADE_DEBOUNCE_SECONDS=0`, go-httpbin 2.18.3 with its digest) and runs `manage.py test unittests -v 2 --parallel`. Keep the existing documented choice of not setting `PYTHONWARNINGS=error`.
- [ ] **Step 6:** Run `tests/defectdojo/run_unittests.sh defectdojo/defectdojo-django:3.6.201 out/smoke.txt unittests.test_utils`. Expected: a `Ran N tests` line, N > 0. Point the workflow at 3.6.201 and `tests/fixtures/defectdojo-unittest-baseline-3.6.201.txt`. The full baseline is recorded in CI (Task 8).
- [ ] **Step 7: Start it.** `docker compose -p dd36 …` with `DD_PORT=8090`. Expected: `dd-initializer` exits 0; `curl -s -o /dev/null -w '%{http_code}' localhost:8090/login` prints 200; the admin signs in. Stop it again.
- [ ] **Step 8: Commit** `feat: DefectDojo images on 3.6.201`.

### Task 2: Add-on settings, mapping file, tables and access rules

**Files:**
- Create: `docker/defectdojo/keycloak/local_settings.py`, `dojo_keycloak/{__init__,apps,conf,group_map,models,access}.py`, `dojo_keycloak/migrations/0001_initial.py`
- Modify: `docker/defectdojo/Dockerfile` (copy the add-on, before the checks)
- Test: `tests/defectdojo/run_keycloak_tests.sh`, `tests/defectdojo/keycloak/test_conf.py`, `test_group_map.py`, `test_access.py`

**Interfaces:**
- Produces:
  - `conf.activate(ns: dict) -> None`: called as `activate(globals())` from `local_settings.py`. Always adds the app to `INSTALLED_APPS`; does the rest only when enabled.
  - `group_map.GroupMap` (frozen dataclass: `staff_groups: frozenset[str]`, `groups: dict[str, tuple[str, ...]]`) with `product_types_for(groups: Iterable[str]) -> set[str]` and `is_staff(groups: Iterable[str]) -> bool`; `group_map.load(path: str) -> GroupMap`, raises `GroupMapError`.
  - `models.KeycloakIdentity(user OneToOne related_name="keycloak_identity", issuer, sub, created)`, unique `(issuer, sub)`; `models.KeycloakGrant(identity FK related_name="grants", product_type FK)`, unique together. All FKs cascade.
  - `access.apply_groups(identity: KeycloakIdentity, groups: Iterable[str], group_map: GroupMap) -> None`

- [ ] **Step 1: Test runner.** `run_keycloak_tests.sh IMAGE` starts a throwaway network and `repo-scan-postgres`, mounts `tests/defectdojo/keycloak` at `/app/keycloak_tests` and runs `manage.py test keycloak_tests` with the add-on enabled (issuer `https://kc.example/realms/corp`, client `defectdojo`, a mounted sample map). It exits with the test result.
- [ ] **Step 2: Failing tests for `conf` and `group_map`:**

```python
REQUIRED = ["DD_KEYCLOAK_ISSUER", "DD_KEYCLOAK_CLIENT_ID", "DD_KEYCLOAK_CLIENT_SECRET", "DD_KEYCLOAK_GROUP_MAP"]
# for each: enabled and that variable empty -> ImproperlyConfigured whose text contains the variable name
# disabled: AUTHENTICATION_BACKENDS, MIDDLEWARE, LOGIN_EXEMPT_URLS unchanged; app still in INSTALLED_APPS
# enabled, issuer "https://kc.example/realms/corp/", internal URL "http://keycloak:8080/realms/corp":
assert ns["OIDC_OP_AUTHORIZATION_ENDPOINT"] == "https://kc.example/realms/corp/protocol/openid-connect/auth"
assert ns["OIDC_OP_TOKEN_ENDPOINT"] == "http://keycloak:8080/realms/corp/protocol/openid-connect/token"
assert ns["OIDC_OP_JWKS_ENDPOINT"] == "http://keycloak:8080/realms/corp/protocol/openid-connect/certs"
assert (ns["OIDC_RP_SIGN_ALGO"], ns["OIDC_USE_PKCE"], ns["OIDC_TIMEOUT"]) == ("RS256", True, 10)
assert ns["OIDC_RP_SCOPES"] == "openid email profile"

m = load(sample)   # the YAML example of the spec
assert m.product_types_for(["/dojo-payments", "other"]) == {"gateway", "billing", "fraud"}
assert m.is_staff(["dojo-admins"]) and not m.is_staff([])
# GroupMapError: missing file, invalid YAML, unknown top-level key, a group whose value is not a list of strings
```

- [ ] **Step 3:** Run `tests/defectdojo/run_keycloak_tests.sh <image>`. Expected: import errors. Implement both modules. `OIDC_VERIFY_SSL` is `DD_KEYCLOAK_CA_BUNDLE` or `True`; group names are compared without a leading `/`; an invalid file at start raises `ImproperlyConfigured` naming `DD_KEYCLOAK_GROUP_MAP`. `local_settings.py` is only the import and `activate(globals())`, so an operator with their own `local_settings.py` can add the same two lines.
- [ ] **Step 4: Failing tests for `apply_groups`:**

```python
# gateway, billing, fraud, storefront, loyalty, manual exist
apply_groups(ident, ["dojo-payments"], m); assert types(user) == {"gateway", "billing", "fraud"}
apply_groups(ident, ["dojo-retail"], m);   assert types(user) == {"storefront", "loyalty"}
apply_groups(ident, [], m);                assert types(user) == set()
# hand-granted "manual" survives every call; so does hand-granted "gateway" (no grant recorded for it)
# a group's line removed from the file: access it gave is withdrawn at the next call
# staff_groups: is_staff True, then False when the group is gone; is_superuser never changes
# map names a Product Type that does not exist: skipped, one WARNING with its name
```

- [ ] **Step 5:** Implement the models, `makemigrations dojo_keycloak`, and `apply_groups` in one transaction. A membership that already exists without a grant is left unrecorded.
- [ ] **Step 6:** Run the runner: all pass. Rebuild: `makemigrations --check` in the Dockerfile passes.
- [ ] **Step 7: Commit** `feat: Keycloak add-on settings, tables and group rules`.

### Task 3: Sign-in

**Files:**
- Create: `dojo_keycloak/{backend,views,urls}.py`, `templates/dojo/login.html`, `templatetags/keycloak_login.py`
- Modify: `dojo_keycloak/{apps,conf}.py`
- Test: `tests/defectdojo/keycloak/oidc.py` (helpers: RSA key, signed ID token, fake token and JWKS answers patched into `mozilla_django_oidc.auth.requests`), `test_signin.py`

**Interfaces:**
- Consumes: Task 2's `load`, `apply_groups`, `KeycloakIdentity`.
- Produces: `backend.KeycloakBackend(OIDCAuthenticationBackend)`; `backend.SignInRefused(SuspiciousOperation)` with `.message`; URL names `oidc_authentication_init` (`/oidc/authenticate/`) and `oidc_authentication_callback` (`/oidc/callback/`); session key `keycloak_signed_in_at` (epoch seconds).

- [ ] **Step 1: Failing tests** (each drives `/oidc/authenticate/` then `/oidc/callback/` with Django's test client):

```python
def test_first_signin_creates_linked_account():       # username, email, names; no usable password; identity (issuer, sub); groups applied; redirect to next
def test_second_signin_uses_sub_after_username_change():   # same account; username unchanged
def test_reused_username_with_new_sub_is_refused():
def test_existing_username_refused():                 # password account, superuser, password-less service account, different case ("Admin")
def test_deactivated_account_refused():
def test_deactivating_ends_open_session():            # is_active=False -> next page redirects to /login
def test_email_taken_keeps_old_email_and_warns():
def test_wrong_token_refused():                       # subTest: issuer, audience, nonce, signature key, alg HS256, expired
def test_missing_groups_claim_gives_no_access_and_warns():
def test_missing_preferred_username_or_sub_refused():
def test_keycloak_unreachable():                      # requests.ConnectionError and Timeout -> /login with the message of Review Focus 1, not 500
def test_unknown_state():                             # -> /login with "Sign-in expired, please try again"
def test_map_broken_at_runtime_refuses_and_keeps_access():
def test_external_next_url_ignored():                 # next=https://evil.example -> "/"
def test_authenticate_request_has_pkce_state_nonce(): # code_challenge_method=S256
def test_login_page_button():                         # enabled: configured text and /oidc/authenticate/?next=…; password form still present; disabled: absent
def test_password_login_still_works():
def test_only_signin_urls_are_public():               # anonymous /oidc/other -> /login
```

- [ ] **Step 2:** Run: they fail. Implement `KeycloakBackend`:
  - `authenticate`: return `None` unless a `nonce` was passed, so the password form can never start a code exchange.
  - `verify_token`: the library's checks, then `iss` equal to the issuer, `aud` containing the client id, and `azp` equal to the client id when present.
  - `get_userinfo`: return the verified ID token claims; no userinfo request.
  - `get_or_create_user`: look up `(issuer, sub)`; otherwise refuse if `username__iexact` exists, else create account and identity in one transaction; on `IntegrityError` look up once more, then refuse. Then refresh name and email, load the map from disk, `apply_groups`.
  - `get_user`: only active accounts.
- [ ] **Step 3:** Views: the callback turns `SignInRefused`, `SuspiciousOperation`, `requests.RequestException` and `jwt.PyJWTError` into a DefectDojo message and a redirect to the login page, logs the reason without tokens or secrets, and sets `keycloak_signed_in_at` on success. Refusal for an existing username says: `An account named "<username>" already exists in DefectDojo. Ask an administrator.` URLs are set as `settings.EXTRA_URL_PATTERNS` in `AppConfig.ready()` (settings cannot import URL modules), honouring `DD_URL_PREFIX`; only the two paths are login-exempt.
- [ ] **Step 4:** The login template extends `dojo/login.html` and passes `{{ block.super }}` through a filter that inserts the button after the closing `</form>`. The template directory goes first in `_DOJO_TEMPLATE_DIRS`, only when enabled.
- [ ] **Step 5:** Run the runner: all pass. **Commit** `feat: sign in to DefectDojo with Keycloak`.

### Task 4: 12-hour limit and no API tokens

**Files:**
- Create: `dojo_keycloak/{middleware,signals}.py`
- Modify: `dojo_keycloak/{apps,conf}.py`
- Test: `tests/defectdojo/keycloak/test_session_limit.py`, `test_api_token.py`

**Interfaces:**
- Consumes: `keycloak_signed_in_at`, `KeycloakIdentity`.
- Produces: `middleware.KeycloakSessionLimitMiddleware`, placed directly after `AuthenticationMiddleware`; `conf.MAX_SESSION_SECONDS = 43200`.

- [ ] **Step 1: Failing tests:**

```python
def test_active_session_ends_after_12_hours():   # a page every hour; at 11:59 -> 200, at 12:01 -> redirect to /login
def test_session_without_timestamp_is_ended():   # backend is KeycloakBackend, key missing
def test_local_login_not_limited():
def test_api_with_expired_session_is_refused():  # /api/v2/users/ -> 401 or 403
def test_linked_account_cannot_get_token():      # key page GET and POST -> 403, Token count 0
def test_admin_cannot_create_token_for_linked_account():   # Token.objects.create -> PermissionDenied
def test_session_api_works_for_linked_account(): # GET /api/v2/product_types/ -> 200, only their types
def test_local_account_token_works_v2_and_v3():
def test_linked_account_cannot_set_password():   # change_password and password_reset leave it without a usable password
```

- [ ] **Step 2:** Run: they fail. Implement: the middleware logs the user out and lets the request continue as anonymous; a `pre_save` receiver on DRF's `Token` raises `django.core.exceptions.PermissionDenied` for a user with a `keycloak_identity`. The token guard stays registered while the add-on is disabled.
- [ ] **Step 3:** Run the runner: all pass. Run the overlay for `unittests.test_apiv2_user unittests.test_rest_framework` on our image with Keycloak off; compare with upstream: no new failures.
- [ ] **Step 4: Commit** `feat: limit Keycloak sessions and refuse their API tokens`.

### Task 5: Sync and seed on both DefectDojo generations

**Files:**
- Modify: `airflow/dags/dd_sync/defectdojo.py:71-84`, `airflow/dags/dd_sync/sync.py:130-148`, `defectdojo/seed.py`
- Test: `tests/unit/fake_defectdojo.py`, `tests/unit/test_defectdojo_client.py`, `tests/unit/test_sync.py`; `tests/integration/{dd,test_e2e_sync,test_seed,test_defectdojo_smoke}.py`

**Interfaces:**
- Produces: `DefectDojoClient.sees_everything() -> bool` replacing `has_global_role()` everywhere; in `tests/integration/dd.py`: `is_v3(dd) -> bool`, `grant_everything(dd, uid)`, `revoke_everything(dd, uid)`, `grant_product_type(dd, uid, pt_id) -> None`, `revoke_product_type(dd, uid, pt_id) -> None`.

- [ ] **Step 1: Failing unit tests.** Add `fake.v3` (profile holds only `user` and `user_contact_info`) and `fake.is_staff`:

```python
# 3.x: staff -> True; superuser -> True; neither -> False
# 2.40: staff with global_role None -> False   (staff does not see everything on 2.40)
# 2.40: staff with the global_role key absent but product_member present -> False
# full sync as a non-staff 3.x user: deleted Product's findings kept; warning contains "staff"
# full sync as staff on 3.x: they are tombstoned
```

- [ ] **Step 2:** Run `make test-unit`: they fail. Implement: a response is 3.x when neither `global_role` nor `product_member` is in it. The warnings become: `the DefectDojo sync user does not see every product; findings in products it cannot see are never tombstoned — give it global Reader (DefectDojo 2.x) or staff status (3.x)` and the matching hint in the second one. Update the tests that match the old text.
- [ ] **Step 3:** Run `make test-unit`: all pass on Python 3.8.
- [ ] **Step 4:** Seed: a 404 on `GET roles/` means 3.x. There, `dd_sync` is patched to `is_staff: true` and the managers are added to `authorized_users` of their Product Types, keeping existing members. 2.40 behaviour is unchanged.
- [ ] **Step 5:** Integration tests use the new helpers instead of `global_roles/` and `product_type_members/`; adapt page paths and forms in the smoke test to 3.6. A dashboard link `/finding/<id>` must still open the finding.
- [ ] **Step 6:** Against the local `dd36` DefectDojo: seed twice (second run creates 0) and run the smoke and seed tests. Expected: pass. **Commit** `feat: sync and seed work with DefectDojo 2.40 and 3.6`.

### Task 6: Test Keycloak and a real sign-in

**Files:**
- Create: `docker-compose.keycloak.yml`, `keycloak/realm.json`, `keycloak/groups.yaml`, `tests/integration/test_keycloak_login.py`
- Modify: `Makefile`, `.env.example`

**Interfaces:**
- Consumes: everything above.
- Produces: `make keycloak-up`, `make keycloak-down`; users `kc_payments`, `kc_retail`, `kc_admin`, `kc_nogroup`.

- [ ] **Step 1:** Compose: `quay.io/keycloak/keycloak:26.4`, `start-dev --import-realm`, on `127.0.0.1:${KEYCLOAK_PORT:-8180}`, `KC_HOSTNAME=http://localhost:${KEYCLOAK_PORT:-8180}`, `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`. The same file adds the `DD_KEYCLOAK_*` variables and the read-only mapping file to every DefectDojo Django service (all load the settings), with internal URL `http://keycloak:8080/realms/defectdojo`.
- [ ] **Step 2:** Realm `defectdojo`: confidential client `defectdojo`, standard flow only, PKCE S256 required, redirect URI `http://localhost:${DD_PORT}/oidc/callback/`, "Group Membership" mapper to claim `groups` in the ID token; groups `dojo-payments`, `dojo-retail`, `dojo-admins`; the four users. Secret and passwords come from `.env` through Keycloak's import placeholders (`DD_KEYCLOAK_CLIENT_SECRET`, `KEYCLOAK_DEMO_PASSWORD`, `KEYCLOAK_ADMIN_PASSWORD`); none are in the file. `groups.yaml` is the spec's example.
- [ ] **Step 3:** `make keycloak-up` waits for the realm's discovery URL, then recreates the Django services. `make keycloak-down` removes Keycloak and restarts them without the variables.
- [ ] **Step 4: Integration tests** (plain `requests`: follow the redirect, submit Keycloak's form; skipped when `DD_KEYCLOAK_ENABLED` is not set; the runner needs host networking because the issuer is on localhost):

```python
# kc_payments -> {"gateway","billing","fraud"}; kc_retail -> {"storefront","loyalty"}; kc_nogroup -> set()
# kc_admin -> every Product Type, is_staff and not is_superuser
# move kc_payments to dojo-retail through Keycloak's admin API, sign in again -> retail only; move back
# kc_payments opens the API key page -> 403
```

- [ ] **Step 5:** Run them against the local `dd36` stack: pass. Then look at it in a real browser: login page with the button (screenshot), sign in as `kc_payments`, open a finding, sign out. Stop the Keycloak container: the admin's local login works, and the Keycloak button returns to the login page with the message.
- [ ] **Step 6: Commit** `feat: test Keycloak for the demo`.

### Task 7: CI, release and documentation

**Files:**
- Modify: `.github/workflows/{ci,defectdojo-unittests,release}.yml`, `AGENTS.md`, `README.md`, `docs/MANUAL_SETUP.md`, `.env.example`, `Makefile` comments

- [ ] **Step 1: CI.** Job `defectdojo-images` also runs `run_keycloak_tests.sh`. The main job adds, after the integration tests, `make keycloak-up` and `test_keycloak_login.py`. A new job `sync-defectdojo-2-40` runs the stack with `DD_DJANGO_IMAGE` and `DD_NGINX_IMAGE` set to the `6.1.0-r7` images, then seed, full sync, `make rbac verify` and `test_e2e_sync.py`, for as long as the company runs 2.40.
- [ ] **Step 2: Release.** The deploy bundle includes `docker-compose.keycloak.yml` and `keycloak/`. The image list and tarballs stay the same.
- [ ] **Step 3: AGENTS.md.** §1 to §3 versions and files; §5 a new part "Keycloak sign-in for DefectDojo": settings, mapping file, the request for the Keycloak team (confidential client, standard flow, PKCE S256, redirect URL `https://<defectdojo>/oidc/callback/`, groups mapper into the ID token), `DD_SECURE_PROXY_SSL_HEADER=True` behind a TLS proxy, an own `local_settings.py` must keep the two lines, and the known limits from the spec; the sync account on 3.x (staff) and 2.40 (global Reader); new volumes and that r7 images stay the way to test 2.40; §7 variables; §8 image changes, the overlay and the bump procedure; §9 one row per refusal message. Remove statements that are no longer true (tagulous patch, 2.40.3 baseline).
- [ ] **Step 4:** README, MANUAL_SETUP and `.env.example` to match. Check: `grep -rn "2\.40\.3" --include='*' . --exclude-dir=.git --exclude-dir=superpowers` shows only lines about the corporate version or r7.
- [ ] **Step 5:** `make test-unit`, `make scan-repo` (no secrets found), `make scan-defectdojo`: pass. **Commit** `docs: DefectDojo 3.6 and Keycloak sign-in`.

### Task 8: Full verification in CI

- [ ] **Step 1:** Ask the user before pushing: the repository is public and this publishes the branch.
- [ ] **Step 2:** Push, run `defectdojo-unittests` by hand with `record_baseline=true`, commit its result as `tests/fixtures/defectdojo-unittest-baseline-3.6.201.txt`.
- [ ] **Step 3:** Open the PR. Expected: every job green: gates, unit tests against the baseline (no new failing id), end to end with 3.6 including `RLS verification PASSED` and the Keycloak tests, and the 2.40 job.
- [ ] **Step 4:** Report to the user. Merging and releasing only when they ask.
