# DefectDojo 3.6 with Keycloak sign-in (test setup): design

Date: 2026-12-25. Status: for approval (builder check done).

## Intent

The company signs people in with Keycloak and wants that for DefectDojo, on a current DefectDojo version. Open-source
DefectDojo 3.0 (June 2026) moved all single sign-on to the paid Pro edition, so we add the sign-in ourselves.

This step proves it on the **test DefectDojo** of this repository, starting from an **empty database**. Upgrading the
corporate DefectDojo (2.40, real data) is a separate, later project that uses what this one proves.

## Facts this rests on (read from source, DefectDojo tag 3.6.201; nothing has been run yet)

- 3.x has no SSO code and no `REMOTE_USER` login. `AUTHENTICATION_BACKENDS` is only Django's `ModelBackend`.
- Extension points exist: `dojo/settings/settings.py` includes an optional `local_settings.py`; `dojo/urls.py` adds
  `settings.EXTRA_URL_PATTERNS`; template directories are a list that later settings can change.
- 3.x open source has no roles. Access to a Product Type or Product is membership of its `authorized_users`; a member
  can view **and edit**. `is_staff` sees and edits everything and can delete. `is_superuser` can do everything.
- `/api/v2/user_profile/` no longer returns `global_role`; its `user` object has `is_staff` and `is_superuser`.
- `/api/v2/global_roles/` and `/api/v2/product_type_members/` are gone from open source. `/api/v2/product_types/`
  exposes `authorized_users`.
- API lists answer 400 to unknown query parameters (since 3.5.400). `related_fields`, `o`, `limit`, `offset` and
  `test__engagement__product` are accepted.
- Django 5.2.20, Python 3.14. Upstream publishes `defectdojo-django:3.6.201` for amd64 and arm64.
- DefectDojo treats an account without a usable password as an SSO account.

## Goals

1. Our two DefectDojo images on **3.6.201**, 0 fixable HIGH/CRITICAL, same gate as today.
2. "Login with Keycloak" on the DefectDojo login page, working against a real Keycloak in the test setup.
3. Keycloak groups decide which Product Types a person can open, and who is staff.
4. A local admin account keeps working when Keycloak is down.
5. The sync works against **both** 2.40 (corporate, today) and 3.6 (test), with the dashboard and its row-level
   security unchanged.
6. Keycloak sign-in is **off** unless configured; without it the image behaves like plain DefectDojo.

## Non-goals

- Migrating any existing DefectDojo database, corporate or demo.
- Keycloak sign-in for Superset or Airflow.
- Restoring read-only roles in DefectDojo 3.x.
- Single logout: logging out of DefectDojo does not log out of Keycloak.

## Anti-goals

- Editing DefectDojo's own source files. The add-on uses the extension points only, so upgrades stay cheap.
- A Keycloak user taking over a local account.
- Breaking the sync for the corporate 2.40.

## Approaches

| Approach | Trade-off |
|---|---|
| **A. Small add-on on `mozilla-django-oidc` 5.0.2 (recommended)** | One maintained library (Django 5.2, Python 3.14, needs only packages DefectDojo already has). We write the button, the account link, the group rules and one small table |
| B. Restore the SSO code removed in 3.0 (`dojo/sso`, 2.58.4, BSD) | About 860 lines, mostly for providers not used here; it relies on the role tables 3.x no longer consults; adds `social-auth-*` and its database tables |
| C. A login proxy (oauth2-proxy) in front | One more service; 3.x no longer reads a username header, so an add-on is needed anyway; API clients must bypass the proxy |

Upgrading only to 2.58.4 (last 2.x, SSO built in) was also considered; it is a line with no newer releases found, and
the user asked for the new version.

## Design

### Images
Bump `DEFECTDOJO_VERSION` to 3.6.201 in both Dockerfiles, following AGENTS.md §8 "Bumping the DefectDojo version":
rescan the upstream image, review every pin, and drop pins and patches 3.6 makes unnecessary (the tagulous patch: 3.6
ships tagulous 2.2.3). Images stay amd64 only.

The 3.6.201 release image no longer contains DefectDojo's unit tests. The test runner therefore takes `unittests/` and
the development requirements from the 3.6.201 source tag and adds them, for testing only, on top of both the upstream
and our image. The new baseline is recorded that way from the upstream image.

### Add-on (`docker/defectdojo/keycloak/`)
A Python package baked into the image, plus a `local_settings.py` that activates it when `DD_KEYCLOAK_ENABLED=true`.

Settings: `DD_KEYCLOAK_ENABLED`, `DD_KEYCLOAK_ISSUER` (realm URL as the browser sees it), `DD_KEYCLOAK_INTERNAL_URL`
(optional: realm URL the server uses, if it differs), `DD_KEYCLOAK_CLIENT_ID`, `DD_KEYCLOAK_CLIENT_SECRET`,
`DD_KEYCLOAK_CA_BUNDLE` (optional), `DD_KEYCLOAK_BUTTON_TEXT`, `DD_KEYCLOAK_GROUP_MAP` (path to the mapping file).
If it is enabled and a required value is missing or the mapping file is invalid, DefectDojo refuses to start and names
the setting.

Sign-in: authorization code flow with PKCE, state and nonce; confidential client; ID token signature (RS256), issuer
and audience are checked. Only the sign-in, callback and existing exempt URLs are reachable without a login.

Accounts:
- The add-on has its own small table (with a migration) that links a Keycloak identity (`issuer` + `sub`, which never
  changes) to a DefectDojo account. Later sign-ins use only that link, so renaming or reusing a Keycloak username never
  hands over an account.
- First sign-in creates the account, named after `preferred_username`, without a password, and stores the link. If an
  account with that username already exists (any kind: local admin, sync, service account), sign-in is **refused** with
  a clear message. Accounts are never matched by username or email.
- Name and email are refreshed at each sign-in; if the email already belongs to another account, sign-in continues and
  the email is left unchanged, with a warning in the log.
- A deactivated DefectDojo account stays refused.
- The session ends 12 hours after sign-in, whatever the activity (an expiry stored at sign-in and checked on each
  request; DefectDojo's session-age setting restarts on page views, so it cannot do this). Local logins are unaffected.
- **No API tokens for Keycloak accounts:** the API refuses a token that belongs to a linked account. Tokens never
  expire by default and would bypass every group change. Pipelines and the sync use local service accounts. The API with
  a signed-in browser session still works.

### Group rules
Keycloak sends a `groups` claim (a "Group Membership" mapper on the client). A mapping file, mounted by the operator:

```yaml
staff_groups: [dojo-admins]          # is_staff: sees and edits everything
groups:
  dojo-payments: [gateway, billing, fraud]     # Product Type names, exact
  dojo-retail:   [storefront, loyalty]
```

- Applied at every sign-in. The add-on records each Product Type membership it grants, and withdraws the ones the
  person's groups no longer give, including when a line is removed from the file. Memberships an administrator granted
  by hand are never recorded or removed.
- `is_staff` follows `staff_groups`. `is_superuser` is never granted from Keycloak.
- No matching group: the person can sign in and sees nothing (fail closed). A missing `groups` claim counts as no
  groups and logs a warning.
- A name in the file with no such Product Type is logged and skipped.

### Sync
`has_global_role()` becomes "does this account see everything": superuser, **or** `is_staff` when the response has no
`global_role` key (3.x), or a global role (2.40). On 2.40 `is_staff` must not count. The log messages name the right
fix for each version.

**Accepted cost:** on 3.x the sync account must be staff, so its token can edit and delete. On 2.40 it stays Reader.
Protect the token accordingly; a leak is worse than today.

### Seed and tests
`defectdojo/seed.py` keeps working on 2.40 and 3.6: on 3.6 it makes `dd_sync` staff and adds the managers through
`authorized_users`. Integration tests that change roles are adapted the same way.

### Test Keycloak
`docker-compose.keycloak.yml` (test only): Keycloak 26.4 in development mode, on localhost, importing a realm file with
the client, the groups and four demo users (payments, retail, admin, one without groups). Demo passwords come from
`.env`. `make keycloak-up` / `make keycloak-down`. The Keycloak image is the upstream one: not hardened by us, not in
the air-gap files; inside the company the corporate Keycloak is used.

### Documentation
AGENTS.md: versions, the add-on, its settings, the group file, what to ask the Keycloak team for (client, redirect URL
`https://<defectdojo>/oidc/callback/`, groups mapper), the sync account on 3.x, and that the test volumes must be
recreated. README and `.env.example` to match.

## Known limits

- A change of groups, or of the mapping file, takes effect at the person's next sign-in: at most 12 hours later.
- Disabling someone in Keycloak does not end an open DefectDojo session; it ends within the same 12 hours. Deactivate
  the account in DefectDojo to cut it at once.
- The corporate upgrade will need a way to link existing 2.40 accounts to Keycloak identities (a refused username is the
  safe default here). That belongs to that project.
- Every member of a Product Type can edit its findings; 3.x open source has no read-only access.
- The test DefectDojo no longer matches the corporate version. The release r7 images stay available for testing 2.40.
- We own the add-on: it must be retested at each DefectDojo upgrade.

## How we know it works

1. `make scan`: 0 fixable HIGH/CRITICAL. DefectDojo's own unit tests: no failures beyond the new upstream baseline,
   with Keycloak off.
2. Add-on tests: account creation, the refusals (existing username, deactivated), a renamed and a reused Keycloak
   username, group add and remove, a line removed from the file, manual memberships kept, staff on and off, no groups,
   missing claim, bad mapping file, the 12-hour limit on an active session, a refused API token.
3. Browser test against the real test Keycloak: each demo user signs in and sees exactly the expected Product Types;
   the local admin signs in while Keycloak is stopped.
4. Sync unit tests for both response shapes; full and incremental sync end to end against 3.6, then `make verify`
   (RLS PASSED). The 2.40 path is run end to end once against the r7 images before merging.

## Decided by the user / by us

- User: a new DefectDojo version with our own SSO; start with the test setup.
- Ours, open to change: approach A; access from Keycloak groups; linking by Keycloak identity and refusing existing usernames;
  12-hour sessions; no API tokens for Keycloak accounts; version 3.6.201.

## Left to the builder

Package layout, how the login template is extended without copying more than needed, the test tools, the exact pins, and
CI job layout. The local stack must not be disrupted: use a separate compose project and never run two full stacks on
the 8 GB Docker VM.
