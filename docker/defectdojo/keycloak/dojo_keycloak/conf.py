"""Settings of the add-on. Called from local_settings.py as activate(globals()).

Must not import Django models: it runs while settings are being loaded.
"""
import os
import re

from django.core.exceptions import ImproperlyConfigured

from . import group_map

APP = "dojo_keycloak"
BACKEND = "dojo_keycloak.backend.KeycloakBackend"
AUTH_MIDDLEWARE = "django.contrib.auth.middleware.AuthenticationMiddleware"
SESSION_LIMIT_MIDDLEWARE = "dojo_keycloak.middleware.KeycloakSessionLimitMiddleware"
MAX_SESSION_SECONDS = 43200  # 12 hours from sign-in, whatever the activity
TEMPLATES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
REQUIRED = ["DD_KEYCLOAK_ISSUER", "DD_KEYCLOAK_CLIENT_ID", "DD_KEYCLOAK_CLIENT_SECRET", "DD_KEYCLOAK_GROUP_MAP"]


def _oidc(base: str, name: str) -> str:
    return f"{base}/protocol/openid-connect/{name}"


def _with(values, value) -> tuple:
    return tuple(values) if value in values else (*values, value)


def _ca_bundle(path: str):
    """The value for `requests`' verify: the bundle, or True for the system's own certificates."""
    if not path:
        return True
    try:
        with open(path, "rb"):
            return path
    except OSError as exc:
        raise ImproperlyConfigured(f"DD_KEYCLOAK_CA_BUNDLE: cannot read {path}: {exc.strerror}") from exc


def _with_session_limit(middleware) -> list:
    """Directly after Django's authentication, so nothing sees the account of an expired session."""
    middleware = [m for m in middleware if m != SESSION_LIMIT_MIDDLEWARE]
    if AUTH_MIDDLEWARE not in middleware:
        raise ImproperlyConfigured(f"MIDDLEWARE does not hold {AUTH_MIDDLEWARE}; Keycloak sessions cannot be limited")
    middleware.insert(middleware.index(AUTH_MIDDLEWARE) + 1, SESSION_LIMIT_MIDDLEWARE)
    return middleware


def activate(ns: dict, environ=None) -> None:
    env = os.environ if environ is None else environ
    apps = tuple(ns["INSTALLED_APPS"])
    if APP not in apps:
        ns["INSTALLED_APPS"] = (*apps, APP)
    if env.get("DD_KEYCLOAK_ENABLED", "").strip().lower() != "true":
        return

    for name in REQUIRED:
        if not env.get(name, "").strip():
            raise ImproperlyConfigured(f"DD_KEYCLOAK_ENABLED is true but {name} is not set")
    issuer = env["DD_KEYCLOAK_ISSUER"].strip().rstrip("/")
    internal = (env.get("DD_KEYCLOAK_INTERNAL_URL", "").strip() or issuer).rstrip("/")
    path = env["DD_KEYCLOAK_GROUP_MAP"].strip()
    try:
        group_map.load(path)  # validate once at start
    except group_map.GroupMapError as exc:
        raise ImproperlyConfigured(f"DD_KEYCLOAK_GROUP_MAP: {exc}") from exc

    ns["OIDC_RP_CLIENT_ID"] = env["DD_KEYCLOAK_CLIENT_ID"].strip()
    ns["OIDC_RP_CLIENT_SECRET"] = env["DD_KEYCLOAK_CLIENT_SECRET"]
    ns["OIDC_OP_AUTHORIZATION_ENDPOINT"] = _oidc(issuer, "auth")
    ns["OIDC_OP_TOKEN_ENDPOINT"] = _oidc(internal, "token")
    ns["OIDC_OP_USER_ENDPOINT"] = _oidc(internal, "userinfo")
    ns["OIDC_OP_JWKS_ENDPOINT"] = _oidc(internal, "certs")
    ns["OIDC_RP_SIGN_ALGO"] = "RS256"
    ns["OIDC_RP_SCOPES"] = "openid email profile"
    ns["OIDC_USE_PKCE"] = True
    ns["OIDC_TIMEOUT"] = 10
    ns["OIDC_VERIFY_SSL"] = _ca_bundle(env.get("DD_KEYCLOAK_CA_BUNDLE", "").strip())
    ns["KEYCLOAK_ISSUER"] = issuer
    ns["KEYCLOAK_GROUP_MAP"] = path  # the file path; it is read again at sign-in
    ns["KEYCLOAK_BUTTON_TEXT"] = env.get("DD_KEYCLOAK_BUTTON_TEXT", "").strip() or "Login with Keycloak"

    # Local accounts keep working: the password backend stays first.
    ns["AUTHENTICATION_BACKENDS"] = _with(ns["AUTHENTICATION_BACKENDS"], BACKEND)
    ns["MIDDLEWARE"] = _with_session_limit(ns["MIDDLEWARE"])
    # The only two pages of the add-on that open without a login. dojo/middleware.py
    # matches these against the path without its leading slash. The URLs themselves
    # are added in apps.py, since views cannot be imported here.
    prefix = re.escape(ns["URL_PREFIX"])
    ns["LOGIN_EXEMPT_URLS"] = _with(ns["LOGIN_EXEMPT_URLS"], rf"^{prefix}oidc/(authenticate|callback)/\Z")
    # In place: DefectDojo's template loader holds this same list. Only while the
    # add-on is enabled does our login.html come before DefectDojo's.
    if TEMPLATES not in ns["_DOJO_TEMPLATE_DIRS"]:
        ns["_DOJO_TEMPLATE_DIRS"].insert(0, TEMPLATES)
