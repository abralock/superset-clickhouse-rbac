"""Settings of the add-on. Called from local_settings.py as activate(globals()).

Must not import Django models: it runs while settings are being loaded.
"""
import os
import re

from django.core.exceptions import ImproperlyConfigured

from . import group_map

APP = "dojo_keycloak"
BACKEND = "dojo_keycloak.backend.KeycloakBackend"
TEMPLATES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
REQUIRED = ["DD_KEYCLOAK_ISSUER", "DD_KEYCLOAK_CLIENT_ID", "DD_KEYCLOAK_CLIENT_SECRET", "DD_KEYCLOAK_GROUP_MAP"]


def _oidc(base: str, name: str) -> str:
    return f"{base}/protocol/openid-connect/{name}"


def _with(values, value) -> tuple:
    return tuple(values) if value in values else (*values, value)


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
    ns["OIDC_VERIFY_SSL"] = env.get("DD_KEYCLOAK_CA_BUNDLE", "").strip() or True
    ns["KEYCLOAK_ISSUER"] = issuer
    ns["KEYCLOAK_GROUP_MAP"] = path  # the file path; it is read again at sign-in
    ns["KEYCLOAK_BUTTON_TEXT"] = env.get("DD_KEYCLOAK_BUTTON_TEXT", "").strip() or "Login with Keycloak"

    # Local accounts keep working: the password backend stays first.
    ns["AUTHENTICATION_BACKENDS"] = _with(ns["AUTHENTICATION_BACKENDS"], BACKEND)
    # The only two pages of the add-on that open without a login. dojo/middleware.py
    # matches these against the path without its leading slash. The URLs themselves
    # are added in apps.py, since views cannot be imported here.
    prefix = re.escape(ns["URL_PREFIX"])
    ns["LOGIN_EXEMPT_URLS"] = _with(ns["LOGIN_EXEMPT_URLS"], rf"^{prefix}oidc/(authenticate|callback)/\Z")
    # In place: DefectDojo's template loader holds this same list. Only while the
    # add-on is enabled does our login.html come before DefectDojo's.
    if TEMPLATES not in ns["_DOJO_TEMPLATE_DIRS"]:
        ns["_DOJO_TEMPLATE_DIRS"].insert(0, TEMPLATES)
