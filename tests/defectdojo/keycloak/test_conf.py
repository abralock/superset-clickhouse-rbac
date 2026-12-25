import os
import re
import tempfile

from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase

from dojo_keycloak.conf import REQUIRED, activate

AUTH = "django.contrib.auth.middleware.AuthenticationMiddleware"
LIMIT = "dojo_keycloak.middleware.KeycloakSessionLimitMiddleware"
SAMPLE = os.path.join(os.path.dirname(__file__), "sample_group_map.yml")
ENV = {
    "DD_KEYCLOAK_ENABLED": "true",
    "DD_KEYCLOAK_ISSUER": "https://kc.example/realms/corp/",
    "DD_KEYCLOAK_INTERNAL_URL": "http://keycloak:8080/realms/corp",
    "DD_KEYCLOAK_CLIENT_ID": "defectdojo",
    "DD_KEYCLOAK_CLIENT_SECRET": "s3cret",
    "DD_KEYCLOAK_GROUP_MAP": SAMPLE,
}


def make_ns():
    return {
        "INSTALLED_APPS": ("a", "b"),
        "MIDDLEWARE": ["m", AUTH, "n"],
        "AUTHENTICATION_BACKENDS": ("x",),
        "LOGIN_EXEMPT_URLS": ("^u",),
        "URL_PREFIX": "",
        "_DOJO_TEMPLATE_DIRS": ["dojo/templates"],
    }


class ConfTest(SimpleTestCase):
    def test_disabled_changes_only_installed_apps(self):
        for env in ({}, {"DD_KEYCLOAK_ENABLED": "false"}, {**ENV, "DD_KEYCLOAK_ENABLED": "no"}):
            ns = make_ns()
            activate(ns, env)
            self.assertEqual(ns["INSTALLED_APPS"], ("a", "b", "dojo_keycloak"))
            self.assertEqual(ns["MIDDLEWARE"], ["m", AUTH, "n"])
            self.assertEqual(ns["AUTHENTICATION_BACKENDS"], ("x",))
            self.assertEqual(ns["LOGIN_EXEMPT_URLS"], ("^u",))
            self.assertEqual(ns["_DOJO_TEMPLATE_DIRS"], ["dojo/templates"])
            self.assertFalse([k for k in ns if k.startswith(("OIDC_", "KEYCLOAK_"))])

    def test_app_added_once(self):
        ns = make_ns()
        activate(ns, {})
        activate(ns, {})
        self.assertEqual(ns["INSTALLED_APPS"].count("dojo_keycloak"), 1)

    def test_missing_required_names_the_variable(self):
        for name in REQUIRED:
            with self.subTest(name=name), self.assertRaises(ImproperlyConfigured) as cm:
                activate(make_ns(), {**ENV, name: ""})
            self.assertIn(name, str(cm.exception))

    def test_invalid_map_names_setting(self):
        with self.assertRaises(ImproperlyConfigured) as cm:
            activate(make_ns(), {**ENV, "DD_KEYCLOAK_GROUP_MAP": "/nonexistent.yml"})
        self.assertIn("DD_KEYCLOAK_GROUP_MAP", str(cm.exception))

    def test_enabled_settings(self):
        ns = make_ns()
        activate(ns, ENV)
        base = "/protocol/openid-connect/"
        self.assertEqual(ns["OIDC_OP_AUTHORIZATION_ENDPOINT"], "https://kc.example/realms/corp" + base + "auth")
        self.assertEqual(ns["OIDC_OP_TOKEN_ENDPOINT"], "http://keycloak:8080/realms/corp" + base + "token")
        self.assertEqual(ns["OIDC_OP_USER_ENDPOINT"], "http://keycloak:8080/realms/corp" + base + "userinfo")
        self.assertEqual(ns["OIDC_OP_JWKS_ENDPOINT"], "http://keycloak:8080/realms/corp" + base + "certs")
        self.assertEqual((ns["OIDC_RP_SIGN_ALGO"], ns["OIDC_USE_PKCE"], ns["OIDC_TIMEOUT"]), ("RS256", True, 10))
        self.assertEqual(ns["OIDC_RP_SCOPES"], "openid email profile")
        self.assertEqual(ns["OIDC_RP_CLIENT_ID"], "defectdojo")
        self.assertIs(ns["OIDC_VERIFY_SSL"], True)
        self.assertEqual(ns["KEYCLOAK_ISSUER"], "https://kc.example/realms/corp")
        self.assertEqual(ns["KEYCLOAK_GROUP_MAP"], SAMPLE)
        self.assertNotIn("KEYCLOAK_GROUP_MAP_PATH", ns)
        self.assertEqual(ns["KEYCLOAK_BUTTON_TEXT"], "Login with Keycloak")

    def test_internal_defaults_to_issuer_and_ca_bundle(self):
        env = {k: v for k, v in ENV.items() if k != "DD_KEYCLOAK_INTERNAL_URL"}
        ns = make_ns()
        activate(ns, {**env, "DD_KEYCLOAK_CA_BUNDLE": f" {SAMPLE} "})  # any readable file
        self.assertEqual(ns["OIDC_OP_TOKEN_ENDPOINT"], "https://kc.example/realms/corp/protocol/openid-connect/token")
        self.assertEqual(ns["OIDC_VERIFY_SSL"], SAMPLE)

    def test_missing_or_unreadable_ca_bundle_names_setting(self):
        with tempfile.NamedTemporaryFile() as unreadable:
            os.chmod(unreadable.name, 0)
            for path in ("/nonexistent.pem", os.path.dirname(SAMPLE), unreadable.name):
                with self.subTest(path=path), self.assertRaises(ImproperlyConfigured) as cm:
                    activate(make_ns(), {**ENV, "DD_KEYCLOAK_CA_BUNDLE": path})
                self.assertIn("DD_KEYCLOAK_CA_BUNDLE", str(cm.exception))
                self.assertIn(path, str(cm.exception))

    def test_session_limit_follows_authentication(self):
        for kind in (list, tuple):
            ns = {**make_ns(), "MIDDLEWARE": kind(["m", AUTH, "n"])}
            activate(ns, ENV)
            activate(ns, ENV)
            self.assertEqual(list(ns["MIDDLEWARE"]), ["m", AUTH, LIMIT, "n"])

    def test_no_authentication_middleware_stops_startup(self):
        with self.assertRaises(ImproperlyConfigured) as cm:
            activate({**make_ns(), "MIDDLEWARE": ["m", "n"]}, ENV)
        self.assertIn(AUTH, str(cm.exception))

    def test_enabled_hooks(self):
        ns = {**make_ns(), "URL_PREFIX": "a.b/"}
        shared = ns["_DOJO_TEMPLATE_DIRS"]
        activate(ns, ENV)
        activate(ns, ENV)
        self.assertEqual(ns["AUTHENTICATION_BACKENDS"], ("x", "dojo_keycloak.backend.KeycloakBackend"))
        self.assertIs(ns["_DOJO_TEMPLATE_DIRS"], shared)  # DefectDojo's template loader holds this very list
        self.assertEqual(len(shared), 2)
        self.assertTrue(os.path.isfile(os.path.join(shared[0], "dojo", "login.html")), shared[0])
        exempt = [re.compile(expr) for expr in ns["LOGIN_EXEMPT_URLS"]]
        self.assertEqual(len(exempt), 2)
        for path, public in [("a.b/oidc/authenticate/", True), ("a.b/oidc/callback/", True), ("oidc/callback/", False),
                             ("aXb/oidc/callback/", False), ("a.b/oidc/callback/x", False), ("a.b/oidc/callback/\n", False),
                             ("a.b/oidc/callback", False), ("a.b/oidc/logout/", False)]:
            with self.subTest(path=path):
                self.assertEqual(any(e.match(path) for e in exempt), public)
