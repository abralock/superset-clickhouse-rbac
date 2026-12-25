import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import requests
from django.conf import settings
from django.contrib.auth import authenticate, get_user_model
from django.contrib.messages import get_messages
from django.contrib.sessions.backends.base import UpdateError
from django.contrib.sessions.backends.db import SessionStore
from django.template import engines
from django.test import Client, RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import resolve, reverse

from dojo.models import Notifications, Product_Type
from dojo_keycloak import backend, views
from dojo_keycloak.models import KeycloakGrant, KeycloakIdentity
from dojo_keycloak.templatetags.keycloak_login import after_form

from .oidc import CLIENT_ID, CODE, ISSUER, OTHER_KEY, FakeKeycloak, answer

User = get_user_model()
UNAVAILABLE = "Keycloak is not available, try again or use a local login"
EXPIRED = "Sign-in expired, please try again"
FAILED = "Sign-in failed, please try again"
SECRETS = (CODE, "test-secret", "opaque-access-token", "eyJ")


class SignInTestCase(TestCase):
    def setUp(self):
        self.kc = FakeKeycloak()
        # The remembered outage belongs to the process: start and leave without one.
        for patcher in (self.kc.patch(), self.kc.patch_check(), mock.patch.object(views, "_outage", None)):
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ["gateway", "billing", "fraud", "storefront", "loyalty"]:
            Product_Type.objects.create(name=name)

    def types(self, username="alice"):
        return set(Product_Type.objects.filter(authorized_users__username=username).values_list("name", flat=True))

    def signed_in_as(self, client=None):
        user_id = (client or self.client).session.get("_auth_user_id")
        return User.objects.get(pk=user_id).username if user_id else None

    def assertRefused(self, response, message):
        self.assertRedirects(response, "/login", fetch_redirect_response=False)
        self.assertEqual([str(m) for m in get_messages(response.wsgi_request)], [message])

    def refused_sign_in(self, message, **query):
        """Sign in, expect a refusal that leaves nothing behind and logs no secret."""
        before = (User.objects.count(), KeycloakIdentity.objects.count(), KeycloakGrant.objects.count())
        with self.assertLogs(level="WARNING") as logs:
            response = self.kc.sign_in(self.client, **query)
        self.assertRefused(response, message)
        self.assertNotIn("keycloak_signed_in_at", self.client.session)
        self.assertEqual(before, (User.objects.count(), KeycloakIdentity.objects.count(), KeycloakGrant.objects.count()))
        for secret in SECRETS:
            self.assertNotIn(secret, "\n".join(logs.output))
        return logs


class AccountTest(SignInTestCase):
    def test_first_signin_creates_linked_account(self):
        started = int(time.time())
        response = self.kc.sign_in(self.client, next="/product/type")
        self.assertRedirects(response, "/product/type", fetch_redirect_response=False)
        user = User.objects.get(username="alice")
        self.assertEqual((user.email, user.first_name, user.last_name), ("alice@corp.example", "Alice", "Doe"))
        self.assertFalse(user.has_usable_password())
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertEqual((user.keycloak_identity.issuer, user.keycloak_identity.sub), (ISSUER, "sub-alice"))
        self.assertEqual(self.types(), {"gateway", "billing", "fraud"})
        self.assertEqual(self.signed_in_as(), "alice")
        signed_in_at = self.client.session["keycloak_signed_in_at"]
        self.assertIsInstance(signed_in_at, int)
        self.assertTrue(started <= signed_in_at <= time.time())
        self.assertTrue(Notifications.objects.filter(user=user).exists())
        self.assertEqual(self.client.get("/profile").status_code, 200)

    def test_second_signin_uses_sub_after_username_change(self):
        self.kc.sign_in(self.client)
        user = User.objects.get(username="alice")
        self.kc.claims = {
            "preferred_username": "alice.smith", "family_name": "Smith", "email": "smith@corp.example",
            "groups": ["dojo-admins", "dojo-retail"],
        }
        other = Client()
        self.assertRedirects(self.kc.sign_in(other), "/", fetch_redirect_response=False)
        self.assertEqual(self.signed_in_as(other), "alice")
        user.refresh_from_db()
        self.assertEqual((user.username, user.last_name, user.email), ("alice", "Smith", "smith@corp.example"))
        self.assertTrue(user.is_staff)
        self.assertEqual(self.types(), {"storefront", "loyalty"})
        self.assertFalse(User.objects.filter(username="alice.smith").exists())

    def test_reused_username_with_new_sub_is_refused(self):
        self.kc.sign_in(self.client)
        self.client = Client()
        self.kc.claims = {"sub": "sub-other-alice", "groups": ["dojo-admins"]}
        self.refused_sign_in('An account named "alice" already exists in DefectDojo. Ask an administrator.')
        self.assertFalse(User.objects.get(username="alice").is_staff)

    def test_same_sub_of_another_issuer_is_another_person(self):
        user = User.objects.create(username="bob")
        KeycloakIdentity.objects.create(user=user, issuer="https://old.example/realms/corp", sub="sub-alice")
        self.kc.sign_in(self.client)
        self.assertEqual(self.signed_in_as(), "alice")

    def test_existing_username_refused(self):
        User.objects.create_user("localuser", password="Passw0rd!x")
        User.objects.create_superuser("root", password="Passw0rd!x")
        service = User(username="dd_sync")
        service.set_unusable_password()
        service.save()
        User.objects.create_user("Admin", password="Passw0rd!x")
        # The last one is written in full-width letters, which Django normalises to "admin".
        for username, shown in [("localuser", "localuser"), ("root", "root"), ("dd_sync", "dd_sync"),
                                ("admin", "admin"), ("ADMIN", "ADMIN"), ("ａｄｍｉｎ", "admin")]:
            with self.subTest(username=username):
                self.client = Client()
                self.kc.claims = {"preferred_username": username, "sub": f"sub-{username}"}
                self.refused_sign_in(f'An account named "{shown}" already exists in DefectDojo. Ask an administrator.')
                self.assertIsNone(self.signed_in_as())

    def test_same_email_does_not_match_an_account(self):
        User.objects.create_user("local", email="alice@corp.example", password="Passw0rd!x")
        self.kc.sign_in(self.client)
        self.assertEqual(self.signed_in_as(), "alice")

    def test_deactivated_account_refused(self):
        self.kc.sign_in(self.client)
        User.objects.filter(username="alice").update(is_active=False)
        self.client = Client()
        self.kc.claims = {"groups": ["dojo-admins"], "family_name": "Changed"}
        self.refused_sign_in("Your DefectDojo account is deactivated. Ask an administrator.")
        user = User.objects.get(username="alice")
        self.assertEqual((user.is_active, user.is_staff, user.last_name), (False, False, "Doe"))
        self.assertEqual(self.types(), {"gateway", "billing", "fraud"})

    def test_deactivating_ends_open_session(self):
        self.kc.sign_in(self.client)
        self.assertEqual(self.client.get("/profile").status_code, 200)
        User.objects.filter(username="alice").update(is_active=False)
        self.assertRedirects(self.client.get("/profile"), "/login?next=/profile", fetch_redirect_response=False)

    def test_email_taken_keeps_old_email_and_warns(self):
        self.kc.sign_in(self.client)
        User.objects.create_user("bob", email="Bob@corp.example")
        self.kc.claims = {"email": "bob@CORP.example"}
        with self.assertLogs("dojo_keycloak.backend", "WARNING") as logs:
            self.kc.sign_in(self.client)
        self.assertEqual(len(logs.records), 1)
        self.assertEqual(User.objects.get(username="alice").email, "alice@corp.example")
        self.assertEqual(self.signed_in_as(), "alice")

    def test_unstorable_profile_values_do_not_break_signin(self):
        self.kc.claims = {"given_name": "A\x00li\ud800ce" + "x" * 200, "family_name": ["Doe"], "email": "not an address"}
        with self.assertLogs("dojo_keycloak.backend", "WARNING"):
            self.kc.sign_in(self.client)
        user = User.objects.get(username="alice")
        self.assertEqual((user.first_name, user.last_name, user.email), (("Alice" + "x" * 200)[:150], "", ""))

    def test_absent_profile_claims_keep_values(self):
        self.kc.sign_in(self.client)
        self.kc.drop = ("given_name", "family_name", "email", "preferred_username")
        self.kc.sign_in(self.client)
        user = User.objects.get(username="alice")
        self.assertEqual((user.first_name, user.last_name, user.email), ("Alice", "Doe", "alice@corp.example"))

    def test_superuser_flag_is_never_touched(self):
        self.kc.sign_in(self.client)
        self.kc.claims = {"groups": ["dojo-admins"], "is_superuser": True}
        self.kc.sign_in(self.client)
        self.assertFalse(User.objects.get(username="alice").is_superuser)
        User.objects.filter(username="alice").update(is_superuser=True)
        self.kc.claims = {"groups": []}
        self.kc.sign_in(self.client)
        self.assertTrue(User.objects.get(username="alice").is_superuser)

    def test_parallel_first_signin_uses_the_account_that_won(self):
        """Two callbacks of one person at once: the loser signs in to the winner's account."""
        winner = User.objects.create(username="alice")
        identity = KeycloakIdentity.objects.create(user=winner, issuer=ISSUER, sub="sub-alice")
        for username in ("alice", "alice.renamed"):  # seen as a taken name; seen as an IntegrityError
            with self.subTest(username=username):
                self.kc.claims = {"preferred_username": username}
                with mock.patch.object(backend.KeycloakBackend, "_find_identity", side_effect=[None, identity]):
                    self.kc.sign_in(self.client)
                self.assertEqual(self.signed_in_as(), "alice")
                self.assertEqual(list(KeycloakIdentity.objects.all()), [identity])
                self.assertFalse(User.objects.filter(username="alice.renamed").exists())

    def test_failure_while_applying_groups_leaves_no_account(self):
        self.client.raise_request_exception = False
        with mock.patch("dojo_keycloak.backend.apply_groups", side_effect=RuntimeError), self.assertLogs("django.request", "ERROR"):
            self.kc.sign_in(self.client)
        self.assertFalse(User.objects.filter(username="alice").exists())
        self.assertIsNone(self.signed_in_as())


class GroupsClaimTest(SignInTestCase):
    def test_missing_groups_claim_gives_no_access_and_warns(self):
        for how, claims, drop in [
            ("missing", {}, ("groups",)), ("string", {"groups": "dojo-admins"}, ()), ("null", {"groups": None}, ()),
            ("mixed", {"groups": ["dojo-admins", 1]}, ()), ("mapping", {"groups": {"dojo-admins": 1}}, ()),
        ]:
            with self.subTest(how=how):
                self.kc.claims, self.kc.drop = {"groups": ["dojo-admins", "dojo-payments"]}, ()
                self.kc.sign_in(self.client)
                self.assertEqual(self.types(), {"gateway", "billing", "fraud"})
                self.kc.claims, self.kc.drop = claims, drop
                with self.assertLogs("dojo_keycloak.backend", "WARNING") as logs:
                    self.kc.sign_in(self.client)
                self.assertEqual(len(logs.records), 1)
                self.assertEqual(self.signed_in_as(), "alice")
                self.assertEqual(self.types(), set())
                self.assertFalse(User.objects.get(username="alice").is_staff)

    def test_empty_groups_is_not_a_warning(self):
        self.kc.claims = {"groups": []}
        with self.assertNoLogs("dojo_keycloak", "WARNING"):
            self.kc.sign_in(self.client)
        self.assertEqual(self.types(), set())

    def test_map_broken_at_runtime_refuses_and_keeps_access(self):
        self.kc.sign_in(self.client)
        with tempfile.NamedTemporaryFile("w", suffix=".yml") as fh:
            fh.write("groups: [")
            fh.flush()
            with override_settings(KEYCLOAK_GROUP_MAP=fh.name):
                for sub, username in [("sub-alice", "alice"), ("sub-new", "newcomer")]:
                    with self.subTest(username=username):
                        self.client = Client()
                        self.kc.claims = {"groups": [], "family_name": "Changed", "sub": sub, "preferred_username": username}
                        logs = self.refused_sign_in(
                            "Sign-in with Keycloak is not configured correctly. Ask an administrator or use a local login.")
                        self.assertIn("ERROR", [r.levelname for r in logs.records])
                        self.assertIn(fh.name, "\n".join(logs.output))
        self.assertEqual(self.types(), {"gateway", "billing", "fraud"})
        self.assertEqual(User.objects.get(username="alice").last_name, "Doe")


class TokenTest(SignInTestCase):
    def test_wrong_token_refused(self):
        past = int(time.time()) - 120
        cases = {
            "issuer": {"claims": {"iss": "https://evil.example/realms/corp"}},
            "issuer prefix": {"claims": {"iss": ISSUER + "/"}},
            "no issuer": {"drop": ("iss",)},
            "audience": {"claims": {"aud": "other-client"}},
            "audience list": {"claims": {"aud": ["account", "other-client"]}},
            "audience substring": {"claims": {"aud": f"x{CLIENT_ID}x"}},
            "no audience": {"drop": ("aud",)},
            "azp": {"claims": {"aud": [CLIENT_ID, "other-client"], "azp": "other-client"}},
            "nonce": {"claims": {"nonce": "someone-elses"}},
            "no nonce": {"drop": ("nonce",)},
            "signature key": {"key": OTHER_KEY},
            "alg HS256": {"key": "x" * 64, "alg": "HS256"},
            "alg HS256, key without alg": {"key": "x" * 64, "alg": "HS256", "jwks_answer": answer(200, self.kc.jwks(alg="HS256"))},
            "alg none": {"key": None, "alg": "none"},
            "expired": {"claims": {"exp": past}},
            "no expiry": {"drop": ("exp",)},
            "unknown key id": {"kid": "other"},
            "no key id": {"kid": None},
        }
        for name, change in cases.items():
            with self.subTest(name=name):
                self.client = Client()
                self.kc.__init__()
                for attribute, value in change.items():
                    setattr(self.kc, attribute, value)
                self.refused_sign_in(FAILED)
                self.assertIsNone(self.signed_in_as())

    def test_clock_difference(self):
        """Keycloak's clock may differ by up to 30 seconds from ours."""
        for claim, offset, accepted in [
            ("iat", 20, True), ("iat", 120, False), ("nbf", 20, True), ("nbf", 120, False),
            ("exp", -20, True), ("exp", -120, False),
        ]:
            with self.subTest(claim=claim, offset=offset):
                self.client = Client()
                self.kc.claims = {claim: int(time.time()) + offset}
                if accepted:
                    self.kc.sign_in(self.client)
                    self.assertEqual(self.signed_in_as(), "alice")
                else:
                    self.refused_sign_in(FAILED)

    def test_audience_list_with_us_accepted(self):
        self.kc.claims, self.kc.drop = {"aud": ["account", CLIENT_ID]}, ("azp",)
        self.kc.sign_in(self.client)
        self.assertEqual(self.signed_in_as(), "alice")

    def test_missing_preferred_username_or_sub_refused(self):
        message = "Keycloak did not send a usable username. Ask an administrator."
        cases = {
            "no username": ({}, ("preferred_username",), message),
            "empty username": ({"preferred_username": ""}, (), message),
            "username not text": ({"preferred_username": ["alice"]}, (), message),
            "username too long": ({"preferred_username": "a" * 151}, (), message),
            "username with markup": ({"preferred_username": "<b>x</b>"}, (), message),
            "username with NUL": ({"preferred_username": "alice\x00"}, (), message),
            "username with newline": ({"preferred_username": "alice\n"}, (), message),
            "no sub": ({}, ("sub",), FAILED),
            "empty sub": ({"sub": ""}, (), FAILED),
            "blank sub": ({"sub": "  "}, (), FAILED),
            "sub too long": ({"sub": "s" * 256}, (), FAILED),
            "sub with NUL": ({"sub": "a\x00b"}, (), FAILED),
        }
        for name, (claims, drop, expected) in cases.items():
            with self.subTest(name=name):
                self.client = Client()
                self.kc.claims, self.kc.drop = claims, drop
                self.refused_sign_in(expected)

    def test_malformed_answers_refused(self):
        for name, change in {
            "token answer is a list": {"token_answer": answer(200, [])},
            "no id_token": {"token_answer": answer(200, {"access_token": "opaque-access-token"})},
            "id_token not text": {"token_answer": answer(200, {"id_token": 5})},
            "id_token not a token": {"token_answer": answer(200, {"id_token": "a.b\ud800.c"})},
            "keys missing": {"jwks_answer": answer(200, {})},
            "keys not a list": {"jwks_answer": answer(200, {"keys": 5})},
            "key without kid": {"jwks_answer": answer(200, {"keys": [{"kty": "RSA"}]})},
            "key incomplete": {"jwks_answer": answer(200, {"keys": [{"kty": "RSA", "kid": "key-1"}]})},
        }.items():
            with self.subTest(name=name):
                self.client = Client()
                self.kc.__init__()
                for attribute, value in change.items():
                    setattr(self.kc, attribute, value)
                self.refused_sign_in(FAILED)

    def test_keycloak_unreachable(self):
        for name, change in {
            "connection": {"token_answer": requests.ConnectionError("refused")},
            "timeout": {"token_answer": requests.Timeout("slow")},
            "keys connection": {"jwks_answer": requests.ConnectionError("refused")},
            "keys timeout": {"jwks_answer": requests.Timeout("slow")},
            "keys 503": {"jwks_answer": answer(503, "down")},
            "keys not JSON": {"jwks_answer": answer(200, "<html></html>")},
            "502 from a proxy": {"token_answer": answer(502, f"<html>{CODE}</html>")},
            "not JSON": {"token_answer": answer(200, f"<html>{CODE}</html>")},
            # What `requests` raises for a CA bundle that went missing after the start.
            "CA bundle gone": {"token_answer": OSError(f"invalid path: {CODE}")},
            "keys, CA bundle gone": {"jwks_answer": OSError(f"invalid path: {CODE}")},
        }.items():
            with self.subTest(name=name):
                self.client = Client()
                self.kc.__init__()
                for attribute, value in change.items():
                    setattr(self.kc, attribute, value)
                self.refused_sign_in(UNAVAILABLE)

    def test_code_rejected_by_keycloak(self):
        body = {"error": "invalid_grant", "error_description": f"Code {CODE} not valid, test-secret"}
        self.kc.token_answer = answer(400, body)
        logs = self.refused_sign_in(FAILED)
        self.assertIn("400", "\n".join(logs.output))


class RequestTest(SignInTestCase):
    def test_unknown_state(self):
        for name, query in {
            "never started": {"code": CODE, "state": "x"}, "no state": {"code": CODE}, "nothing": {},
            "error, never started": {"error": "access_denied", "state": "x"},
        }.items():
            with self.subTest(name=name), self.assertLogs("dojo_keycloak.views", "WARNING"):
                self.assertRefused(Client().get("/oidc/callback/", query), EXPIRED)
        with self.subTest(name="another state"), self.assertLogs("dojo_keycloak.views", "WARNING"):
            self.kc.begin(self.client)
            self.assertRefused(self.kc.finish(self.client, {"state": "x"}), EXPIRED)
        self.assertEqual(self.kc.token_requests, [])

    def test_replayed_callback(self):
        params = self.kc.begin(self.client)
        self.kc.finish(self.client, params)
        with self.assertLogs("dojo_keycloak.views", "WARNING"):
            self.assertRefused(self.kc.finish(self.client, params), EXPIRED)
        self.assertEqual(len(self.kc.token_requests), 1)
        self.assertEqual(self.signed_in_as(), "alice")

    def test_session_ended_by_a_parallel_request(self):
        params = self.kc.begin(self.client)
        with mock.patch.object(SessionStore, "save", side_effect=[UpdateError, None, None]), \
                self.assertLogs("dojo_keycloak.views", "WARNING"):
            self.assertRefused(self.kc.finish(self.client, params), EXPIRED)

    def test_error_from_keycloak(self):
        for error, logged in [("access_denied", "access_denied"), (f"x\n{CODE}", "unrecognised")]:
            with self.subTest(error=error):
                self.client = Client()
                params = self.kc.begin(self.client)
                query = {"error": error, "error_description": CODE, "state": params["state"]}
                with self.assertLogs("dojo_keycloak.views", "WARNING") as logs:
                    self.assertRefused(self.client.get("/oidc/callback/", query), FAILED)
                self.assertIn(logged, logs.output[0])
                self.assertNotIn(CODE, logs.output[0])
                self.assertNotIn(params["state"], self.client.session["oidc_states"])

    def test_failed_callback_leaves_the_current_session_alone(self):
        local = User.objects.create_user("local", password="Passw0rd!x")
        self.client.force_login(local, backend="django.contrib.auth.backends.ModelBackend")
        for name, change in {"unavailable": {"token_answer": requests.Timeout()}, "wrong token": {"key": OTHER_KEY}}.items():
            with self.subTest(name=name):
                self.kc.__init__()
                for attribute, value in change.items():
                    setattr(self.kc, attribute, value)
                with self.assertLogs("dojo_keycloak.views", "WARNING"):
                    self.kc.sign_in(self.client)
                self.assertEqual(self.signed_in_as(), "local")
                self.assertNotIn("keycloak_signed_in_at", self.client.session)
        with self.assertLogs("dojo_keycloak.views", "WARNING"):
            self.client.get("/oidc/callback/", {"error": "access_denied"})
        self.assertEqual(self.signed_in_as(), "local")

    def test_signin_replaces_another_account_and_keeps_next(self):
        self.client.force_login(User.objects.create_user("local"), backend="django.contrib.auth.backends.ModelBackend")
        old_key = self.client.session.session_key
        response = self.kc.sign_in(self.client, next="/finding")
        self.assertRedirects(response, "/finding", fetch_redirect_response=False)
        self.assertEqual(self.signed_in_as(), "alice")
        self.assertNotEqual(self.client.session.session_key, old_key)

    def test_external_next_url_ignored(self):
        for url in ["https://evil.example", "//evil.example/x", "/\\evil.example", "javascript:alert(1)"]:
            with self.subTest(url=url):
                self.assertRedirects(self.kc.sign_in(Client(), next=url), "/", fetch_redirect_response=False)

    def test_next_is_used_once(self):
        self.kc.sign_in(self.client, next="/finding")
        self.assertNotIn("oidc_login_next", self.client.session)

    def test_authenticate_request_has_pkce_state_nonce(self):
        response = self.client.get("/oidc/authenticate/")
        url = urlsplit(response["Location"])
        self.assertEqual(f"{url.scheme}://{url.netloc}{url.path}", ISSUER + "/protocol/openid-connect/auth")
        params = {k: v[0] for k, v in parse_qs(url.query).items()}
        self.assertEqual(params["code_challenge_method"], "S256")
        self.assertEqual((params["response_type"], params["client_id"]), ("code", CLIENT_ID))
        self.assertEqual(params["redirect_uri"], "http://testserver/oidc/callback/")
        for name in ("code_challenge", "state", "nonce"):
            self.assertGreaterEqual(len(params[name]), 32, name)

    def test_keycloak_unreachable_before_the_redirect(self):
        # The browser would otherwise end on its own "cannot connect" page.
        local = User.objects.create_user("local")
        self.client.force_login(local, backend="django.contrib.auth.backends.ModelBackend")
        for name, check_answer in {
            "connection": requests.ConnectionError(f"refused {CODE}"), "timeout": requests.Timeout("slow"),
            "503": answer(503, CODE), "CA bundle gone": OSError(f"invalid path: {CODE}"),
        }.items():
            with self.subTest(name=name):
                views._outage = None
                self.kc.check_answer = check_answer
                with self.assertLogs("dojo_keycloak.views", "WARNING") as logs:
                    response = self.client.get("/oidc/authenticate/", {"next": "/finding"})
                self.assertRedirects(response, "/login", fetch_redirect_response=False)
                self.assertEqual([str(m) for m in get_messages(response.wsgi_request)][-1], UNAVAILABLE)
                self.assertNotIn(CODE, logs.output[0])
                self.assertNotIn("oidc_states", self.client.session)
                self.assertEqual(self.signed_in_as(), "local")

    @override_settings(OIDC_OP_JWKS_ENDPOINT="http://internal/certs", OIDC_VERIFY_SSL="/ca.pem")
    def test_check_before_the_redirect(self):
        # Asked where the server reaches Keycloak, and answered well within 10 seconds
        # (`requests` counts the timeout for connecting and for reading separately).
        # Only the status is needed: the body is not waited for, and the connection is closed.
        self.kc.check_answer = answer(200, "")
        self.kc.begin(self.client)
        self.assertEqual(self.kc.checks, [{"url": "http://internal/certs", "verify": "/ca.pem", "timeout": 4,
                                           "proxies": None, "stream": True}])
        self.assertTrue(self.kc.check_answer.raw.closed)

    @override_settings(OIDC_PROXY={"https": "http://proxy:3128"})
    def test_check_uses_the_proxy_of_the_other_requests(self):
        self.kc.sign_in(self.client)
        self.assertEqual(self.kc.checks[0]["proxies"], {"https": "http://proxy:3128"})
        self.assertEqual(self.kc.token_requests[0]["proxies"], {"https": "http://proxy:3128"})

    def assertUnavailable(self):
        with self.assertLogs("dojo_keycloak.views", "WARNING"):
            self.assertRefused(Client().get("/oidc/authenticate/"), UNAVAILABLE)

    def test_outage_is_remembered_for_a_few_seconds(self):
        # Otherwise every click while Keycloak hangs keeps a server thread waiting,
        # and with all of them waiting nobody can sign in locally either.
        real = time.monotonic
        self.kc.check_answer = requests.Timeout("slow")
        for _ in range(3):
            self.assertUnavailable()
        self.assertEqual(len(self.kc.checks), 1)
        with mock.patch("time.monotonic", lambda: real() + views.OUTAGE_SECONDS):
            self.assertUnavailable()
            self.assertEqual(len(self.kc.checks), 2)
        with mock.patch("time.monotonic", lambda: real() + 2 * views.OUTAGE_SECONDS + 1):
            self.kc.check_answer = None
            for checks in (3, 4):  # an answer is never remembered
                self.kc.begin(Client())
                self.assertEqual(len(self.kc.checks), checks)
            self.kc.check_answer = answer(503, "down")
            self.assertUnavailable()

    def test_one_check_at_a_time(self):
        # A click that arrives while another one is waiting for Keycloak does not wait too.
        # The last outage counts for it, unless that is over for longer than a check can take.
        longest_check = 2 * views.CHECK_TIMEOUT
        for expired_ago, expected in {None: None, 1: "outage", longest_check - 1: "outage", longest_check: None}.items():
            with self.subTest(expired_ago=expired_ago):
                views._outage = None if expired_ago is None else (time.monotonic() - expired_ago, "outage")
                meanwhile = []

                def check(url, **kwargs):
                    if not meanwhile:
                        meanwhile.append("asked")
                        meanwhile.append(views.keycloak_outage())
                    raise requests.Timeout("slow")

                with mock.patch("requests.get", side_effect=check) as get:
                    self.assertIn("Timeout", views.keycloak_outage())
                self.assertEqual((get.call_count, meanwhile), (1, ["asked", expected]))

    def test_client_error_of_the_check_is_left_to_keycloak(self):
        self.kc.check_answer = answer(404, "Realm does not exist")
        self.kc.begin(self.client)

    def test_code_exchange_sends_verifier_and_secret(self):
        params = self.kc.begin(self.client)
        self.kc.finish(self.client, params)
        sent = self.kc.token_requests[0]
        self.assertEqual((sent["data"]["code"], sent["data"]["client_secret"]), (CODE, "test-secret"))
        verifier = sent["data"]["code_verifier"]
        self.assertGreaterEqual(len(verifier), 43)
        hashed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(hashed, params["code_challenge"])
        self.assertEqual((sent["timeout"], sent["verify"]), (10, True))

    def test_only_signin_urls_are_public(self):
        for path in ["/oidc/other", "/oidc/", "/oidc/callback", "/oidc/callback/x", "/oidc/logout/", "/oidc/authenticate/x"]:
            with self.subTest(path=path):
                self.assertRedirects(self.client.get(path), f"/login?next={path}", fetch_redirect_response=False)

    def test_urls_resolve_to_the_add_on(self):
        self.assertEqual((reverse("oidc_authentication_init"), reverse("oidc_authentication_callback")),
                         ("/oidc/authenticate/", "/oidc/callback/"))
        self.assertIs(resolve("/oidc/callback/").func.view_class, views.KeycloakCallbackView)
        self.assertEqual(resolve("/oidc/authenticate/").url_name, "oidc_authentication_init")


class PasswordLoginTest(SignInTestCase):
    def test_password_login_still_works(self):
        User.objects.create_user("local", password="Passw0rd!x")
        response = self.client.post("/login?next=/finding", {"username": "local", "password": "Passw0rd!x"})
        self.assertRedirects(response, "/finding", fetch_redirect_response=False)
        self.assertEqual(self.signed_in_as(), "local")
        self.assertNotIn("keycloak_signed_in_at", self.client.session)

    def test_password_form_never_starts_a_code_exchange(self):
        response = self.client.post(f"/login?code={CODE}&state=x", {"username": "alice", "password": "wrong"})
        self.assertEqual(response.status_code, 200)
        request = RequestFactory().get("/login", {"code": CODE, "state": "x"})
        self.assertIsNone(authenticate(request, username="alice", password="wrong"))
        self.assertIsNone(backend.KeycloakBackend().authenticate(None, nonce="n"))
        self.assertEqual(self.kc.token_requests, [])

    def test_keycloak_account_has_no_password_login(self):
        self.kc.sign_in(self.client)
        for password in ("", "!", User.objects.get(username="alice").password):
            self.client = Client()
            self.client.post("/login", {"username": "alice", "password": password})
            self.assertIsNone(self.signed_in_as())


class LoginPageTest(SignInTestCase):
    def test_login_page_button(self):
        page = self.client.get("/login", {"next": "/finding?a=1&b=2"}).content.decode()
        self.assertEqual(page.count("Login with Keycloak"), 1)
        self.assertIn('href="/oidc/authenticate/?next=%2Ffinding%3Fa%3D1%26b%3D2"', page)
        self.assertGreater(page.index("Login with Keycloak"), page.index("</form>"))
        self.assertEqual(page.count('name="password"'), 1)
        self.assertEqual(page.count("Welcome back"), 1)
        with override_settings(KEYCLOAK_BUTTON_TEXT="Sign in <b>here</b>"):
            self.assertIn("Sign in &lt;b&gt;here&lt;/b&gt;", self.client.get("/login").content.decode())

    def test_button_ignores_an_external_next(self):
        page = self.client.get("/login", {"next": "https://evil.example"}).content.decode()
        self.assertIn('href="/oidc/authenticate/"', page)

    def test_refusal_is_shown_and_escaped(self):
        User.objects.create_user("alice")
        with self.assertLogs("dojo_keycloak.views", "WARNING"):
            self.kc.sign_in(self.client)
        page = self.client.get("/login").content.decode()
        self.assertIn("An account named &quot;alice&quot; already exists in DefectDojo. Ask an administrator.", page)
        self.assertIn("alert-danger", page)

    def test_every_page_but_login_uses_dojos_template(self):
        origin = engines["django"].engine.get_template("login/forgot_username.html").origin.name
        self.assertNotIn("dojo_keycloak", origin)


class AfterFormTest(SimpleTestCase):
    def test_after_form(self):
        from django.utils.safestring import mark_safe
        button = mark_safe("<a>B</a>")
        self.assertEqual(after_form(mark_safe("<p></form>1</form>2"), button), "<p></form>1</form><a>B</a>2")
        self.assertEqual(after_form(mark_safe("<p>none</p>"), button), "<p>none</p><a>B</a>")
        self.assertEqual(after_form("<i></form>", "<u>"), "&lt;i&gt;&lt;/form&gt;&lt;u&gt;")


PROBE = """
import json, django, requests
from unittest import mock
django.setup()
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.test import Client
from django.urls import NoReverseMatch, reverse
from dojo_keycloak.models import KeycloakIdentity
from rest_framework.authtoken.models import Token
client = Client(SERVER_NAME="localhost")
requests.get = mock.MagicMock()  # Keycloak answers
requests.get.return_value.__enter__.return_value.status_code = 200
def where(path):
    response = client.get(path)
    return [response.status_code, response.headers.get("Location", "")]
try:
    callback = reverse("oidc_authentication_callback")
except NoReverseMatch:
    callback = None
with transaction.atomic():  # rolled back
    user = get_user_model().objects.create(username="linked")
    KeycloakIdentity.objects.create(user=user, issuer="i", sub="s")
    try:
        Token.objects.create(user=user)
        token = "created"
    except PermissionDenied:
        token = "refused"
    transaction.set_rollback(True)
page = client.get(settings.LOGIN_URL).content.decode() if not settings.URL_PREFIX else ""
print("PROBE" + json.dumps({
    "callback": callback, "backends": list(settings.AUTHENTICATION_BACKENDS),
    "middleware": [m for m in settings.MIDDLEWARE if "keycloak" in m], "token": token,
    "button": "oidc" in page or "Keycloak" in page, "form": page.count('name="password"'),
    "root": where("/oidc/authenticate/"), "prefixed": where("/dojo/oidc/authenticate/"),
}))
"""


class OtherSettingsTest(TestCase):
    """Settings that are fixed at start-up, looked at in a process of their own."""

    def probe(self, **env):
        db = settings.DATABASES["default"]
        url = "postgresql://{USER}:{PASSWORD}@{HOST}:{PORT}/{NAME}".format(**db)
        done = subprocess.run([sys.executable, "-c", PROBE], cwd="/app", capture_output=True, text=True, check=False,
                              env={**os.environ, "DJANGO_SETTINGS_MODULE": "dojo.settings.settings", "DD_DATABASE_URL": url, **env})
        lines = [line for line in done.stdout.splitlines() if line.startswith("PROBE")]
        self.assertTrue(lines, done.stderr[-3000:])
        return json.loads(lines[0].removeprefix("PROBE"))

    def test_disabled_leaves_only_the_token_guard(self):
        found = self.probe(DD_KEYCLOAK_ENABLED="false")
        self.assertIsNone(found["callback"])
        self.assertEqual(found["backends"], ["django.contrib.auth.backends.ModelBackend"])
        self.assertEqual((found["button"], found["form"]), (False, 1))
        self.assertEqual((found["middleware"], found["token"]), ([], "refused"))
        self.assertEqual(found["root"], [302, "/login?next=/oidc/authenticate/"])

    def test_url_prefix(self):
        found = self.probe(DD_URL_PREFIX="dojo/")
        self.assertEqual(found["middleware"], ["dojo_keycloak.middleware.KeycloakSessionLimitMiddleware"])
        self.assertEqual(found["callback"], "/dojo/oidc/callback/")
        self.assertEqual(found["prefixed"][0], 302)
        self.assertTrue(found["prefixed"][1].startswith(ISSUER), found["prefixed"][1])
        self.assertEqual(found["root"], [302, "/login?next=/oidc/authenticate/"])
