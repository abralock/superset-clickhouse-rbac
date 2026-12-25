"""Real sign-ins to the test DefectDojo through the test Keycloak (make keycloak-up test-keycloak).

A browser reaches both on localhost, and the redirect URI, the issuer and the cookies depend
on that address. This test runs inside the compose network, where localhost is the test
container itself, so `Browser` keeps the localhost addresses and connects to the services
behind them, like `curl --connect-to`. That needs no host networking, which Docker Desktop
may not offer. Any other address, in a link or a redirect too, is refused.

It changes DefectDojo (each sign-in creates or updates a kc_* account; opening the API key page
as the local administrator creates that account's API token if it has none) and Keycloak (one
user changes groups and is moved back). The Keycloak administrator's password is sent only after
the server behind `keycloak` has proved to be the test Keycloak.
"""
from __future__ import annotations

import os
import re
from html import unescape
from urllib.parse import parse_qs, urljoin, urlsplit

import pytest
import requests

MUTATES_DEFECTDOJO = True  # see conftest.py: dev/CI DefectDojo only
pytestmark = pytest.mark.skipif(os.environ.get("DD_KEYCLOAK_ENABLED") != "true",
                                reason="DD_KEYCLOAK_ENABLED is not set: no test Keycloak")

DOJO = "http://localhost:%s" % (os.environ.get("DD_PORT") or "8080")
KEYCLOAK = "http://localhost:%s" % (os.environ.get("KEYCLOAK_PORT") or "8180")
SERVICES = {DOJO: "http://defectdojo-nginx:8080", KEYCLOAK: "http://keycloak:8080"}
AUTH_URL = KEYCLOAK + "/realms/defectdojo/protocol/openid-connect/auth"
# The defaults of docker-compose.keycloak.yml, for an .env without these lines.
DEMO_PASSWORD = os.environ.get("KEYCLOAK_DEMO_PASSWORD") or "demo"
ADMIN_PASSWORD = os.environ.get("KEYCLOAK_ADMIN_PASSWORD") or "admin"
TIMEOUT = 120

PAYMENTS = {"gateway", "billing", "fraud"}
RETAIL = {"storefront", "loyalty"}
API_KEY = re.compile(r"\b[0-9a-f]{40}\b")


class LocalhostOnly(requests.adapters.HTTPAdapter):
    def send(self, request, **kwargs):
        address = "http://" + urlsplit(request.url).netloc
        if address not in SERVICES:
            raise AssertionError("refused to contact %s: only the test stack on localhost" % address)
        seen = request.url
        request.headers["Host"] = urlsplit(seen).netloc
        request.url = SERVICES[address] + seen[len(address):]
        try:
            response = super().send(request, **kwargs)
        finally:
            request.url = seen
        response.url = seen  # so redirects and cookies belong to the address the browser sees
        return response


class LocalhostCookies(requests.cookies.RequestsCookieJar):
    """Keycloak marks its cookies Secure on localhost too. Browsers send those there without TLS."""

    def set_cookie(self, cookie, *args, **kwargs):
        cookie.secure = False
        return super().set_cookie(cookie, *args, **kwargs)


class Browser(requests.Session):
    def __init__(self):
        super().__init__()
        self.trust_env = False  # no proxy
        self.mount("http://", LocalhostOnly())
        self.mount("https://", LocalhostOnly())
        self.cookies = LocalhostCookies()

    def request(self, method, url, **kwargs):
        kwargs.setdefault("timeout", TIMEOUT)
        return super().request(method, url, **kwargs)

    def sign_in(self, username):
        """Follow the button to Keycloak, submit its form, and return the page it ends on."""
        login = self.get(DOJO + "/login")
        button = re.search(r'id="keycloak-login" href="([^"]+)"', login.text)
        assert button, "no Keycloak button on the login page (make keycloak-up?)"
        form_page = self.get(urljoin(login.url, unescape(button.group(1))))
        assert form_page.url.startswith(AUTH_URL + "?"), form_page.url
        form = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', form_page.text)
        assert form, "Keycloak shows no login form"
        return self.post(unescape(form.group(1)),
                         data={"username": username, "password": DEMO_PASSWORD, "credentialId": ""})

    def api(self, path):
        response = self.get(DOJO + "/api/v2/" + path)
        assert response.status_code == 200, response.text[:300]
        return response.json()

    def product_types(self):
        page = self.api("product_types/?limit=500")
        assert page["next"] is None
        return {p["name"] for p in page["results"]}


def signed_in(username):
    browser = Browser()
    page = browser.sign_in(username)
    assert page.status_code == 200 and page.url.startswith(DOJO + "/"), (page.status_code, page.url)
    assert urlsplit(page.url).path != "/login", page.url
    assert browser.api("user_profile/")["user"]["username"] == username
    return browser


@pytest.fixture(scope="module")
def local_admin():
    """The local administrator, signed in with the password form while Keycloak sign-in is on."""
    browser = Browser()
    login = browser.get(DOJO + "/login")
    token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', login.text).group(1)
    page = browser.post(DOJO + "/login", headers={"Referer": DOJO + "/login"}, data={
        "csrfmiddlewaretoken": token, "username": os.environ["DD_ADMIN_USER"],
        "password": os.environ["DD_ADMIN_PASSWORD"]})
    assert page.status_code == 200 and urlsplit(page.url).path != "/login", page.url
    return browser


def assert_test_keycloak():
    """The server at keycloak:8080 is the test Keycloak: its realm names the localhost issuer.

    Asked under its own address. A Keycloak without a fixed hostname answers with the address
    it was asked under, so through `Browser` any Keycloak could seem to be the right one.
    """
    session = requests.Session()
    session.trust_env = False  # no proxy
    answer = session.get(SERVICES[KEYCLOAK] + "/realms/defectdojo/.well-known/openid-configuration",
                         timeout=TIMEOUT, allow_redirects=False)
    assert answer.status_code == 200, "no realm defectdojo at %s: HTTP %d" % (SERVICES[KEYCLOAK], answer.status_code)
    assert answer.json()["issuer"] == KEYCLOAK + "/realms/defectdojo"


class KeycloakAdmin(Browser):
    def __init__(self):
        super().__init__()
        assert_test_keycloak()
        answer = self.post(KEYCLOAK + "/realms/master/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": ADMIN_PASSWORD})
        answer.raise_for_status()
        self.headers["Authorization"] = "Bearer " + answer.json()["access_token"]

    def call(self, method, path):
        response = self.request(method, KEYCLOAK + "/admin/realms/defectdojo/" + path)
        response.raise_for_status()
        return response.json() if response.content else None

    def set_groups(self, username, names):
        user, = self.call("GET", "users?exact=true&username=" + username)
        path = "users/%s/groups" % user["id"]
        current = {g["name"]: g["id"] for g in self.call("GET", path)}
        every = {g["name"]: g["id"] for g in self.call("GET", "groups")}
        for name in names - set(current):
            self.call("PUT", "%s/%s" % (path, every[name]))
        for name in set(current) - names:
            self.call("DELETE", "%s/%s" % (path, current[name]))


@pytest.fixture
def move_kc_payments():
    """Puts kc_payments into the given group only. Always moves it back."""
    def move(group):
        KeycloakAdmin().set_groups("kc_payments", {group})
    try:
        yield move
    finally:
        move("dojo-payments")


@pytest.mark.parametrize("username, expected", [
    ("kc_payments", PAYMENTS), ("kc_retail", RETAIL), ("kc_nogroup", set())])
def test_groups_decide_the_product_types(username, expected):
    browser = signed_in(username)
    assert browser.product_types() == expected
    user = browser.api("user_profile/")["user"]
    assert not user["is_staff"] and not user["is_superuser"]


def test_admin_group_gives_staff_and_every_product_type(local_admin):
    browser = signed_in("kc_admin")
    user = browser.api("user_profile/")["user"]
    assert user["is_staff"] is True and user["is_superuser"] is False
    everything = local_admin.product_types()
    assert everything > PAYMENTS | RETAIL
    assert browser.product_types() == everything


def test_profile_comes_from_keycloak():
    user = signed_in("kc_retail").api("user_profile/")["user"]
    assert (user["first_name"], user["last_name"], user["email"]) == ("Demo", "Retail", "kc_retail@example.local")


def test_change_of_group_applies_at_the_next_sign_in(move_kc_payments):
    assert signed_in("kc_payments").product_types() == PAYMENTS
    move_kc_payments("dojo-retail")
    assert signed_in("kc_payments").product_types() == RETAIL
    move_kc_payments("dojo-payments")
    assert signed_in("kc_payments").product_types() == PAYMENTS


def test_wrong_password_does_not_sign_in(monkeypatch):
    monkeypatch.setitem(globals(), "DEMO_PASSWORD", DEMO_PASSWORD + "-wrong")
    browser = Browser()
    page = browser.sign_in("kc_retail")
    assert page.url.startswith(KEYCLOAK + "/"), page.url
    assert browser.get(DOJO + "/api/v2/user_profile/").status_code in (401, 403)


def test_admin_password_is_sent_to_the_test_keycloak_only(monkeypatch):
    # A server that calls itself something else than the address expected here.
    monkeypatch.setitem(SERVICES, "http://localhost:9", SERVICES[KEYCLOAK])
    monkeypatch.setitem(globals(), "KEYCLOAK", "http://localhost:9")
    sent = []
    monkeypatch.setattr(KeycloakAdmin, "post", lambda self, url, **kwargs: sent.append(url))
    with pytest.raises(AssertionError, match="/realms/defectdojo"):
        KeycloakAdmin()
    assert sent == []


def key_page(browser):
    """(status, whether it shows a key). Never the page: pytest would print the key with a failed assertion."""
    page = browser.get(DOJO + "/api/key-v2")
    return page.status_code, bool(API_KEY.search(page.text))


def test_no_api_key_for_a_keycloak_account(local_admin):
    # DefectDojo answers a refused permission on this page with 400 and its own error page.
    assert key_page(signed_in("kc_payments")) == (400, False)
    # The same page does show a key to a local account, so the check above can fail.
    assert key_page(local_admin) == (200, True)


def test_keycloak_requires_pkce():
    answer = Browser().get(AUTH_URL, allow_redirects=False, params={
        "response_type": "code", "client_id": "defectdojo", "scope": "openid", "state": "s",
        "redirect_uri": DOJO + "/oidc/callback/"})
    query = parse_qs(urlsplit(answer.headers.get("Location", "")).query)
    assert query.get("error") == ["invalid_request"] and "code" not in query, (answer.status_code, query)


@pytest.mark.parametrize("url", ["https://defectdojo.example/login", "http://localhost:1/", "http://defectdojo-nginx:8080/"])
def test_only_the_local_test_stack_is_contacted(url):
    with pytest.raises(AssertionError, match="refused to contact"):
        Browser().get(url)
