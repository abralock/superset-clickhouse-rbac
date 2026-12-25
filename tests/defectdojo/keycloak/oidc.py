"""A stand-in for Keycloak: signs ID tokens and answers the token and key requests.

`FakeKeycloak.patch()` replaces the `requests` module the OIDC library uses, and
`patch_check()` the request our sign-in view makes itself, so no test opens a network
connection.
"""
import io
import time
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ISSUER = "https://kc.example/realms/corp"
CLIENT_ID = "defectdojo"
CODE = "one-time-code-3f9a"
KID = "key-1"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def answer(status, body):
    """A real requests.Response with a JSON (or raw text) body."""
    response = requests.Response()
    response.status_code = status
    response.url = ISSUER + "/protocol/openid-connect/token"
    response.raw = io.BytesIO()  # so that close() works, and shows
    response._content = body.encode() if isinstance(body, str) else requests.compat.json.dumps(body).encode()
    return response


class FakeKeycloak:
    def __init__(self):
        self.key, self.alg, self.kid = _KEY, "RS256", KID
        self.claims = {}
        self.drop = ()  # claims to leave out of the next token
        self.token_answer = None  # overrides the token endpoint: a Response or an exception
        self.jwks_answer = None  # the same for the key endpoint
        self.check_answer = None  # the same for the check before the browser is sent to Keycloak
        self.token_requests, self.checks = [], []
        self.nonce = None

    def patch(self):
        http = mock.Mock(name="requests")
        http.post.side_effect = self._post
        http.get.side_effect = self._get
        return mock.patch("mozilla_django_oidc.auth.requests", http)

    def patch_check(self):
        return mock.patch("requests.get", side_effect=self._check)

    def id_token(self):
        now = int(time.time())
        claims = {
            "iss": ISSUER, "aud": CLIENT_ID, "azp": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": self.nonce,
            "sub": "sub-alice", "preferred_username": "alice", "email": "alice@corp.example",
            "given_name": "Alice", "family_name": "Doe", "groups": ["/dojo-payments"],
            **self.claims,
        }
        claims = {k: v for k, v in claims.items() if k not in self.drop}
        return jwt.encode(claims, self.key, algorithm=self.alg, headers={"kid": self.kid} if self.kid else {})

    def _post(self, url, data=None, **kwargs):
        self.token_requests.append({"url": url, "data": dict(data), **kwargs})
        if isinstance(self.token_answer, Exception):
            raise self.token_answer
        if self.token_answer is not None:
            return self.token_answer
        return answer(200, {"id_token": self.id_token(), "access_token": "opaque-access-token"})

    def _get(self, url, **kwargs):
        if isinstance(self.jwks_answer, Exception):
            raise self.jwks_answer
        if self.jwks_answer is not None:
            return self.jwks_answer
        return answer(200, self.jwks())

    def _check(self, url, **kwargs):
        self.checks.append({"url": url, **kwargs})
        if isinstance(self.check_answer, Exception):
            raise self.check_answer
        return answer(200, self.jwks()) if self.check_answer is None else self.check_answer

    @staticmethod
    def jwks(**extra):
        public = RSAAlgorithm.to_jwk(_KEY.public_key(), as_dict=True)
        return {"keys": [{**public, "kid": KID, "use": "sig", "alg": "RS256", **extra}]}

    def begin(self, client, **query):
        """Open the sign-in URL; returns the parameters sent to Keycloak."""
        response = client.get("/oidc/authenticate/", query)
        assert response.status_code == 302, response.status_code
        params = {k: v[0] for k, v in parse_qs(urlsplit(response["Location"]).query).items()}
        self.nonce = params["nonce"]
        return params

    def finish(self, client, params, **query):
        return client.get("/oidc/callback/", {"code": CODE, "state": params["state"], **query})

    def sign_in(self, client, **query):
        return self.finish(client, self.begin(client, **query))
