import logging
import re
import threading
import time

import jwt
import requests
from django.conf import settings
from django.contrib import messages
from django.contrib.sessions.backends.base import UpdateError
from django.core.exceptions import SuspiciousOperation
from django.http import HttpResponseRedirect
from django.shortcuts import resolve_url
from mozilla_django_oidc.views import OIDCAuthenticationCallbackView, OIDCAuthenticationRequestView

from .backend import FAILED, SignInRefused

logger = logging.getLogger(__name__)

EXPIRED = "Sign-in expired, please try again"
UNAVAILABLE = "Keycloak is not available, try again or use a local login"
CHECK_TIMEOUT = 4  # seconds, for connecting and again for the start of the answer
OUTAGE_SECONDS = 5  # how long "Keycloak does not answer" is remembered

# Kept in each server process: DefectDojo may run without a shared cache.
_outage = None  # (time.monotonic() until which it holds, the reason), or None
_checking = threading.Lock()


def _ask_keycloak():
    """Why Keycloak cannot be used now, or None."""
    try:
        # stream: the status is enough, a body that never ends must not hold us up.
        with requests.get(settings.OIDC_OP_JWKS_ENDPOINT, verify=settings.OIDC_VERIFY_SSL, timeout=CHECK_TIMEOUT,
                          proxies=getattr(settings, "OIDC_PROXY", None), stream=True) as response:
            status = response.status_code
    except OSError as exc:  # see KeycloakCallbackView
        return f"Keycloak does not answer ({type(exc).__name__})"
    return f"Keycloak does not answer (HTTP status {status})" if status >= 500 else None


def keycloak_outage():
    """Why Keycloak cannot be used, or None. Only an outage is remembered, never an answer.

    Anyone can click the button without an account. While Keycloak hangs, one check
    at a time may wait for it in each process; the others must not occupy the
    threads that the local login needs.
    """
    global _outage
    known, now = _outage, time.monotonic()
    if known and now < known[0]:
        return known[1]
    if not _checking.acquire(blocking=False):
        # Another request is asking. Until it knows more, an outage counts that ended
        # no longer ago than a check can take (CHECK_TIMEOUT applies twice).
        return known[1] if known and now < known[0] + 2 * CHECK_TIMEOUT else None
    try:
        reason = _ask_keycloak()
        _outage = (time.monotonic() + OUTAGE_SECONDS, reason) if reason else None
        return reason
    finally:
        _checking.release()


class RefusingView:
    def refuse(self, message, reason):
        logger.warning("Keycloak sign-in refused: %s", reason)
        messages.error(self.request, message, extra_tags="alert-danger")
        return HttpResponseRedirect(resolve_url(settings.LOGIN_URL))


class KeycloakRequestView(RefusingView, OIDCAuthenticationRequestView):
    """Sends the browser to Keycloak, unless Keycloak does not answer.

    Without the check the person would end on the browser's own "cannot connect"
    page, with no hint that a local login still works. A 4xx is left to Keycloak's
    own pages: it is there, and explains better what is wrong.
    """

    def get(self, request):
        outage = keycloak_outage()
        return self.refuse(UNAVAILABLE, outage) if outage else super().get(request)


class KeycloakCallbackView(RefusingView, OIDCAuthenticationCallbackView):
    """Where Keycloak sends the browser back to.

    Every failure ends on the login page with a message. It never touches the
    session of somebody who is already signed in: anyone can make a browser open
    this address. Only the reason is logged, never a raw error of the library or
    of `requests`, which can hold Keycloak's answer.
    """

    def get(self, request):
        state = request.GET.get("state")
        started = request.session.get("oidc_states") or {}
        if state not in started:
            return self.refuse(EXPIRED, "the state is not in the session (replayed, stale tab or expired)")
        error = request.GET.get("error")
        if error:  # not left to the library, which would sign out whoever is signed in
            del started[state]
            request.session["oidc_states"] = started
            known_form = re.fullmatch(r"[a-z_]{1,40}", error)
            return self.refuse(FAILED, f"Keycloak answered with {error if known_form else 'an unrecognised error'}")
        try:
            return super().get(request)
        except SignInRefused as exc:
            return self.refuse(exc.message, exc.message)
        except SuspiciousOperation as exc:
            return self.refuse(FAILED, str(exc))
        except jwt.PyJWTError as exc:
            return self.refuse(FAILED, f"the ID token is not valid ({type(exc).__name__})")
        except OSError as exc:
            # Every requests.RequestException is an OSError. A plain one comes from
            # `requests` too, when the CA bundle has gone missing.
            status = getattr(getattr(exc, "response", None), "status_code", None)
            reason = f"request to Keycloak failed ({type(exc).__name__}, HTTP status {status})"
            # 4xx: Keycloak is there and rejects the code or our client.
            return self.refuse(FAILED if status and 400 <= status < 500 else UNAVAILABLE, reason)
        except UpdateError:
            return self.refuse(EXPIRED, "a parallel request ended the session")

    def login_success(self):
        next_url = self.success_url  # read first: login() empties the session of another account
        super().login_success()
        self.request.session.pop("oidc_login_next", None)
        self.request.session["keycloak_signed_in_at"] = int(time.time())
        return HttpResponseRedirect(next_url)

    def login_failure(self):
        return self.refuse(FAILED, "the callback had no code")
