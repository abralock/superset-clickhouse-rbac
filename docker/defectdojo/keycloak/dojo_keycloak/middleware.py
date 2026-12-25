import logging
import time

from django.contrib.auth import BACKEND_SESSION_KEY, logout

from .backend import CLOCK_LEEWAY_SECONDS
from .conf import BACKEND, MAX_SESSION_SECONDS

logger = logging.getLogger(__name__)


class KeycloakSessionLimitMiddleware:
    """Signs a Keycloak session out 12 hours after its sign-in, however active it is.

    DefectDojo's own session age restarts whenever the session is saved, so it
    cannot do this. The request goes on as anonymous: a page leads to the login,
    the API refuses. Sessions of local logins are left alone.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.session.get(BACKEND_SESSION_KEY) == BACKEND and not self._is_current(request.session):
            logger.info("Ended a Keycloak session: 12 hours have passed, or its sign-in time is unusable")
            logout(request)
        return self.get_response(request)

    @staticmethod
    def _is_current(session) -> bool:
        signed_in_at = session.get("keycloak_signed_in_at")
        # Anything but the whole number the callback view stores counts as expired,
        # and so does a time in the future, beyond a small difference between hosts.
        return (type(signed_in_at) is int
                and -CLOCK_LEEWAY_SECONDS <= time.time() - signed_in_at < MAX_SESSION_SECONDS)
