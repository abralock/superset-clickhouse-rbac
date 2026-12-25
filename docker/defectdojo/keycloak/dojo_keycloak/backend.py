"""Turns a verified Keycloak ID token into a DefectDojo account."""
import logging

import jwt
import requests
from django.conf import settings
from django.core.exceptions import SuspiciousOperation, ValidationError
from django.db import IntegrityError, transaction
from mozilla_django_oidc.auth import OIDCAuthenticationBackend

from dojo.models import Dojo_User
from dojo.user.email_ownership import email_taken

from . import group_map
from .access import apply_groups
from .models import KeycloakIdentity

logger = logging.getLogger(__name__)

CLOCK_LEEWAY_SECONDS = 30  # how far Keycloak's clock, or that of another DefectDojo host, may differ from ours

FAILED = "Sign-in failed, please try again"
NO_USERNAME = "Keycloak did not send a usable username. Ask an administrator."
NOT_CONFIGURED = "Sign-in with Keycloak is not configured correctly. Ask an administrator or use a local login."
DEACTIVATED = "Your DefectDojo account is deactivated. Ask an administrator."
USERNAME_EXISTS = 'An account named "{}" already exists in DefectDojo. Ask an administrator.'


class SignInRefused(SuspiciousOperation):
    """The token is genuine, but this person may not sign in. `message` is shown to them."""

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class KeycloakBackend(OIDCAuthenticationBackend):
    _refusal = None

    # Django creates a new backend object for every authenticate() call, so
    # nothing kept on self is shared between requests.
    def authenticate(self, request, **kwargs):
        # Every backend is asked on every login, the password form included. Only
        # the callback view passes a nonce, so nothing else starts a code exchange.
        if request is None or not kwargs.get("nonce"):
            return None
        user = super().authenticate(request, **kwargs)
        if self._refusal is not None:
            raise self._refusal
        return user

    def get_user(self, user_id):
        # Asked on every request: deactivating an account ends its open sessions.
        user = super().get_user(user_id)
        return user if user is not None and user.is_active else None

    # --- The token -------------------------------------------------------------

    def get_token(self, payload):
        answer = super().get_token(payload)
        if not isinstance(answer, dict) or not isinstance(answer.get("id_token"), str):
            raise SuspiciousOperation("the token answer holds no ID token")
        return answer

    def retrieve_matching_jwk(self, token):
        try:
            return super().retrieve_matching_jwk(token)
        except requests.RequestException:
            raise  # some of these are also a ValueError
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            # A key set, a key or a token header without the expected fields.
            raise SuspiciousOperation("could not match the ID token to a signing key") from exc

    def _verify_jws(self, payload, key):
        # Replaces the library's decode step, which allows no clock difference at
        # all: a token issued by a clock one second ahead of ours would fail.
        return jwt.decode(payload, key, algorithms=[self.OIDC_RP_SIGN_ALGO], audience=self.OIDC_RP_CLIENT_ID,
                          leeway=CLOCK_LEEWAY_SECONDS)

    def verify_token(self, token, **kwargs):
        # This checks the signature, the algorithm, the nonce and the times the token
        # holds. The rest, and that there is an expiry at all, is checked here.
        claims = super().verify_token(token, **kwargs)
        audience = claims.get("aud")
        if claims.get("iss") != settings.KEYCLOAK_ISSUER:
            raise SuspiciousOperation("the ID token comes from another issuer")
        if self.OIDC_RP_CLIENT_ID not in (audience if isinstance(audience, list) else [audience]):
            raise SuspiciousOperation("the ID token is for another client (aud)")
        if "azp" in claims and claims["azp"] != self.OIDC_RP_CLIENT_ID:
            raise SuspiciousOperation("the ID token was issued to another client (azp)")
        if "exp" not in claims:
            raise SuspiciousOperation("the ID token has no expiry")
        return claims

    def get_userinfo(self, access_token, id_token, payload):
        return payload  # the verified ID token holds everything needed

    # --- The account -----------------------------------------------------------

    def get_or_create_user(self, access_token, id_token, payload):
        """Return the account, or None with the reason in self._refusal.

        The library would swallow a SuspiciousOperation raised here, and the
        person would never learn why; authenticate() raises it again.
        """
        try:
            return self._sign_in(self.get_userinfo(access_token, id_token, payload))
        except SignInRefused as exc:
            self._refusal = exc
            return None

    def _sign_in(self, claims):
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip() or not sub.isprintable() or len(sub) > 255:
            logger.error("The ID token has no usable 'sub' claim")
            raise SignInRefused(FAILED)
        try:
            groups_to_access = group_map.load(settings.KEYCLOAK_GROUP_MAP)
        except group_map.GroupMapError as exc:
            logger.error("Keycloak sign-in refused, the group map is broken: %s", exc)
            raise SignInRefused(NOT_CONFIGURED) from exc

        # All or nothing: a refusal or an error leaves no half-made account.
        with transaction.atomic():
            identity = self._find_identity(sub) or self._create_identity(sub, claims)
            if not identity.user.is_active:
                raise SignInRefused(DEACTIVATED)
            self._refresh_profile(identity.user, claims)
            apply_groups(identity, self._groups(identity.user, claims), groups_to_access)
        return self.UserModel.objects.get(pk=identity.user_id)  # with the is_staff just set

    def _find_identity(self, sub):
        return KeycloakIdentity.objects.select_related("user").filter(issuer=settings.KEYCLOAK_ISSUER, sub=sub).first()

    def _create_identity(self, sub, claims):
        username = self._username(claims)
        if not self.UserModel.objects.filter(username__iexact=username).exists():
            try:
                with transaction.atomic():
                    # Dojo_User, as in DefectDojo's own "add user": its signals
                    # give new accounts their announcement.
                    user = Dojo_User(username=username)
                    user.set_unusable_password()
                    user.save()
                    identity = KeycloakIdentity.objects.create(
                        user_id=user.pk, issuer=settings.KEYCLOAK_ISSUER, sub=sub)
            except IntegrityError:
                pass
            else:
                logger.info("Created the DefectDojo account %r for a Keycloak user", username)
                return identity
        # The name is taken: by another account, or by this very person in a
        # parallel sign-in that finished a moment ago.
        identity = self._find_identity(sub)
        if identity is None:
            raise SignInRefused(USERNAME_EXISTS.format(username))
        return identity

    def _username(self, claims):
        """The preferred_username in the form Django stores, under DefectDojo's own rules for usernames."""
        username = claims.get("preferred_username")
        if isinstance(username, str):
            try:
                username = self.UserModel.normalize_username(username)
                return self.UserModel._meta.get_field("username").clean(username, None)
            except ValidationError:
                pass
        logger.warning("The ID token has no usable 'preferred_username' claim")
        raise SignInRefused(NO_USERNAME)

    def _refresh_profile(self, user, claims):
        """Take over name and email. A claim that is absent or unusable changes nothing."""
        new = {}
        for claim, field in (("given_name", "first_name"), ("family_name", "last_name")):
            value = claims.get(claim)
            if isinstance(value, str):
                printable = "".join(c for c in value if c.isprintable())  # PostgreSQL refuses NUL
                new[field] = printable[:self.UserModel._meta.get_field(field).max_length]
        email = self._email(user, claims)
        if email is not None:
            new["email"] = email
        changed = [field for field, value in new.items() if getattr(user, field) != value]
        if changed:
            for field in changed:
                setattr(user, field, new[field])
            user.save(update_fields=changed)

    def _email(self, user, claims):
        email = claims.get("email")
        if email is None or email == "":
            return None
        try:
            if not isinstance(email, str) or not email.isprintable():
                raise ValidationError("not text")
            email = self.UserModel._meta.get_field("email").clean(email, None)
        except ValidationError:
            logger.warning("Keycloak sent an invalid email address for %r; email left unchanged", user.username)
            return None
        if email_taken(email, exclude_pk=user.pk):
            logger.warning("The email address Keycloak sent for %r belongs to another account; email left unchanged",
                           user.username)
            return None
        return email

    def _groups(self, user, claims):
        groups = claims.get("groups")
        if isinstance(groups, list) and all(isinstance(g, str) for g in groups):
            return groups
        logger.warning("The ID token of %r has no 'groups' list (is the groups mapper set on the Keycloak client?); "
                       "treated as no groups", user.username)
        return []
