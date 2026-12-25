from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import Client

from dojo_keycloak.conf import MAX_SESSION_SECONDS

from .test_signin import SignInTestCase

User = get_user_model()
KEY = "keycloak_signed_in_at"
HOUR, MINUTE = 3600, 60


class SessionLimitTest(SignInTestCase):
    def setUp(self):
        super().setUp()
        self.kc.sign_in(self.client)
        self.start = self.client.session[KEY]

    def get_at(self, seconds, path="/profile", client=None):
        """Open a page `seconds` after the sign-in."""
        with mock.patch("dojo_keycloak.middleware.time") as clock:
            clock.time.return_value = self.start + seconds
            return (client or self.client).get(path)

    def set_timestamp(self, value):
        session = self.client.session
        session[KEY] = value
        session.save()

    def assertEnded(self, response, path="/profile"):
        self.assertRedirects(response, f"/login?next={path}", fetch_redirect_response=False)
        self.assertIsNone(self.signed_in_as())

    def test_active_session_ends_after_12_hours(self):
        self.assertEqual(MAX_SESSION_SECONDS, 43200)
        for hour in range(12):
            self.assertEqual(self.get_at(hour * HOUR).status_code, 200, hour)
        self.assertEqual(self.get_at(11 * HOUR + 59 * MINUTE).status_code, 200)
        self.assertEqual(self.client.session[KEY], self.start)
        cookie = self.client.cookies[settings.SESSION_COOKIE_NAME].value
        self.assertEnded(self.get_at(12 * HOUR + MINUTE))
        # The session is gone on the server too: the old cookie opens nothing.
        stolen = Client()
        stolen.cookies[settings.SESSION_COOKIE_NAME] = cookie
        self.assertEnded(self.get_at(HOUR, client=stolen))

    def test_limit_is_exact(self):
        self.assertEqual(self.get_at(12 * HOUR - 0.5).status_code, 200)
        self.assertEnded(self.get_at(12 * HOUR))

    def test_session_without_timestamp_is_ended(self):
        session = self.client.session
        del session[KEY]
        session.save()
        self.assertEnded(self.client.get("/profile"))

    def test_unusable_timestamp_ends_the_session(self):
        for value in (None, "", str(self.start), [self.start], {}, True, float(self.start), float("nan"), 0, -1,
                      self.start + HOUR):
            with self.subTest(value=value):
                self.client = Client()
                self.kc.sign_in(self.client)
                self.set_timestamp(value)
                self.assertEnded(self.client.get("/profile"))

    def test_clock_set_back_ends_the_session(self):
        self.assertEnded(self.get_at(-HOUR))

    def test_small_clock_difference_is_allowed(self):
        """The sign-in time may lie up to 30 seconds ahead; the end after 12 hours does not move."""
        for ahead, accepted in [(20, True), (30, True), (31, False), (120, False)]:
            with self.subTest(ahead=ahead):
                self.client = Client()
                self.kc.sign_in(self.client)
                self.start = self.client.session[KEY]
                response = self.get_at(-ahead)
                if accepted:
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(self.get_at(12 * HOUR - 1).status_code, 200)
                    self.assertEnded(self.get_at(12 * HOUR))
                else:
                    self.assertEnded(response)

    def test_signing_in_again_starts_a_new_12_hours(self):
        self.set_timestamp(self.start - 11 * HOUR)
        self.kc.sign_in(self.client)
        self.assertEqual(self.get_at(11 * HOUR).status_code, 200)

    def test_public_page_still_opens(self):
        """The person is signed out; the request itself goes on."""
        response = self.get_at(13 * HOUR, "/login")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.wsgi_request.user.is_authenticated)
        self.assertIsNone(self.signed_in_as())

    def test_local_login_not_limited(self):
        User.objects.create_user("local", password="Passw0rd!x")
        client = Client()
        client.post("/login", {"username": "local", "password": "Passw0rd!x"})
        self.assertEqual(self.get_at(13 * HOUR, client=client).status_code, 200)
        self.assertEqual(self.signed_in_as(client), "local")

    def test_anonymous_request(self):
        self.assertEqual(Client().get("/login").status_code, 200)

    def test_api_with_expired_session_is_refused(self):
        User.objects.filter(username="alice").update(is_superuser=True)  # else 403 whatever the session's age
        for path in ("/api/v2/users/", "/api/v3/organizations"):
            with self.subTest(path=path):
                self.client = Client()
                self.kc.sign_in(self.client)
                self.start = self.client.session[KEY]
                self.assertEqual(self.get_at(11 * HOUR, path).status_code, 200)
                self.assertIn(self.get_at(12 * HOUR + MINUTE, path).status_code, (401, 403))
                self.assertIsNone(self.signed_in_as())
