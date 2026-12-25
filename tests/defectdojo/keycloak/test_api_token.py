from django.contrib.auth import get_user_model
from django.core import mail
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.test import Client
from rest_framework.authtoken.models import Token, TokenProxy

from dojo.models import Dojo_User, Product_Type

from .test_signin import SignInTestCase

User = get_user_model()
NEW_PASSWORD = "N3w-Passw0rd!xyz"


class LinkedAccountTest(SignInTestCase):
    def setUp(self):
        super().setUp()
        self.kc.sign_in(self.client)
        self.alice = User.objects.get(username="alice")
        self.admin = User.objects.create_superuser("root", password="Passw0rd!x")

    def as_admin(self):
        client = Client()
        client.force_login(self.admin, backend="django.contrib.auth.backends.ModelBackend")
        return client

    def test_linked_account_cannot_get_token(self):
        for answer in (self.client.get("/api/key-v2"), self.client.post("/api/key-v2", {"id": self.alice.pk})):
            # DefectDojo's "permission denied" page, which it sends with status 400 (dojo/views.py).
            self.assertTemplateUsed(answer, "403.html")
            self.assertEqual(answer.status_code, 400)
        self.assertEqual(Token.objects.count(), 0)

    def test_admin_cannot_create_token_for_linked_account(self):
        for user in (self.alice, Dojo_User.objects.get(pk=self.alice.pk)):
            for model in (Token, TokenProxy):  # Django's admin site saves the second one
                with self.subTest(user=type(user), model=model), self.assertRaises(PermissionDenied), transaction.atomic():
                    model.objects.create(user=user)
        response = self.as_admin().post(f"/api/v2/users/{self.alice.pk}/reset_api_token/")
        self.assertEqual(response.status_code, 403)
        self.assertEqual(Token.objects.count(), 0)

    def test_token_cannot_be_moved_to_a_linked_account(self):
        token = Token.objects.create(user=self.admin)
        token.user = self.alice
        with self.assertRaises(PermissionDenied), transaction.atomic():
            token.save()
        self.assertEqual(Token.objects.get().user, self.admin)

    def test_session_api_works_for_linked_account(self):
        for path, key in (("/api/v2/product_types/", "name"), ("/api/v3/organizations", "name")):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual({pt[key] for pt in response.json()["results"]}, {"gateway", "billing", "fraud"})
        self.assertGreater(Product_Type.objects.count(), 3)

    def test_linked_account_cannot_set_password(self):
        for current in ("", "!", self.alice.password):
            self.client.post("/change_password", {
                "current_password": current, "new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD})
        response = self.client.post("/password_reset/", {"email": self.alice.email})
        self.assertRedirects(response, "/password_reset/done/", fetch_redirect_response=False)
        self.assertEqual(mail.outbox, [])
        self.alice.refresh_from_db()
        self.assertFalse(self.alice.has_usable_password())


class LocalAccountTest(SignInTestCase):
    def setUp(self):
        super().setUp()
        self.local = User.objects.create_user("local", email="local@corp.example", password="Passw0rd!x")
        Product_Type.objects.get(name="loyalty").authorized_users.add(self.local.pk)

    def test_local_account_token_works_v2_and_v3(self):
        self.client.post("/login", {"username": "local", "password": "Passw0rd!x"})
        self.assertEqual(self.client.get("/api/key-v2").status_code, 200)
        first = Token.objects.get(user=self.local).key
        self.assertRedirects(self.client.post("/api/key-v2", {"id": self.local.pk}), "/api/key-v2")
        key = Token.objects.get(user=self.local).key
        self.assertNotEqual(key, first)
        for path in ("/api/v2/product_types/", "/api/v3/organizations"):
            with self.subTest(path=path):
                response = Client().get(path, headers={"authorization": f"Token {key}"})
                self.assertEqual(response.status_code, 200)
                self.assertEqual([pt["name"] for pt in response.json()["results"]], ["loyalty"])

    def test_password_reset_reaches_a_local_account(self):
        """The counterpart that shows the refusal above is about the account, not the mail setup."""
        self.client.post("/password_reset/", {"email": self.local.email})
        self.assertEqual([m.to for m in mail.outbox], [["local@corp.example"]])
