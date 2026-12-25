import os

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from dojo.models import Dojo_User, Product_Type
from dojo_keycloak.access import apply_groups
from dojo_keycloak.group_map import load
from dojo_keycloak.models import KeycloakGrant, KeycloakIdentity

SAMPLE = os.path.join(os.path.dirname(__file__), "sample_group_map.yml")


class ApplyGroupsTest(TestCase):
    def setUp(self):
        self.pt = {n: Product_Type.objects.create(name=n) for n in ["gateway", "billing", "fraud", "storefront", "loyalty", "manual"]}
        self.user = get_user_model().objects.create(username="alice")
        self.ident = KeycloakIdentity.objects.create(user=self.user, issuer="https://kc/realms/x", sub="s1")
        self.map = load(SAMPLE)

    def types(self):
        return {pt.name for pt in Product_Type.objects.filter(authorized_users=self.user.pk)}

    def test_follow_groups(self):
        apply_groups(self.ident, ["dojo-payments"], self.map)
        self.assertEqual(self.types(), {"gateway", "billing", "fraud"})
        apply_groups(self.ident, ["dojo-retail"], self.map)
        self.assertEqual(self.types(), {"storefront", "loyalty"})
        apply_groups(self.ident, [], self.map)
        self.assertEqual(self.types(), set())
        self.assertEqual(KeycloakGrant.objects.count(), 0)

    def test_hand_granted_survives(self):
        self.pt["manual"].authorized_users.add(self.user.pk)
        self.pt["gateway"].authorized_users.add(self.user.pk)
        apply_groups(self.ident, ["dojo-payments"], self.map)
        self.assertEqual(KeycloakGrant.objects.filter(identity=self.ident).count(), 2)  # billing, fraud only
        apply_groups(self.ident, [], self.map)
        self.assertEqual(self.types(), {"manual", "gateway"})

    def test_removed_line_withdraws(self):
        apply_groups(self.ident, ["dojo-payments"], self.map)
        from dojo_keycloak.group_map import GroupMap
        smaller = GroupMap(staff_groups=self.map.staff_groups, groups={"dojo-retail": self.map.groups["dojo-retail"]})
        apply_groups(self.ident, ["dojo-payments"], smaller)
        self.assertEqual(self.types(), set())

    def test_staff_follows_groups_superuser_untouched(self):
        apply_groups(self.ident, ["dojo-admins"], self.map)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_staff)
        self.assertFalse(self.user.is_superuser)
        apply_groups(self.ident, [], self.map)
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_staff)
        self.user.is_superuser = True
        self.user.save()
        apply_groups(self.ident, ["dojo-admins"], self.map)
        apply_groups(self.ident, [], self.map)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_superuser)

    def test_unknown_product_type_skipped_with_warning(self):
        Product_Type.objects.filter(name="fraud").delete()
        with self.assertLogs("dojo_keycloak.access", "WARNING") as cm:
            apply_groups(self.ident, ["dojo-payments"], self.map)
        self.assertEqual(len(cm.records), 1)
        self.assertIn("fraud", cm.output[0])
        self.assertEqual(self.types(), {"gateway", "billing"})

    def test_superuser_keeps_is_staff(self):
        self.user.is_superuser = True
        self.user.is_staff = True
        self.user.save()
        apply_groups(self.ident, [], self.map)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_staff)

    def _stale(self):
        apply_groups(self.ident, ["dojo-payments"], self.map)
        self.assertTrue(KeycloakGrant.objects.filter(identity=self.ident, product_type=self.pt["gateway"]).exists())

    def _regrant_by_hand_then_signin_without_group(self):
        self.assertFalse(KeycloakGrant.objects.filter(identity=self.ident, product_type=self.pt["gateway"]).exists())
        self.pt["gateway"].authorized_users.add(self.user.pk)
        apply_groups(self.ident, [], self.map)
        self.assertIn("gateway", self.types())

    def test_stale_grant_after_ui_revoke(self):
        self._stale()
        admin = get_user_model().objects.create(username="adm", is_staff=True, is_superuser=True)
        self.client.force_login(admin)
        url = reverse("revoke_user_from_product_type", args=(self.user.pk, self.pt["gateway"].pk))
        self.assertEqual(self.client.post(url).status_code, 302)
        self.assertNotIn("gateway", self.types())
        self._regrant_by_hand_then_signin_without_group()

    def test_stale_grant_after_product_type_side_remove_set_clear(self):
        for how in ("remove", "set", "clear"):
            with self.subTest(how=how):
                apply_groups(self.ident, [], self.map)
                self._stale()
                pt = self.pt["gateway"]
                if how == "remove":
                    pt.authorized_users.remove(self.user.pk)
                elif how == "set":
                    pt.authorized_users.set([])
                else:
                    pt.authorized_users.clear()
                self._regrant_by_hand_then_signin_without_group()
                pt.authorized_users.remove(self.user.pk)

    def test_stale_grant_after_user_side_remove_clear(self):
        for how in ("remove", "clear"):
            with self.subTest(how=how):
                apply_groups(self.ident, [], self.map)
                self._stale()
                dj = Dojo_User.objects.get(pk=self.user.pk)
                if how == "remove":
                    dj.authorized_product_types.remove(self.pt["gateway"])
                else:
                    dj.authorized_product_types.clear()
                self._regrant_by_hand_then_signin_without_group()
                self.pt["gateway"].authorized_users.remove(self.user.pk)

    def test_clear_keeps_other_users_grants(self):
        other = get_user_model().objects.create(username="bob")
        oi = KeycloakIdentity.objects.create(user=other, issuer="https://kc/realms/x", sub="s2")
        apply_groups(self.ident, ["dojo-payments"], self.map)
        apply_groups(oi, ["dojo-payments"], self.map)
        Dojo_User.objects.get(pk=self.user.pk).authorized_product_types.clear()
        self.assertEqual(KeycloakGrant.objects.filter(identity=oi).count(), 3)
        self.assertEqual(KeycloakGrant.objects.filter(identity=self.ident).count(), 0)
