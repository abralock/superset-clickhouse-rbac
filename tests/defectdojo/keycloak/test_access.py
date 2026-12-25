import os

from django.contrib.auth import get_user_model
from django.test import TestCase

from dojo.models import Product_Type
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
