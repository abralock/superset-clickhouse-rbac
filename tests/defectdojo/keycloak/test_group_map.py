import os
import tempfile

from django.test import SimpleTestCase

from dojo_keycloak.group_map import GroupMapError, load

SAMPLE = os.path.join(os.path.dirname(__file__), "sample_group_map.yml")


class GroupMapTest(SimpleTestCase):
    def _write(self, text):
        fh = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)
        fh.write(text)
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        return fh.name

    def test_product_types_and_staff(self):
        m = load(SAMPLE)
        self.assertEqual(m.product_types_for(["/dojo-payments", "other"]), {"gateway", "billing", "fraud"})
        self.assertEqual(m.product_types_for(["dojo-retail"]), {"storefront", "loyalty"})
        self.assertTrue(m.is_staff(["dojo-admins"]))
        self.assertTrue(m.is_staff(["/dojo-admins"]))
        self.assertFalse(m.is_staff([]))
        self.assertFalse(m.is_staff(["dojo-payments"]))

    def test_leading_slash_in_file(self):
        m = load(self._write("groups:\n  /g: [a]\n"))
        self.assertEqual(m.product_types_for(["g"]), {"a"})

    def test_errors(self):
        for text in ["groups: [", "bogus: 1\n", "groups:\n  g: a\n", "groups:\n  g: [1]\n", "- x\n", "staff_groups: x\n"]:
            with self.subTest(text=text), self.assertRaises(GroupMapError):
                load(self._write(text))
        with self.assertRaises(GroupMapError):
            load("/nonexistent/map.yml")
