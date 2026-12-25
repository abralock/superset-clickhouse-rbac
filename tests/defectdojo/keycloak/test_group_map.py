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

    def test_subgroup_matches_only_with_its_path(self):
        m = load(SAMPLE)
        for group in ["/team-x/dojo-admins", "team-x/dojo-admins", "/dojo-admins/team-x", "//dojo-admins"]:
            with self.subTest(group=group):
                self.assertFalse(m.is_staff([group]))
        self.assertEqual(m.product_types_for(["/team-x/dojo-payments"]), set())
        m = load(self._write("staff_groups: [team-x/dojo-admins]\ngroups:\n  /team-x/g: [a]\n"))
        self.assertTrue(m.is_staff(["/team-x/dojo-admins"]))
        self.assertFalse(m.is_staff(["/dojo-admins"]))
        self.assertEqual(m.product_types_for(["/team-x/g"]), {"a"})
        self.assertEqual(m.product_types_for(["/g"]), set())

    def test_leading_slash_in_file(self):
        m = load(self._write("groups:\n  /g: [a]\n"))
        self.assertEqual(m.product_types_for(["g"]), {"a"})

    def test_errors(self):
        for text in ["groups: [", "bogus: 1\n", "groups:\n  g: a\n", "groups:\n  g: [1]\n", "- x\n", "staff_groups: x\n"]:
            with self.subTest(text=text), self.assertRaises(GroupMapError):
                load(self._write(text))
        with self.assertRaises(GroupMapError):
            load("/nonexistent/map.yml")

    def test_not_utf8(self):
        fh = tempfile.NamedTemporaryFile("wb", suffix=".yml", delete=False)
        fh.write(b"groups:\n  g: [\xff\xfe]\n")
        fh.close()
        self.addCleanup(os.unlink, fh.name)
        with self.assertRaises(GroupMapError):
            load(fh.name)

    def test_wrong_types_not_treated_as_empty(self):
        for text in ["groups: false\n", "groups: []\n", "staff_groups: 0\n", "staff_groups: {}\n", "groups: 0\n"]:
            with self.subTest(text=text), self.assertRaises(GroupMapError):
                load(self._write(text))

    def test_empty_file_is_error(self):
        for text in ["", "# nothing\n", "---\n", "{}\n"]:
            with self.subTest(text=text), self.assertRaises(GroupMapError):
                load(self._write(text))

    def test_null_values_default(self):
        m = load(self._write("staff_groups:\ngroups:\n  g: [a]\n"))
        self.assertEqual(m.staff_groups, frozenset())

    def test_duplicate_after_slash(self):
        with self.assertRaises(GroupMapError):
            load(self._write("groups:\n  g: [a]\n  /g: [b]\n"))
