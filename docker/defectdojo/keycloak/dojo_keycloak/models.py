from django.conf import settings
from django.db import models


class KeycloakIdentity(models.Model):
    """Links a Keycloak identity (issuer + sub, never reused) to a DefectDojo account."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="keycloak_identity")
    issuer = models.CharField(max_length=255)
    sub = models.CharField(max_length=255)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["issuer", "sub"], name="dojo_keycloak_issuer_sub_uniq")]


class KeycloakGrant(models.Model):
    """A Product Type membership this add-on granted (and may withdraw)."""

    identity = models.ForeignKey(KeycloakIdentity, on_delete=models.CASCADE, related_name="grants")
    product_type = models.ForeignKey("dojo.Product_Type", on_delete=models.CASCADE, related_name="+")

    class Meta:
        constraints = [models.UniqueConstraint(fields=["identity", "product_type"], name="dojo_keycloak_grant_uniq")]
