"""Keep KeycloakGrant rows true to the memberships that exist.

A grant row says "this add-on added this membership". If the membership is
removed by anyone (UI, API v2 via .set(), admin, code), the row is stale and
would later make a hand-granted membership look like ours. Both directions of
the m2m (Product_Type side and user side) are handled; pre_clear carries no
pk_set, so a clear removes every grant of the instance.
"""
from django.db.models.signals import m2m_changed
from django.dispatch import receiver

from dojo.models import Product_Type

from .models import KeycloakGrant

Through = Product_Type.authorized_users.through


@receiver(m2m_changed, sender=Through, dispatch_uid="dojo_keycloak_membership_removed")
def membership_removed(sender, instance, action, reverse, pk_set, **kwargs):
    if action not in {"pre_remove", "pre_clear"}:
        return
    grants = KeycloakGrant.objects.all()
    if reverse:  # instance is the user; pk_set holds Product Type ids
        grants = grants.filter(identity__user_id=instance.pk)
        if action == "pre_remove":
            grants = grants.filter(product_type_id__in=pk_set)
    else:  # instance is the Product Type; pk_set holds user ids
        grants = grants.filter(product_type_id=instance.pk)
        if action == "pre_remove":
            grants = grants.filter(identity__user_id__in=pk_set)
    grants.delete()
