"""Signal receivers, connected while the add-on is disabled too.

membership_removed keeps KeycloakGrant rows true to the memberships that exist.

A grant row says "this add-on added this membership". If the membership is
removed by anyone (UI, API v2 via .set(), admin, code), the row is stale and
would later make a hand-granted membership look like ours. Both directions of
the m2m (Product_Type side and user side) are handled; pre_clear carries no
pk_set, so a clear removes every grant of the instance.

refuse_api_token keeps API tokens away from Keycloak accounts: a token never
expires by default and would outlive every change of groups. DefectDojo creates
tokens in several places, all of which save the model.
It stops new and changed tokens only. That is enough as long as an identity is
only ever made together with a new account (backend.py), which has no token and
no password. Whoever links an existing account to Keycloak must delete its token
and make its password unusable, or both go on working beside Keycloak.
"""
from django.core.exceptions import PermissionDenied
from django.db.models.signals import m2m_changed, pre_save
from django.dispatch import receiver
from rest_framework.authtoken.models import Token, TokenProxy

from dojo.models import Product_Type

from .models import KeycloakGrant, KeycloakIdentity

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


# Django's admin site saves TokenProxy, which is a sender of its own.
@receiver(pre_save, sender=Token, dispatch_uid="dojo_keycloak_refuse_api_token")
@receiver(pre_save, sender=TokenProxy, dispatch_uid="dojo_keycloak_refuse_api_token")
def refuse_api_token(sender, instance, **kwargs):
    if KeycloakIdentity.objects.filter(user_id=instance.user_id).exists():
        raise PermissionDenied("Accounts that sign in with Keycloak cannot have an API token")
