import logging
from collections.abc import Iterable

from django.db import transaction

from dojo.models import Product_Type

from .group_map import GroupMap
from .models import KeycloakGrant, KeycloakIdentity

logger = logging.getLogger(__name__)


@transaction.atomic
def apply_groups(identity: KeycloakIdentity, groups: Iterable[str], group_map: GroupMap) -> None:
    """Make the account's Product Type memberships and is_staff follow its groups.

    Only memberships this add-on granted are ever withdrawn. A membership that
    already exists without a grant (granted by hand) is left alone and unrecorded.
    is_superuser is never touched.
    """
    groups = list(groups)
    identity = KeycloakIdentity.objects.select_for_update().select_related("user").get(pk=identity.pk)
    user = identity.user
    wanted_names = group_map.product_types_for(groups)
    found = {pt.name: pt for pt in Product_Type.objects.filter(name__in=wanted_names)}
    for missing in sorted(wanted_names - set(found)):
        logger.warning("Keycloak group map names Product Type %r, which does not exist; skipped", missing)

    granted = {g.product_type_id: g for g in identity.grants.all()}
    wanted_ids = {pt.pk for pt in found.values()}

    for pt in found.values():
        members = pt.authorized_users
        if pt.pk in granted:
            if not members.filter(pk=user.pk).exists():
                members.add(user.pk)
            continue
        if members.filter(pk=user.pk).exists():
            continue  # granted by hand: leave it, record nothing
        members.add(user.pk)
        KeycloakGrant.objects.create(identity=identity, product_type=pt)

    for pt_id, grant in granted.items():
        if pt_id not in wanted_ids:
            grant.product_type.authorized_users.remove(user.pk)
            grant.delete()

    staff = group_map.is_staff(groups)
    if user.is_staff != staff and not (user.is_superuser and not staff):
        user.is_staff = staff
        user.save(update_fields=["is_staff"])
