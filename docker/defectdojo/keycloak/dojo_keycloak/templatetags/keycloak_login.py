from urllib.parse import urlencode

from django import template
from django.conf import settings
from django.urls import reverse
from django.utils.html import conditional_escape, format_html
from django.utils.safestring import mark_safe

register = template.Library()


@register.filter
def after_form(html, addition):
    """Insert `addition` after the last </form> of `html`, or at the end if there is none."""
    before, end_tag, after = conditional_escape(html).rpartition("</form>")
    if not end_tag:
        before, after = after, ""
    return mark_safe(before + end_tag + conditional_escape(addition) + after)  # noqa: S308 both parts are escaped


@register.simple_tag(takes_context=True)
def keycloak_button(context):
    url = reverse("oidc_authentication_init")
    if context.get("next"):  # checked by the login view, and again by the sign-in view
        url += "?" + urlencode({"next": context["next"]})
    return format_html(
        '<a class="btn btn-primary login-btn" id="keycloak-login" href="{}" '
        'style="display: flex; align-items: center; justify-content: center; margin-top: 1rem;">{}</a>',
        url, settings.KEYCLOAK_BUTTON_TEXT)
