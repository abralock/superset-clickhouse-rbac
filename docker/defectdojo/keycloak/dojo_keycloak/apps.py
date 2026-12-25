from django.apps import AppConfig
from django.conf import settings


class DojoKeycloakConfig(AppConfig):
    name = "dojo_keycloak"
    verbose_name = "Keycloak sign-in"
    default_auto_field = "django.db.models.AutoField"

    def ready(self):
        from . import signals  # noqa: F401

        if not hasattr(settings, "KEYCLOAK_ISSUER"):  # sign-in is off, see conf.activate
            return
        # Not in conf.py: views and models cannot be imported while settings load.
        # dojo/urls.py reads this setting when it is imported, which is later.
        from django.urls import include, path

        settings.EXTRA_URL_PATTERNS = [
            *getattr(settings, "EXTRA_URL_PATTERNS", []),
            path(settings.URL_PREFIX, include("dojo_keycloak.urls")),
        ]
