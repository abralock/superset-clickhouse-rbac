from django.apps import AppConfig


class DojoKeycloakConfig(AppConfig):
    name = "dojo_keycloak"
    verbose_name = "Keycloak sign-in"
    default_auto_field = "django.db.models.AutoField"

    def ready(self):
        from . import signals  # noqa: F401
