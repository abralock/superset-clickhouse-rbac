from django.urls import path

from .views import KeycloakCallbackView, KeycloakRequestView

# The names are the ones the OIDC library looks up. Its logout URL is left out.
urlpatterns = [
    path("oidc/authenticate/", KeycloakRequestView.as_view(), name="oidc_authentication_init"),
    path("oidc/callback/", KeycloakCallbackView.as_view(), name="oidc_authentication_callback"),
]
