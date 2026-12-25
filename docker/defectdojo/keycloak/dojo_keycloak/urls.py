from django.urls import path
from mozilla_django_oidc.views import OIDCAuthenticationRequestView

from .views import KeycloakCallbackView

# The names are the ones the OIDC library looks up. Its logout URL is left out.
urlpatterns = [
    path("oidc/authenticate/", OIDCAuthenticationRequestView.as_view(), name="oidc_authentication_init"),
    path("oidc/callback/", KeycloakCallbackView.as_view(), name="oidc_authentication_callback"),
]
