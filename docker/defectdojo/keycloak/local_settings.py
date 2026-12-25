# Activates the Keycloak add-on when DD_KEYCLOAK_ENABLED=true (see AGENTS.md).
# If you mount your own local_settings.py, add these two lines to it.
from dojo_keycloak.conf import activate

activate(globals())
