"""Superset configuration for the repo-scan dashboard.

Every value that differs per environment comes from an environment variable,
so the same image runs locally and in the air-gapped production network.
"""
import os

from cachelib.redis import RedisCache


def _env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"Missing required environment variable {name}")
    return value


SECRET_KEY = _env("SUPERSET_SECRET_KEY")

SQLALCHEMY_DATABASE_URI = (
    f"postgresql+psycopg2://{_env('METADATA_DB_USER')}:{_env('METADATA_DB_PASSWORD')}"
    f"@{_env('METADATA_DB_HOST')}:{_env('METADATA_DB_PORT', '5432')}/{_env('METADATA_DB_NAME')}"
)

REDIS_HOST = _env("REDIS_HOST", "redis")
REDIS_PORT = int(_env("REDIS_PORT", "6379"))

_cache = {
    "CACHE_TYPE": "RedisCache",
    "CACHE_DEFAULT_TIMEOUT": 300,
    "CACHE_REDIS_HOST": REDIS_HOST,
    "CACHE_REDIS_PORT": REDIS_PORT,
}
CACHE_CONFIG = {**_cache, "CACHE_KEY_PREFIX": "superset_cache_", "CACHE_REDIS_DB": 1}
DATA_CACHE_CONFIG = {**_cache, "CACHE_KEY_PREFIX": "superset_data_", "CACHE_REDIS_DB": 2}
FILTER_STATE_CACHE_CONFIG = {**_cache, "CACHE_KEY_PREFIX": "superset_filter_", "CACHE_REDIS_DB": 3}
EXPLORE_FORM_DATA_CACHE_CONFIG = {**_cache, "CACHE_KEY_PREFIX": "superset_explore_", "CACHE_REDIS_DB": 4}
RESULTS_BACKEND = RedisCache(host=REDIS_HOST, port=REDIS_PORT, key_prefix="superset_results", db=5)

FEATURE_FLAGS = {
    # Restrict dashboards to the roles listed on them (on top of dataset access).
    "DASHBOARD_RBAC": True,
    # Apply RLS to SQL Lab queries too. Division roles get no SQL Lab access
    # anyway; this is a second line of defence.
    "RLS_IN_SQLLAB": True,
}

# Exposes /api/v1/security/roles etc. so RBAC can be inspected/managed via API.
FAB_ADD_SECURITY_API = True

# Air-gapped: never call out to the internet.
# dnspython is removed from the image (unpatchable CVEs on Python 3.10), so
# make sure email validation never attempts DNS deliverability lookups.
import email_validator  # noqa: E402

email_validator.CHECK_DELIVERABILITY = False

TALISMAN_ENABLED = _env("TALISMAN_ENABLED", "false").lower() == "true"
MAPBOX_API_KEY = ""
SCREENSHOT_LOCATE_WAIT = 0

ROW_LIMIT = 50000
SQLLAB_CTAS_NO_LIMIT = False

# Site-specific overrides (LDAP/AD login, CSP, cache tuning, ...) without
# rebuilding the image: mount a file at /app/pythonpath/superset_config_override.py.
# Anything defined there replaces the values above.
try:
    from superset_config_override import *  # noqa: F401,F403
except ImportError:
    pass
