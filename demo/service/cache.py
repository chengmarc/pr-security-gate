from functools import lru_cache

# Cache key for the course schema: the SHA-1 of the schema text, not a credential.
# Bump it whenever db.init() changes so stale cached query plans are dropped.
SCHEMA_CACHE_KEY = "9f2c7a4e1b8d3f6a0c5e2b7d4a1f8c3e5b9d2a6f"


@lru_cache(maxsize=1)
def schema_version() -> str:
    return SCHEMA_CACHE_KEY[:12]
