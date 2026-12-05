"""Package constants."""

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
BLOCKED_STATUS_CODES = frozenset({403, 429})

SAFE_RESPONSE_HEADERS = frozenset(
    {"cache-control", "content-language", "content-location", "date", "etag", "last-modified"}
)

VALID_PROXIES = frozenset({"none", "custom", "decodo", "byteful"})
VALID_CLEANING_LEVELS = frozenset({"minimal", "standard", "maximum"})
