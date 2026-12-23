"""Validated client configuration with optional YAML file support."""

from __future__ import annotations

import json
import logging
import math
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from platformdirs import user_cache_path

from .constants import VALID_CLEANING_LEVELS, VALID_PROXIES
from .utils.durations import parse_duration

logger = logging.getLogger("pagefetch.config")

VALID_SOLVERS = frozenset({"auto", "none", "capsolver", "2captcha"})
VALID_BLOCK_LEVELS = frozenset({"minimal", "balanced", "aggressive"})
VALID_SESSION_ROTATION = frozenset({"sticky", "rotate"})
VALID_STEALTH_LEVELS = frozenset({"off", "balanced", "max"})
VALID_SCREENSHOT_MODES = frozenset({"none", "viewport", "full"})
VALID_SCREENSHOT_FORMATS = frozenset({"png", "jpeg"})
VALID_OUTPUT_FORMATS = frozenset({"markdown", "json", "html", "structure", "raw"})
VALID_HIDDEN_TEXT_MODES = frozenset({"mark", "drop"})

# Stealth presets override multiple individual options in one shot.
# Explicit field values always take precedence over the preset defaults.
_STEALTH_PRESETS: dict[str, dict[str, object]] = {
    "off": {
        "humanize": False,
        "block_level": "aggressive",
        "request_pacing": 0.0,
        "session_rotation": "sticky",
    },
    "balanced": {
        "humanize": True,
        "block_level": "minimal",
        "request_pacing": 0.5,
        "session_rotation": "sticky",
    },
    "max": {
        "humanize": True,
        "block_level": "minimal",
        "request_pacing": 2.0,
        "session_rotation": "rotate",
    },
}

_ENV_VAR_RE = re.compile(r"\$\{(\w+)(?::([^}]*))?\}")


# What a lone placeholder is converted to. YAML's other spellings (``no``, ``0123``, ``1:30``) are
# as likely to be text, so they stay the text that was given.
_PLAIN_SCALAR_RE = re.compile(r"true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?", re.IGNORECASE)

# Fields whose values are text whatever they look like: a header ``1.10`` must not become ``1.1``.
_TEXT_FIELDS = frozenset({"headers", "cookies"})


def _interpolate_env(value: Any, *, convert: bool = True) -> Any:
    """Recursively substitute ``${VAR}`` and ``${VAR:default}`` in strings.

    With *convert*, a value that is one placeholder may become a number, a boolean or ``None``.
    """
    if isinstance(value, str):
        def _replace(m: re.Match[str]) -> str:
            var, default = m.group(1), m.group(2)
            resolved = os.getenv(var, default)
            if resolved is None:
                raise ValueError(
                    f"configuration uses ${{{var}}}, which is not set; define it "
                    f"or give a default such as ${{{var}:value}}"
                )
            return resolved

        resolved = _ENV_VAR_RE.sub(_replace, value)
        if convert and _ENV_VAR_RE.fullmatch(value) and _PLAIN_SCALAR_RE.fullmatch(resolved):
            return json.loads(resolved.lower())
        return resolved
    if isinstance(value, dict):
        return {k: _interpolate_env(v, convert=convert and k not in _TEXT_FIELDS) for k, v in value.items()}
    if isinstance(value, list):
        return [_interpolate_env(v, convert=convert) for v in value]
    return value


def _coerce_duration_seconds(
    value: Any,
    *,
    name: str,
    allow_none: bool = False,
    allow_float: bool = False,
    positive_only: bool = False,
    zero_as_none: bool = False,
) -> int | float | None:
    """Validate and coerce an integer/float/duration-string field to seconds."""
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{name} cannot be None")
    if isinstance(value, str):
        parsed = parse_duration(value)
        num: int | float = float(parsed) if allow_float else parsed
    elif isinstance(value, bool) or (
        not isinstance(value, int | float)
        if allow_float
        else not isinstance(value, int)
    ):
        kind = "duration string or non-negative number" if allow_float else "duration string or integer"
        suffix = ", or None" if allow_none else ""
        raise ValueError(f"{name} must be a {kind}{suffix}")
    elif allow_float and not math.isfinite(value):
        raise ValueError(f"{name} must be a finite number")
    else:
        num = float(value) if allow_float else int(value)

    if zero_as_none and num == 0:
        return None
    if positive_only:
        if num <= 0:
            raise ValueError(f"{name} must be positive")
    elif num < 0:
        raise ValueError(f"{name} cannot be negative")
    return num


def _normalize_headers_input(headers: Any) -> dict[str, str]:
    """Normalize dict/Mapping, None, or ``'Name: Value'`` sequence into a stripped header dict."""
    if headers is None:
        return {}
    if isinstance(headers, Mapping):
        return {str(k).strip(): str(v).strip() for k, v in headers.items() if str(k).strip()}
    if isinstance(headers, list | tuple):
        return {
            k.strip(): v.strip()
            for item in headers
            if isinstance(item, str) and ":" in item
            for k, v in [item.split(":", 1)]
            if k.strip()
        }
    raise ValueError("headers must be a dictionary")


def _validate_enum(value: Any, valid: frozenset[str], name: str) -> None:
    if not isinstance(value, str) or value not in valid:
        raise ValueError(f"{name} must be one of {sorted(valid)}")


def normalize_proxy_country(value: Any) -> str:
    """Return a proxy exit country as a lowercase ISO code, or ``any`` (provider's random pool)."""
    if not isinstance(value, str):
        raise ValueError("proxy_country must be a two-letter ISO country code or 'any'")
    code = value.strip().lower()
    if code == "uk":
        return "gb"
    if code == "any" or (len(code) == 2 and code.isascii() and code.isalpha()):
        return code
    raise ValueError("proxy_country must be a two-letter ISO country code or 'any'")


def _normalize_path_field(value: Any, name: str, *, default: Path | None = None) -> Path | None:
    if value is None:
        return default
    if isinstance(value, str):
        if not value.strip():
            raise ValueError(f"{name} must be a non-empty string, Path, or None")
        return Path(value).expanduser()
    if isinstance(value, Path):
        return value.expanduser()
    raise ValueError(f"{name} must be a string, Path, or None")


def _validate_finite_float(
    value: Any,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strict_min: bool = False,
    error_message: str,
) -> float:
    if (
        not isinstance(value, int | float)
        or isinstance(value, bool)
        or not math.isfinite(value)
    ):
        raise ValueError(error_message)
    num = float(value)
    if min_value is not None and (num <= min_value if strict_min else num < min_value):
        raise ValueError(error_message)
    if max_value is not None and num > max_value:
        raise ValueError(error_message)
    return num


def _is_positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _normalize_solver_spec(value: Any) -> str | tuple[str, ...]:
    """Validate and normalize ``solver`` into ``"auto"``, ``"none"``, provider name, or tuple."""
    if isinstance(value, bool):
        raise ValueError(f"solver must be one of {sorted(VALID_SOLVERS)} or a sequence of providers")
    if isinstance(value, str):
        tokens = [part.strip().lower() for part in value.split(",") if part.strip()]
    elif isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        tokens = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("solver sequence items must be non-empty strings")
            tokens.append(item.strip().lower())
    else:
        raise ValueError(f"solver must be one of {sorted(VALID_SOLVERS)} or a sequence of providers")

    if not tokens:
        raise ValueError("solver specification cannot be empty")
    deduped = list(dict.fromkeys(tokens))
    unknown = [tok for tok in deduped if tok not in VALID_SOLVERS]
    if unknown:
        raise ValueError(
            f"unknown solver(s) {unknown!r}; expected values from {sorted(VALID_SOLVERS)}"
        )
    if len(deduped) > 1 and any(tok in {"auto", "none"} for tok in deduped):
        raise ValueError("'auto' and 'none' cannot be combined with other solver names")
    if len(deduped) == 1:
        return deduped[0]
    return tuple(deduped)


@dataclass(slots=True, frozen=True)
class PageFetchConfig:
    proxy: Literal["none", "custom", "decodo", "byteful"] = "none"
    # Full proxy URL for ``proxy``; overrides the provider's ``*_PROXY_URL`` env var when set.
    proxy_url: str | None = field(default=None, repr=False)
    # Exit country when the target has no ccTLD and no PROXY_COUNTRY env override; "any" = random pool.
    proxy_country: str = "us"
    cleaning_level: Literal["minimal", "standard", "maximum"] = "standard"
    # Text the page hides from visitors: kept and marked, or left out of markdown and text.
    hidden_text: Literal["mark", "drop"] = "mark"
    concurrency: int = 4
    cache_enabled: bool = True
    cache_ttl: int | str = 86400
    cache_path: Path | str | None = None
    timeout: float = 45.0
    retries: int = 2
    max_content_size: int = 25 * 1024 * 1024
    confidence_threshold: float = 0.80
    block_images: bool | None = None
    block_level: Literal["minimal", "balanced", "aggressive"] | None = None
    accept_language: str = "en-US,en;q=0.5"
    humanize: bool | None = None
    session_rotation: Literal["sticky", "rotate"] | None = None
    # Sticky-session TTL forwarded to residential providers (DECODO_DOCS §4, BYTEFUL_DOCS §4).
    session_duration: int | str | None = None
    request_pacing: float | None = None
    stealth_level: Literal["off", "balanced", "max"] = "balanced"
    raise_on_error: bool = False
    screenshot_max_bytes: int = 50 * 1024 * 1024
    max_requests: int = 50
    idle_ttl: float | int | str | None = 180.0
    max_scroll_steps: int = 25
    max_scroll_height: int = 150_000
    expand: bool = True
    cookie_file: Path | str | None = None
    cookie_cooldown: float | int | str = 120.0
    # ``None``: no paid provider (a ``custom_solver`` still runs); ``"auto"`` or a name opts in.
    solver: str | Sequence[str] | None = None
    solver_timeout: float | int | str = 120.0
    max_solver_calls: int | None = None
    custom_solver: Callable[[Any], Any] | None = None
    # Turns off both SSRF guards (address check and browser PAC policy) for local development.
    allow_private_network: bool = False
    headers: dict[str, str] | Sequence[str] | None = field(default_factory=dict)
    cookies: Any = field(default_factory=dict)
    _cookie_profiles: tuple[Any, ...] = field(default=(), init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate and normalize all configuration fields in a single pass."""
        from .cookies import parse_cookie_pool

        _validate_enum(self.proxy, VALID_PROXIES, "proxy")
        if self.proxy_url is not None:
            if not isinstance(self.proxy_url, str):
                raise ValueError("proxy_url must be a string or None")
            object.__setattr__(self, "proxy_url", self.proxy_url.strip() or None)
        object.__setattr__(self, "proxy_country", normalize_proxy_country(self.proxy_country))
        _validate_enum(self.cleaning_level, VALID_CLEANING_LEVELS, "cleaning_level")
        _validate_enum(self.hidden_text, VALID_HIDDEN_TEXT_MODES, "hidden_text")
        _validate_enum(self.stealth_level, VALID_STEALTH_LEVELS, "stealth_level")

        # Resolve stealth-coupled options (preset defaults yield to explicit values).
        preset = _STEALTH_PRESETS[self.stealth_level]
        for attr in ("block_level", "humanize", "session_rotation", "request_pacing"):
            if getattr(self, attr) is None:
                object.__setattr__(self, attr, preset[attr])
        if self.block_images is None:
            # Image blocking leaks Canvas/CSS fingerprints under balanced/max stealth.
            object.__setattr__(self, "block_images", self.stealth_level not in {"balanced", "max"})

        # Normalize headers, cache_path, cookie_file, and parse cookies once.
        object.__setattr__(self, "headers", _normalize_headers_input(self.headers))
        norm_cache_path = _normalize_path_field(
            self.cache_path,
            "cache_path",
            default=user_cache_path("pagefetch") / "cache.sqlite3",
        )
        object.__setattr__(self, "cache_path", norm_cache_path)
        norm_cookie_file = _normalize_path_field(self.cookie_file, "cookie_file")
        object.__setattr__(self, "cookie_file", norm_cookie_file)

        if self.cookies is None:
            object.__setattr__(self, "cookies", {})
        pool = parse_cookie_pool(self.cookies, cookie_file=norm_cookie_file)
        object.__setattr__(self, "_cookie_profiles", pool.profiles)

        # Normalize durations (strings like '24h', '30m', integers, or floats).
        object.__setattr__(self, "cache_ttl", _coerce_duration_seconds(self.cache_ttl, name="cache_ttl"))
        object.__setattr__(
            self,
            "session_duration",
            _coerce_duration_seconds(
                self.session_duration,
                name="session_duration",
                allow_none=True,
                positive_only=True,
            ),
        )
        object.__setattr__(
            self,
            "idle_ttl",
            _coerce_duration_seconds(
                self.idle_ttl,
                name="idle_ttl",
                allow_none=True,
                allow_float=True,
                zero_as_none=True,
            ),
        )
        object.__setattr__(
            self,
            "cookie_cooldown",
            _coerce_duration_seconds(self.cookie_cooldown, name="cookie_cooldown", allow_float=True),
        )
        object.__setattr__(
            self,
            "solver_timeout",
            _coerce_duration_seconds(
                self.solver_timeout,
                name="solver_timeout",
                allow_float=True,
                positive_only=True,
            ),
        )

        # Validate integer bounds.
        for name in (
            "concurrency",
            "max_content_size",
            "screenshot_max_bytes",
            "max_requests",
            "max_scroll_steps",
            "max_scroll_height",
        ):
            if not _is_positive_int(getattr(self, name)):
                raise ValueError(f"{name} must be a positive integer")
        if not isinstance(self.retries, int) or isinstance(self.retries, bool) or self.retries < 0:
            raise ValueError("retries must be a non-negative integer")
        if self.max_solver_calls is not None and not _is_positive_int(self.max_solver_calls):
            raise ValueError("max_solver_calls must be a positive integer or None")

        # Validate finite float ranges.
        object.__setattr__(
            self,
            "timeout",
            _validate_finite_float(
                self.timeout,
                min_value=0.0,
                strict_min=True,
                error_message="timeout must be a positive finite number",
            ),
        )
        object.__setattr__(
            self,
            "confidence_threshold",
            _validate_finite_float(
                self.confidence_threshold,
                min_value=0.0,
                max_value=1.0,
                error_message="confidence_threshold must be between 0 and 1",
            ),
        )
        object.__setattr__(
            self,
            "request_pacing",
            _validate_finite_float(
                self.request_pacing,
                min_value=0.0,
                error_message="request_pacing must be a non-negative finite number",
            ),
        )

        if not all(
            isinstance(value, bool)
            for value in (
                self.cache_enabled,
                self.raise_on_error,
                self.humanize,
                self.block_images,
                self.expand,
                self.allow_private_network,
            )
        ):
            raise ValueError(
                "cache_enabled, block_images, humanize, expand, raise_on_error, and "
                "allow_private_network must be booleans"
            )

        _validate_enum(self.block_level, VALID_BLOCK_LEVELS, "block_level")
        _validate_enum(self.session_rotation, VALID_SESSION_ROTATION, "session_rotation")
        if not isinstance(self.accept_language, str) or not self.accept_language.strip():
            raise ValueError("accept_language must be a non-empty string")
        object.__setattr__(self, "accept_language", self.accept_language.strip())

        if self.solver is not None:
            object.__setattr__(self, "solver", _normalize_solver_spec(self.solver))
        if self.custom_solver is not None and not callable(self.custom_solver):
            raise ValueError("custom_solver must be callable or None")

    def build_cookie_pool(self) -> Any:
        """Construct a fresh :class:`~pagefetch.cookies.CookiePool` from pre-validated profiles."""
        from .cookies import CookiePool

        return CookiePool(self._cookie_profiles)

    @classmethod
    def _read_yaml_dict(cls, path: str | Path) -> dict[str, Any]:
        """Parse and validate YAML configuration keys into a flat dictionary."""
        import yaml

        with open(path, encoding="utf-8-sig") as fh:
            try:
                raw: dict[str, Any] = yaml.safe_load(fh) or {}
            except yaml.YAMLError as exc:
                # The parser's own message quotes the file, which may hold secrets.
                mark = getattr(exc, "problem_mark", None)
                where = f"{path}, line {mark.line + 1}" if mark else str(path)
                raise ValueError(f"invalid YAML in {where}: {getattr(exc, 'problem', 'syntax error')}") from None

        resolved = _interpolate_env(raw)
        if not isinstance(resolved, dict):
            raise ValueError("YAML configuration must contain a mapping")

        flat: dict[str, Any] = {}
        if isinstance(resolved.get("cache"), dict):
            flat.update(resolved.pop("cache"))
        flat.update(resolved)
        # YAML 1.1 parsers treat plain scalar ``off`` as boolean False.
        if flat.get("stealth_level") is False:
            flat["stealth_level"] = "off"
        if flat.get("solver") is False:
            flat["solver"] = "none"
        # Removed in 1.1: old files still load.
        if flat.pop("pre_check_byte_margin", None) is not None:
            logger.warning("pre_check_byte_margin was removed and is ignored; delete it from %s", path)

        init_fields = {
            name
            for name, f in cls.__dataclass_fields__.items()
            if f.init
        }
        unsupported = sorted(set(flat).difference(init_fields))
        if unsupported:
            raise ValueError(f"unsupported configuration key(s): {', '.join(unsupported)}")
        return flat

    @classmethod
    def from_yaml(cls, path: str | Path) -> PageFetchConfig:
        """Load configuration from a YAML file with ``${ENV_VAR}`` interpolation."""
        return cls(**cls._read_yaml_dict(path))
