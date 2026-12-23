"""Main PageFetch client and browser-native fetch pipeline."""

from __future__ import annotations

import asyncio
import logging
import re
import time
import traceback
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any, Literal, overload
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .cache import SQLiteCache, build_cache_key
from .config import (
    VALID_PROXIES,
    PageFetchConfig,
    _normalize_headers_input,
    normalize_proxy_country,
)
from .constants import BLOCKED_STATUS_CODES, RETRYABLE_STATUS_CODES
from .cookies import CookiePool, CookieSession, parse_cookie_pool
from .exceptions import PageFetchError, ProxyConfigurationError, TransportFailure
from .fetching.actions import normalize_actions
from .fetching.capture import BrowserFetchOptions, BrowserResponse
from .fetching.manager import TransportManager
from .fetching.policy import HostPolicy
from .models import FetchErrorInfo, FetchResult, PageAction
from .processing.challenges import (
    detect_challenge_provider,
    has_waf_challenge_header,
    looks_like_waf_challenge,
)
from .processing.detector import ConfidenceReport, analyze_html, apply_waf_header_downgrade
from .processing.pipeline import build_html_result
from .proxy import ProxySettings
from .proxy.providers import bump_domain_session
from .solver import resolve_solver_chain
from .utils.durations import parse_duration
from .utils.headers import merge_headers
from .utils.offload import run_parsing
from .utils.urls import async_is_safe_host, normalize_url, registrable_host, validate_url

logger = logging.getLogger("pagefetch")

_UNSET: Any = object()
_CACHE_CLOSE_TIMEOUT = 1.0
# Query strings can carry tokens; they stay out of logged tracebacks.
_QUERY_RE = re.compile(r"\?[^\s\"'<>)]+")


def _mapping_cache_token(mapping: dict[str, str], *, lower_keys: bool = False) -> str:
    parts = sorted((k.lower(), v) if lower_keys else (k, v) for k, v in mapping.items())
    token_str = "&".join(f"{k}={v}" for k, v in parts)
    return sha256(token_str.encode()).hexdigest()[:16]


def _coerce_cookie_pool(cookies: Any) -> CookiePool | None:
    if cookies is None:
        return None
    pool = cookies if isinstance(cookies, CookiePool) else parse_cookie_pool(cookies)
    return pool if pool else None


@dataclass(slots=True)
class _FetchRequest:
    """The options of one ``fetch`` / ``fetch_many`` call, with its inputs normalized once."""

    structure: bool
    screenshot: Literal["none", "viewport", "full"]
    screenshot_format: Literal["png", "jpeg"]
    proxy: Literal["none", "custom", "decodo", "byteful"] | None
    proxy_country: str | None
    headers: dict[str, str] | None
    cookies: Any
    actions: Any
    capture_xhr: bool | str | Sequence[str]
    expand: bool | None
    use_cache: bool
    cache_ttl: str | int | None
    raise_on_error: bool | None

    def __post_init__(self) -> None:
        self.actions = normalize_actions(self.actions) if self.actions else None
        self.cookies = _coerce_cookie_pool(self.cookies)
        if self.headers is not None:
            self.headers = _normalize_headers_input(self.headers)


class PageFetch:
    """Asynchronous Camoufox-powered page fetcher and structured content extractor.

    The client may be used as an async context manager. Calling :meth:`fetch`
    without an explicit context also starts resources lazily; call :meth:`close`
    when finished in that case.
    """

    @overload
    def __init__(self, *, config: PageFetchConfig) -> None: ...

    @overload
    def __init__(
        self,
        *,
        proxy: Literal["none", "custom", "decodo", "byteful"] = "none",
        cleaning_level: Literal["minimal", "standard", "maximum"] = "standard",
        stealth_level: Literal["off", "balanced", "max"] = "balanced",
        expand: bool = True,
        cache_enabled: bool = True,
        cache_ttl: str | int = "24h",
        raise_on_error: bool = False,
        headers: dict[str, str] | None = None,
        cookies: Any = None,
        solver: str | Sequence[str] | None = None,
    ) -> None: ...

    def __init__(
        self,
        *,
        config: PageFetchConfig | None = None,
        proxy: Literal["none", "custom", "decodo", "byteful"] = _UNSET,
        cleaning_level: Literal["minimal", "standard", "maximum"] = _UNSET,
        stealth_level: Literal["off", "balanced", "max"] = _UNSET,
        expand: bool = _UNSET,
        cache_enabled: bool = _UNSET,
        cache_ttl: str | int = _UNSET,
        raise_on_error: bool = _UNSET,
        headers: dict[str, str] | None = _UNSET,
        cookies: Any = _UNSET,
        solver: str | Sequence[str] = _UNSET,
    ) -> None:
        core_kwargs = {
            key: value
            for key, value in {
                "proxy": proxy,
                "cleaning_level": cleaning_level,
                "stealth_level": stealth_level,
                "expand": expand,
                "cache_enabled": cache_enabled,
                "cache_ttl": cache_ttl,
                "raise_on_error": raise_on_error,
                "headers": headers,
                "cookies": cookies,
                "solver": solver,
            }.items()
            if value is not _UNSET
        }
        if config is not None:
            if not isinstance(config, PageFetchConfig):
                raise TypeError(
                    f"config must be an instance of PageFetchConfig, got {type(config).__name__}"
                )
            if core_kwargs:
                raise ValueError(
                    "cannot pass keyword overrides alongside config=; configure them on PageFetchConfig"
                )
            self.config = config
        else:
            self.config = PageFetchConfig(**core_kwargs)

        if self.config.allow_private_network:
            logger.warning("allow_private_network is on: SSRF protection is disabled")
        self._cookie_pool: CookiePool = self.config.build_cookie_pool()
        self._solver_chain = resolve_solver_chain(self.config)
        self._policy = HostPolicy(request_pacing=self.config.request_pacing)
        self._transports = TransportManager(
            self.config,
            solver_chain=self._solver_chain,
            on_clearance_cookies=self._cookie_pool.upsert_clearance_cookies,
        )
        self._cache = SQLiteCache(self.config.cache_path) if self.config.cache_enabled else None
        self._lifecycle_lock = asyncio.Lock()
        self._started = False
        self._closed = False
        self._closing = False
        self._close_task: asyncio.Task[None] | None = None
        self._active_ops = 0
        # Set by the command line to keep each batch result as soon as it is finished.
        self._on_result: Callable[[FetchResult], None] | None = None
        self._drain_event = asyncio.Event()
        self._drain_event.set()
        self._startup_warnings: list[str] = []

    @classmethod
    def from_yaml(cls, path: str | Path) -> PageFetch:
        """Create a PageFetch client from a YAML configuration file."""
        return cls(config=PageFetchConfig.from_yaml(path))

    async def __aenter__(self) -> PageFetch:
        await self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        await self.close()

    @property
    def _is_closed(self) -> bool:
        return self._closed or self._closing

    async def start(self) -> PageFetch:
        """Initialize the cache; browser processes remain lazy until the first fetch."""
        async with self._lifecycle_lock:
            if self._started and not self._is_closed:
                return self
            if self._is_closed:
                raise RuntimeError("PageFetch has already been closed")
            if self._cache:
                try:
                    await self._cache.start()
                except Exception as exc:
                    try:
                        await self._cache.close()
                    except Exception:
                        pass
                    self._cache = None
                    self._startup_warnings.append("Cache initialization failed; caching is disabled.")
                    logger.warning("cache initialization failed: %s", type(exc).__name__)
            self._started = True
            self._log_fingerprint_summary()
        return self

    def _log_fingerprint_summary(self) -> None:
        """Emit a one-line diagnostic summarising the anti-detection posture."""
        cfg = self.config
        parts = [
            "engine=camoufox",
            f"stealth={cfg.stealth_level}",
            f"humanize={'on' if cfg.humanize else 'off'}",
            f"block={cfg.block_level}",
        ]
        if cfg.request_pacing > 0:
            parts.append(f"pacing={cfg.request_pacing:.1f}s")
        parts.append(f"session={cfg.session_rotation}")
        if cfg.session_duration is not None:
            parts.append(f"session_ttl={cfg.session_duration}s")
        parts.append(f"lang={cfg.accept_language}")
        logger.info("fingerprint profile: %s", ", ".join(parts))

    async def close(self) -> None:
        """Drain in-flight fetches and release all browser processes and the cache database."""
        async with self._lifecycle_lock:
            if self._closed:
                return
            if self._close_task is None:
                self._closing = True
                self._close_task = asyncio.create_task(self._teardown())
            close_task = self._close_task
        await asyncio.shield(close_task)

    async def _teardown(self) -> None:
        tearing_down = False
        try:
            try:
                await asyncio.wait_for(self._drain_event.wait(), timeout=5.0)
            except TimeoutError:
                if self._active_ops > 0:
                    logger.warning(
                        "close timed out waiting for %d in-flight fetch(es); tearing down resources anyway",
                        self._active_ops,
                    )
            async with self._lifecycle_lock:
                tearing_down = True
                try:
                    await self._transports.close()
                finally:
                    if self._cache is not None:
                        try:
                            await asyncio.wait_for(self._cache.close(), timeout=_CACHE_CLOSE_TIMEOUT)
                        except TimeoutError:
                            logger.warning(
                                "cache cleanup timed out after %.1f seconds", _CACHE_CLOSE_TIMEOUT
                            )
                        except Exception as exc:  # noqa: BLE001 — best-effort cleanup
                            logger.warning("cache cleanup failed: %s", type(exc).__name__)
                    self._closed = True
                    self._closing = False
        except asyncio.CancelledError:
            if not tearing_down:
                self._closing = False
                self._close_task = None
            raise

    async def clear_cache(self, *, expired_only: bool = False) -> int:
        """Clear cached responses and return the number of deleted entries.

        Safe to call both inside an active ``async with PageFetch()`` block
        and standalone on a freshly constructed client (without creating an
        empty database file when none exists yet). Returns ``0`` when caching
        is disabled.
        """
        async with self._lifecycle_lock:
            if self._is_closed:
                raise RuntimeError("PageFetch has already been closed")
            if self._cache is None:
                return 0
            if self._cache.is_open:
                self._active_ops += 1
                self._drain_event.clear()
                open_cache = self._cache
            else:
                if not self._cache.path.exists():
                    return 0
                cache = SQLiteCache(self._cache.path)
                await cache.start()
                try:
                    return await cache.clear(expired_only=expired_only)
                finally:
                    await cache.close()
        try:
            return await open_cache.clear(expired_only=expired_only)
        finally:
            self._finish_operation()

    async def _begin_operation(self) -> bool:
        try:
            await self.start()
        except RuntimeError:
            return False
        async with self._lifecycle_lock:
            if self._is_closed:
                return False
            self._active_ops += 1
            self._drain_event.clear()
        return True

    def _finish_operation(self) -> None:
        self._active_ops = max(0, self._active_ops - 1)
        if self._active_ops == 0:
            self._drain_event.set()

    @property
    def cookie_pool(self) -> CookiePool:
        """Return the client-wide :class:`~pagefetch.cookies.CookiePool`."""
        return self._cookie_pool

    def _make_cookie_session(
        self,
        url: str,
        per_call_pool: CookiePool | None = None,
    ) -> CookieSession:
        return self._cookie_pool.session(
            url,
            rotation=self.config.session_rotation,
            cooldown=self.config.cookie_cooldown,
            override=per_call_pool,
        )

    @staticmethod
    def _build_block_error(
        code: str,
        message: str,
        retryable: bool,
        *,
        url: str,
        status_code: int | None = None,
        html: str = "",
        headers: Any = None,
        suggest_solver: bool = False,
    ) -> FetchErrorInfo:
        domain = registrable_host(url) or (urlsplit(url).hostname or "").lower() or None
        provider = detect_challenge_provider(html, headers, status_code=status_code)
        hint: str | None = None
        if code in {"captcha_detected", "blocked"}:
            target_label = domain or "target host"
            hint = (
                f"Access to {target_label} was gated ({provider or code}); "
                "supply valid profile/session cookies via cookies=... or cookie_file=..."
            )
            if code == "captcha_detected" and suggest_solver:
                hint += (
                    ', or enable paid solving with solver="auto" and CAPSOLVER_API_KEY / TWOCAPTCHA_API_KEY'
                )
        return FetchErrorInfo(
            code=code,
            message=message,
            retryable=retryable,
            provider=provider,
            domain=domain,
            status_code=status_code,
            hint=hint,
        )

    async def fetch(
        self,
        url: str,
        *,
        structure: bool = False,
        screenshot: Literal["none", "viewport", "full"] = "none",
        screenshot_format: Literal["png", "jpeg"] = "png",
        proxy: Literal["none", "custom", "decodo", "byteful"] | None = None,
        proxy_country: str | None = None,
        headers: dict[str, str] | None = None,
        cookies: Any = None,
        actions: Sequence[PageAction | dict[str, Any] | str] | None = None,
        capture_xhr: bool | str | Sequence[str] = False,
        expand: bool | None = None,
        use_cache: bool = True,
        cache_ttl: str | int | None = None,
        raise_on_error: bool | None = None,
    ) -> FetchResult:
        """Fetch one URL through Camoufox and return a structured result.

        Pass ``structure=True`` to capture a :class:`~pagefetch.models.PageStructure`
        DOM summary and/or ``screenshot="viewport"`` / ``"full"`` to capture a
        screenshot alongside the rendered Markdown and raw HTML.
        """
        request = _FetchRequest(
            structure=structure,
            screenshot=screenshot,
            screenshot_format=screenshot_format,
            proxy=proxy,
            proxy_country=proxy_country,
            headers=headers,
            cookies=cookies,
            actions=actions,
            capture_xhr=capture_xhr,
            expand=expand,
            use_cache=use_cache,
            cache_ttl=cache_ttl,
            raise_on_error=raise_on_error,
        )
        return await self._fetch_one(url, request)

    async def fetch_many(
        self,
        urls: Iterable[str],
        *,
        structure: bool = False,
        screenshot: Literal["none", "viewport", "full"] = "none",
        screenshot_format: Literal["png", "jpeg"] = "png",
        proxy: Literal["none", "custom", "decodo", "byteful"] | None = None,
        proxy_country: str | None = None,
        headers: dict[str, str] | None = None,
        cookies: Any = None,
        actions: Sequence[PageAction | dict[str, Any] | str] | None = None,
        capture_xhr: bool | str | Sequence[str] = False,
        expand: bool | None = None,
        use_cache: bool = True,
        cache_ttl: str | int | None = None,
        raise_on_error: bool | None = None,
    ) -> list[FetchResult]:
        """Fetch unique URLs concurrently while preserving input order.

        Every address gets its result in the list: ``raise_on_error`` does not apply here.
        Invalid shared parameters raise ``ValueError`` before anything is loaded.
        """
        if proxy is not None:
            self._validate_proxy(proxy)
        if proxy_country is not None:
            normalize_proxy_country(proxy_country)
        if cache_ttl is not None:
            try:
                parse_duration(cache_ttl)
            except TypeError as exc:
                raise ValueError(f"Invalid cache_ttl: {exc}") from exc
        ordered = list(urls)
        unique = list(dict.fromkeys(ordered))
        request = _FetchRequest(
            structure=structure,
            screenshot=screenshot,
            screenshot_format=screenshot_format,
            proxy=proxy,
            proxy_country=proxy_country,
            headers=headers,
            cookies=cookies,
            actions=actions,
            capture_xhr=capture_xhr,
            expand=expand,
            use_cache=use_cache,
            cache_ttl=cache_ttl,
            raise_on_error=False,
        )
        fanout_sem = asyncio.Semaphore(self.config.concurrency * 2)

        async def run_one(item: str) -> FetchResult:
            async with fanout_sem:
                result = await self._fetch_one(item, request)
            if self._on_result is not None:
                self._on_result(result)
            return result

        fetched = await asyncio.gather(*(run_one(item) for item in unique))
        by_url = dict(zip(unique, fetched, strict=True))
        results: list[FetchResult] = []
        emitted: set[int] = set()
        for item in ordered:
            result = by_url[item]
            if id(result) in emitted:
                result = result.clone()
            emitted.add(id(result))
            results.append(result)
        return results

    async def _fetch_one(self, url: str, request: _FetchRequest) -> FetchResult:
        proxy_country = request.proxy_country
        if proxy_country is not None:
            proxy_country = normalize_proxy_country(proxy_country)
        effective_expand = self.config.expand if request.expand is None else bool(request.expand)
        selected_proxy = self.config.proxy if request.proxy is None else request.proxy
        should_raise = self.config.raise_on_error if request.raise_on_error is None else request.raise_on_error
        bypass_cache = not request.use_cache or bool(request.actions)

        merged_headers = merge_headers(self.config.headers, request.headers)
        fetch_options = BrowserFetchOptions(
            actions=request.actions,
            capture_xhr=request.capture_xhr,
            headers=merged_headers if merged_headers else None,
            expand=effective_expand,
            screenshot=request.screenshot,
            screenshot_format=request.screenshot_format,
            screenshot_max_bytes=self.config.screenshot_max_bytes,
            persist_clearance=(request.cookies is None or request.cookies.is_empty),
            tag_refs=request.structure,
        )

        op_cache_settings: dict[str, Any] = {}
        if request.structure:
            op_cache_settings["structure"] = True
        if request.headers:
            op_cache_settings["req_headers"] = _mapping_cache_token(request.headers, lower_keys=True)
        if request.capture_xhr:
            op_cache_settings["capture_xhr"] = repr(request.capture_xhr)
        if effective_expand:
            op_cache_settings["expand"] = True
        if proxy_country is not None:
            op_cache_settings["proxy_country"] = proxy_country

        async def transport(normalized_url: str) -> FetchResult:
            await self._policy.pace(normalized_url)
            cookie_session = self._make_cookie_session(normalized_url, request.cookies)
            return await self._fetch_browser(
                normalized_url,
                selected_proxy,
                options=fetch_options,
                cookie_session=cookie_session,
                structure=request.structure,
                proxy_country=proxy_country,
            )

        return await self._run_operation(
            url=url,
            proxy=selected_proxy,
            use_cache=not bypass_cache,
            cache_ttl=request.cache_ttl,
            should_raise=should_raise,
            cache_settings=self._cache_settings(**op_cache_settings),
            requested_screenshot=request.screenshot != "none",
            transport=transport,
            per_call_cookies=request.cookies,
        )

    def _cache_settings(self, **operation_settings: Any) -> dict[str, Any]:
        """Return cache-key settings for the current operation."""
        settings: dict[str, Any] = {
            "accept_language": self.config.accept_language,
            "block_images": self.config.block_images,
            "block_level": self.config.block_level,
            "cleaning_level": self.config.cleaning_level,
            "confidence_threshold": self.config.confidence_threshold,
            "hidden_text": self.config.hidden_text,
            "proxy_country": self.config.proxy_country,
        }
        if self.config.headers:
            settings["cfg_headers"] = _mapping_cache_token(self.config.headers, lower_keys=True)
        settings.update(operation_settings)
        return settings

    async def _run_operation(
        self,
        *,
        url: str,
        proxy: str,
        use_cache: bool,
        cache_ttl: str | int | None,
        should_raise: bool,
        cache_settings: dict[str, Any],
        transport: Callable[[str], Awaitable[FetchResult]],
        requested_screenshot: bool = False,
        per_call_cookies: CookiePool | None = None,
    ) -> FetchResult:
        """Run the validation, lifecycle, cache, and result pipeline for one operation."""
        started_at = time.perf_counter()
        try:
            self._validate_proxy(proxy)
            effective_proxy = proxy if proxy is not None else self.config.proxy
            has_proxy = bool(effective_proxy and effective_proxy != "none")
            parsed = validate_url(url, check_ssrf=False)
            normalized_url = normalize_url(url, parsed=parsed)
            if (
                parsed.hostname
                and not self.config.allow_private_network
                and not await async_is_safe_host(parsed.hostname, resolve_dns=not has_proxy)
            ):
                raise ValueError(
                    "URL points to a restricted local or private network address (SSRF protection)"
                )
        except (TypeError, ValueError) as exc:
            code = "unsupported_scheme" if "scheme" in str(exc) else "invalid_url"
            return self._finish_error(
                url=str(url),
                proxy=proxy,
                error=FetchErrorInfo(code, str(exc), False, type(exc).__name__),
                started_at=started_at,
                should_raise=should_raise,
            )
        if not await self._begin_operation():
            result = self._finish_error(
                url=normalized_url,
                proxy=proxy,
                error=FetchErrorInfo("client_closed", "PageFetch client has been closed", False),
                started_at=started_at,
                should_raise=should_raise,
            )
            result.warnings[:0] = self._startup_warnings
            return result
        try:
            try:
                ttl = self.config.cache_ttl if cache_ttl is None else parse_duration(cache_ttl)
            except (TypeError, ValueError) as exc:
                return self._finish_error(
                    url=normalized_url,
                    proxy=proxy,
                    error=FetchErrorInfo(
                        "invalid_cache_ttl", f"Invalid cache_ttl: {exc}", False, type(exc).__name__
                    ),
                    started_at=started_at,
                    should_raise=should_raise,
                )
            effective_cache_settings = dict(cache_settings)
            cfg_cookie_token = self._cookie_pool.cache_token_for_url(normalized_url)
            if cfg_cookie_token:
                effective_cache_settings["cfg_cookies"] = cfg_cookie_token
            if per_call_cookies is not None:
                req_cookie_token = per_call_cookies.cache_token_for_url(normalized_url)
                if req_cookie_token:
                    effective_cache_settings["req_cookies"] = req_cookie_token
            cache_key = build_cache_key(
                normalized_url, proxy=proxy, settings=effective_cache_settings
            )
            warnings = list(self._startup_warnings)
            # Screenshots are not stored, so a request for one always loads the page.
            if self._cache and use_cache and not requested_screenshot:
                try:
                    cached = await self._cache.get(cache_key)
                    if cached and not self._uncacheable(cached):
                        cached.duration_ms = round((time.perf_counter() - started_at) * 1000, 2)
                        logger.debug("cache hit for %s", normalized_url)
                        return cached
                except Exception as exc:
                    warnings.append("Cache read failed; content was fetched normally.")
                    logger.warning("cache read failed: %s", type(exc).__name__)
            try:
                result = await transport(normalized_url)
            except ProxyConfigurationError as exc:
                if should_raise:
                    raise ProxyConfigurationError(exc.error, url=normalized_url) from exc
                result = self._finish_error(
                    url=normalized_url,
                    proxy=proxy,
                    error=exc.error,
                    started_at=started_at,
                    should_raise=False,
                )
            except TransportFailure as exc:
                result = self._finish_error(
                    url=normalized_url,
                    proxy=exc.route or proxy,
                    error=exc.error,
                    status_code=exc.status_code,
                    started_at=started_at,
                    should_raise=should_raise,
                )
                if getattr(exc, "actions_executed", None) is not None:
                    result.actions_executed = exc.actions_executed
            except Exception as exc:
                logger.error(
                    "unexpected error while fetching %s\n%s",
                    urlsplit(normalized_url).hostname,
                    _QUERY_RE.sub("?...", "".join(traceback.format_exception(exc))),
                )
                result = self._finish_error(
                    url=normalized_url,
                    proxy=proxy,
                    error=FetchErrorInfo(
                        "unknown_error",
                        "An unexpected error occurred while fetching the page.",
                        False,
                        type(exc).__name__,
                    ),
                    started_at=started_at,
                    should_raise=should_raise,
                )
            else:
                if result.duration_ms is None:
                    result.duration_ms = round((time.perf_counter() - started_at) * 1000, 2)
            result.warnings[:0] = warnings
            if not result.success and should_raise and result.error:
                raise PageFetchError(result.error, url=result.url)
            if self._cache and use_cache and result.success and not self._uncacheable(result):
                try:
                    await self._cache.set(cache_key, result, ttl)
                except Exception as exc:
                    result.warnings.append("Result could not be written to cache.")
                    logger.warning("cache write failed: %s", type(exc).__name__)
            return result
        finally:
            self._finish_operation()

    async def _fetch_browser(
        self,
        url: str,
        proxy: str,
        *,
        options: BrowserFetchOptions,
        cookie_session: CookieSession | None = None,
        structure: bool = False,
        proxy_country: str | None = None,
    ) -> FetchResult:
        """Unified Camoufox browser fetch path."""
        proxy_settings, fetcher = await self._transports.get_browser_fetcher(
            proxy, url, proxy_country=proxy_country
        )
        active_session = cookie_session or self._make_cookie_session(url)

        def _retry_proxy_resolver(_attempt: int) -> ProxySettings:
            bump_domain_session(registrable_host(url) or url)
            return ProxySettings(
                provider=proxy,
                url=self._transports.resolve_proxy_url(proxy, url, proxy_country=proxy_country),
            )

        async def _invoke_fetcher(
            target_fetcher: Any,
            target_proxy: ProxySettings,
            resolver: Callable[[int], ProxySettings] | None,
        ) -> Any:
            return await target_fetcher.fetch(
                url,
                options=options,
                proxy=target_proxy,
                proxy_resolver=resolver,
                cookie_profile=active_session.current,
                cookie_rotator=active_session.rotate,
            )

        # What the page was really loaded through: "none" for a bypassed or abandoned proxy.
        route = proxy_settings.provider
        try:
            try:
                response = await _invoke_fetcher(fetcher, proxy_settings, _retry_proxy_resolver)
            except TransportFailure as exc:
                if (
                    not proxy_settings.url
                    or exc.actions_started
                    or exc.error.code not in {"proxy_forbidden", "proxy_error"}
                ):
                    raise
                logger.warning(
                    "Browser proxy failed with %s (%s); retrying %s directly without proxy",
                    exc.error.code,
                    exc.error.message,
                    urlsplit(url).hostname,
                )
                direct_proxy_settings, direct_fetcher = await self._transports.get_browser_fetcher("none", url)
                route = "none"
                response = await _invoke_fetcher(direct_fetcher, direct_proxy_settings, None)
                response.warnings.append(
                    "Browser proxy rejected connection to target host; fetched directly without proxy."
                )
            else:
                if proxy != "none" and route == "none":
                    response.warnings.append(
                        "Proxy bypassed for a .gov or .mil address: the page was loaded directly, "
                        "from this machine's IP address."
                    )
            return await self._build_result(url, response, route, active_session, structure=structure)
        except TransportFailure as exc:
            exc.route = route
            raise

    async def _build_result(
        self,
        url: str,
        response: BrowserResponse,
        route: str,
        active_session: CookieSession,
        *,
        structure: bool,
    ) -> FetchResult:
        """Turn a loaded page or document into a result and settle its cookie session."""
        if response.raw_content is not None:
            # Always in a thread: a small PDF can take as long to read as a large page.
            document = await asyncio.to_thread(
                self._transports.extract_browser_document,
                url=url,
                response=response,
                proxy=route,
                cookie_session=active_session,
            )
            if document is not None:
                return document

        def _parse() -> tuple[ConfidenceReport, FetchResult]:
            raw_soup = response.soup if response.soup is not None else BeautifulSoup(response.html, "lxml")
            base_report = (
                response.confidence
                if response.confidence is not None
                else analyze_html(response.html, soup=raw_soup)
            )
            report = apply_waf_header_downgrade(
                base_report,
                response.headers,
                status_code=response.status_code,
                threshold=self.config.confidence_threshold,
            )
            return report, build_html_result(
                original_url=url,
                final_url=response.url,
                status_code=response.status_code,
                html=response.html,
                content_type="text/html",
                encoding="utf-8",
                proxy=route,
                method="browser",
                cleaning_level=self.config.cleaning_level,
                hidden_text=self.config.hidden_text,
                response_headers=response.headers,
                soup=raw_soup,
                confidence=report,
                include_structure=structure,
            )

        report, result = await run_parsing(len(response.html), _parse)
        result.screenshot = response.screenshot
        result.screenshot_format = response.screenshot_format
        result.actions_executed = response.actions_executed
        result.xhr_responses = response.xhr_responses
        result.solver_info = response.solver_info
        result.warnings.extend(response.warnings)
        if response.interaction_navigation is not None and result.content_confidence is not None:
            # Content may belong to a different view than the requested URL; warn, don't retry.
            result.content_confidence = min(result.content_confidence, 0.6)

        effective_status = result.status_code
        waf_header = has_waf_challenge_header(response.headers, status_code=effective_status)
        suggest_solver = not self._solver_chain.is_active and self.config.solver != "none"
        if report.challenge:
            active_session.finalize(success=False, blocked=True)
            result.success = False
            result.error = self._build_block_error(
                "captcha_detected",
                "challenge page remained after browser retries",
                False,
                url=response.url or url,
                status_code=effective_status,
                html=response.html,
                headers=response.headers,
                suggest_solver=suggest_solver,
            )
        elif effective_status is not None and (
            effective_status >= 400 or effective_status in {202, 203}
        ):
            if (
                (
                    effective_status in (BLOCKED_STATUS_CODES | {202, 203, 503})
                    or waf_header
                )
                and not report.challenge
                and report.score >= self.config.confidence_threshold
            ):
                active_session.finalize(success=True)
                result.status_code = 200
                result.warnings.append(
                    f"Initial navigation returned status {effective_status}, but challenge solved successfully."
                )
            elif effective_status >= 400:
                is_waf = looks_like_waf_challenge(
                    (response.html or "").encode("utf-8", errors="ignore"),
                    response.headers,
                    status_code=effective_status,
                )
                is_block = effective_status in BLOCKED_STATUS_CODES or is_waf
                active_session.finalize(success=False, blocked=is_block)
                result.success = False
                code = "captcha_detected" if is_waf else ("blocked" if is_block else "http_error")
                if effective_status == 407 and not is_waf:
                    # Only an empty 407 reaches here (see _fetch_page_once): the proxy never let a page load.
                    code = "proxy_error"
                result.error = (
                    self._build_block_error(
                        code,
                        f"browser navigation returned status {effective_status}",
                        effective_status in RETRYABLE_STATUS_CODES,
                        url=response.url or url,
                        status_code=effective_status,
                        html=response.html,
                        headers=response.headers,
                        suggest_solver=suggest_solver,
                    )
                    if is_block
                    else FetchErrorInfo(
                        code,
                        f"browser navigation returned status {effective_status}",
                        effective_status in RETRYABLE_STATUS_CODES,
                    )
                )
            else:
                active_session.finalize(success=True)
                if report.score < self.config.confidence_threshold:
                    result.warnings.append("Rendered content may still be incomplete.")
        else:
            active_session.finalize(success=True)
            if report.score < self.config.confidence_threshold:
                result.warnings.append("Rendered content may still be incomplete.")
        if result.success and not (result.markdown or "").strip() and not (result.text or "").strip():
            result.success = False
            result.error = FetchErrorInfo("empty_content", "the page has no readable content", True)
        return result

    @staticmethod
    def _validate_proxy(proxy: str) -> None:
        if not isinstance(proxy, str) or proxy not in VALID_PROXIES:
            raise ValueError(f"proxy must be one of {sorted(VALID_PROXIES)}")

    @staticmethod
    def _uncacheable(result: FetchResult) -> bool:
        if (
            bool(result.error)
            or result.status_code in BLOCKED_STATUS_CODES
            or result.status_code in {202, 203}
            or (result.status_code is not None and result.status_code >= 500)
        ):
            return True
        md_stripped = (result.markdown or "").strip()
        txt_stripped = (result.text or "").strip()
        conf = result.content_confidence
        if conf is not None and conf < 0.25:
            return True
        host = (urlsplit(result.final_url or result.url).hostname or "").lower().removeprefix("www.")
        bodies = [b.lower().strip("./").removeprefix("www.") for b in (md_stripped, txt_stripped) if b]
        return bool(host and bodies and all(b == host for b in bodies))

    @staticmethod
    def _finish_error(
        *,
        url: str,
        proxy: str,
        error: FetchErrorInfo,
        started_at: float,
        should_raise: bool,
        status_code: int | None = None,
    ) -> FetchResult:
        if should_raise:
            raise PageFetchError(error, url=url)
        return FetchResult(
            url=url,
            status_code=status_code,
            success=False,
            proxy_provider=proxy,
            fetched_at=datetime.now(UTC),
            error=error,
            duration_ms=round((time.perf_counter() - started_at) * 1000, 2),
        )
