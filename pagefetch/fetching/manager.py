"""Browser transport pooling, proxy routing, and non-HTML browser document extraction."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

from ..config import PageFetchConfig
from ..cookies import CookieSession
from ..exceptions import TransportFailure
from ..models import FetchErrorInfo, FetchResult
from ..processing.pipeline import (
    DocumentPayload,
    build_non_html_result,
    decode_response_body,
    detect_document_kind,
    parse_content_type,
)
from ..proxy import ProxySettings, parse_proxy_url, resolve_proxy
from ..proxy.providers import (
    RESIDENTIAL_PROVIDERS,
    infer_target_country,
    inject_session_id_for,
    is_government_or_restricted_target,
    make_domain_session,
    make_random_session,
)
from ..solver.providers import SolverChain
from ..utils.headers import header_value
from ..utils.urls import registrable_host
from .browser import BrowserFetcher
from .capture import BrowserResponse, unsupported_content_type_failure

logger = logging.getLogger("pagefetch")

_BROWSER_CLOSE_TIMEOUT = 5.0


class TransportManager:
    """Owns lazy BrowserFetcher pools, proxy routing, and non-HTML document decoding."""

    def __init__(
        self,
        config: PageFetchConfig,
        *,
        solver_chain: SolverChain | None = None,
        on_clearance_cookies: Callable[..., Any] | None = None,
    ) -> None:
        self.config = config
        self._solver_chain = solver_chain
        self._on_clearance_cookies = on_clearance_cookies
        self.browser_semaphore = asyncio.Semaphore(config.concurrency)
        self._browser_fetchers: dict[str, BrowserFetcher] = {}
        self._browser_init_lock = asyncio.Lock()
        self._closed = False

    async def close(self) -> None:
        """Close all pooled browser processes concurrently with a per-browser timeout."""
        self._closed = True
        await asyncio.gather(
            *(
                self._close_resource(browser.close, timeout=_BROWSER_CLOSE_TIMEOUT)
                for browser in self._browser_fetchers.values()
            ),
            return_exceptions=True,
        )
        self._browser_fetchers.clear()

    @staticmethod
    async def _close_resource(
        close_fn: Callable[[], Awaitable[Any]],
        *,
        timeout: float = _BROWSER_CLOSE_TIMEOUT,
    ) -> None:
        """Close one resource without allowing a hung child to stall teardown."""
        try:
            await asyncio.wait_for(close_fn(), timeout=timeout)
        except TimeoutError:
            logger.warning("resource cleanup timed out after %.1f seconds", timeout)
        except Exception as exc:  # noqa: BLE001 — best-effort cleanup
            logger.warning("resource cleanup failed: %s", type(exc).__name__)

    def resolve_proxy_url(
        self, provider: str, url: str, proxy_country: str | None = None
    ) -> str | None:
        """Return the per-request proxy URL for *provider* under current rotation policy."""
        if provider == "none":
            return None
        use_config_proxy_url = bool(
            self.config.proxy_url and self.config.proxy in {"none", provider}
        )
        settings = (
            parse_proxy_url(
                self.config.proxy_url,
                provider=provider,
                require_credentials=provider in RESIDENTIAL_PROVIDERS,
            )
            if use_config_proxy_url and self.config.proxy_url is not None
            else resolve_proxy(provider)
        )
        if not settings.url:
            return None
        if provider == "custom":
            return settings.url
        if provider in RESIDENTIAL_PROVIDERS and is_government_or_restricted_target(url):
            logger.debug("Bypassing residential proxy for government/restricted target: %s", url)
            return None
        domain = registrable_host(url) or url
        country = infer_target_country(
            url, per_call=proxy_country, default=self.config.proxy_country
        )
        session_id = (
            make_random_session()
            if self.config.session_rotation == "rotate"
            else make_domain_session(domain)
        )
        return inject_session_id_for(
            provider,
            settings.url,
            session_id,
            session_duration_seconds=self.config.session_duration,
            country=country,
        )

    def _new_browser_fetcher(self, proxy: ProxySettings) -> BrowserFetcher:
        return BrowserFetcher(
            self.config,
            self.browser_semaphore,
            proxy=proxy,
            solver_chain=self._solver_chain,
            on_clearance_cookies=self._on_clearance_cookies,
        )

    async def get_browser_fetcher(
        self,
        provider: str,
        url: str,
        proxy_country: str | None = None,
    ) -> tuple[ProxySettings, BrowserFetcher]:
        """Return ``(ProxySettings, BrowserFetcher)`` for *provider*, initializing lazily."""
        proxy_url = self.resolve_proxy_url(provider, url, proxy_country=proxy_country)
        # Bypassed targets (.gov/.mil) must use the direct browser process rather
        # than inheriting a proxied BrowserFetcher's global browser proxy config.
        fetcher_key = provider if proxy_url else "none"
        proxy = ProxySettings(provider=fetcher_key, url=proxy_url)
        fetcher = self._browser_fetchers.get(fetcher_key)
        if fetcher is not None:
            return proxy, fetcher
        async with self._browser_init_lock:
            fetcher = self._browser_fetchers.get(fetcher_key)
            if fetcher is None:
                # A fetch outliving close() must not start a browser nobody would stop.
                if self._closed:
                    raise TransportFailure(
                        FetchErrorInfo("client_closed", "PageFetch client has been closed", False)
                    )
                fetcher = self._new_browser_fetcher(proxy)
                self._browser_fetchers[fetcher_key] = fetcher
        return proxy, fetcher

    @staticmethod
    def _extract_charset(content_type_header: str | None) -> str | None:
        if not content_type_header or "charset=" not in content_type_header.lower():
            return None
        for part in content_type_header.split(";")[1:]:
            key, sep, val = part.partition("=")
            if sep and key.strip().lower() == "charset":
                cleaned = val.strip().strip('"').strip("'")
                if cleaned:
                    return cleaned
        return None

    def extract_browser_document(
        self,
        *,
        url: str,
        response: BrowserResponse,
        proxy: str,
        cookie_session: CookieSession,
    ) -> FetchResult | None:
        """Convert captured non-HTML browser bytes (inline or downloaded) into a FetchResult."""
        if response.raw_content is None:
            return None
        target_url = (
            response.url
            if response.url and not response.url.startswith(("chrome:", "resource:", "about:"))
            else url
        )
        raw_headers = dict(response.headers or {})
        if response.content_type and not header_value(raw_headers, "content-type"):
            raw_headers["Content-Type"] = response.content_type
        raw_ct = header_value(raw_headers, "content-type", response.content_type or "")
        ct = parse_content_type(raw_ct)
        kind = detect_document_kind(
            ct,
            response.raw_content,
            url=target_url,
            filename=response.suggested_filename,
        )
        payload = DocumentPayload(
            url=target_url,
            status_code=response.status_code or 200,
            headers=raw_headers,
            content=response.raw_content,
            encoding=self._extract_charset(raw_ct),
        )
        if kind == "html":
            response.html = decode_response_body(payload)
            response.url = target_url
            return None

        doc_result = build_non_html_result(
            kind, url, payload, proxy, max_content_size=self.config.max_content_size
        )
        if doc_result is not None:
            cookie_session.finalize(success=True)
            if response.screenshot:
                doc_result.screenshot = response.screenshot
                doc_result.screenshot_format = response.screenshot_format
            doc_result.actions_executed = response.actions_executed
            doc_result.xhr_responses = response.xhr_responses
            doc_result.solver_info = response.solver_info
            if response.warnings:
                doc_result.warnings.extend(response.warnings)
            return doc_result

        raise unsupported_content_type_failure(ct, status_code=response.status_code)
