"""Lazy single-instance Camoufox browser transport with ephemeral page contexts."""

from __future__ import annotations

import asyncio
import logging
import random
import re
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any
from urllib.parse import urldefrag, urlsplit

from bs4 import BeautifulSoup

from ..config import PageFetchConfig
from ..cookies import CookieProfile
from ..exceptions import TransportFailure
from ..models import ActionResult, FetchErrorInfo, SolverAttemptInfo
from ..processing.challenges import WAF_CHALLENGE_HEADERS
from ..processing.detector import ConfidenceReport, analyze_html, apply_waf_header_downgrade
from ..processing.pipeline import is_explicit_non_html_mime
from ..processing.sections import prepare_expanded_dom
from ..processing.structure import build_js_interactive_tagger
from ..proxy.providers import ProxySettings
from ..solver.models import SolverError
from ..solver.page_bridge import (
    PASSIVE_CHALLENGE_SPY_JS,
    extract_challenge_context,
    inject_solution_and_verify,
)
from ..solver.providers import SolverChain
from ..utils.headers import header_value, merge_headers
from ..utils.offload import run_parsing
from .capture import (
    BrowserFetchOptions,
    BrowserResponse,
    build_non_html_response,
    capture_screenshot,
    cleanup_download,
    doc_status_and_headers,
    include_same_site_frames,
    is_http_url,
    raise_if_unsupported_binary,
    unsupported_content_type_failure,
)
from .expander import (
    ExpansionNavigatedAway,
    expand_disclosures_only,
    iterate_dynamic_tabs,
    mark_hidden_text,
    neutralize_overlays_and_unlock_scroll,
)
from .interception import PageNetworkTracker
from .readiness import (
    controlled_scroll,
    in_page_metrics,
    navigation_response_status,
    wait_for_stability,
)
from .runtime import GEOIP_MISSING_WARNING, BrowserRuntime, geoip_available

# Passive clearance window for a detected challenge. Observed clear times: 3.8–5.9 s direct,
# 9.4–12.2 s via residential proxy; a real browser clears these without interaction.
_PASSIVE_CHALLENGE_CAP = 20.0
# Non-final attempts must also fit goto, the stability waits and headroom around the window.
_ATTEMPT_OVERHEAD = 13.0
# A retry shorter than this cannot load a page; keep the result already fetched instead.
_MIN_RETRY_BUDGET = 10.0

logger = logging.getLogger("pagefetch.fetching.browser")

_JS_TAG_INTERACTIVE_ELEMENTS = build_js_interactive_tagger()
# Broad on purpose: the engine names a self-signed certificate ``SSL_ERROR_UNKNOWN``. A handshake
# that fails for another reason fails again on the second opening.
_CERTIFICATE_ERROR_RE = re.compile(r"\b(?:SEC|SSL|MOZILLA_PKIX)_ERROR_[A-Z0-9_]+")
_ENGINE_ERROR_RE = re.compile(r"\b(?:NS|SEC|SSL|MOZILLA_PKIX)_ERROR_[A-Z0-9_]+")
# A second look is enough for these: they rarely change within seconds.
_SINGLE_RETRY_ERRORS = frozenset({"NS_ERROR_UNKNOWN_HOST", "NS_ERROR_CONNECTION_REFUSED"})
# Little text on these is the page itself, not a failed load.
_GONE_STATUS_CODES = frozenset({404, 410})


def _engine_message(exc: BaseException) -> str:
    """The error without Playwright's call log, which repeats the address: that may hold any word or a token."""
    return str(exc).partition("\nCall log")[0]


class _InvalidCertificate(Exception):
    """The first navigation failed on the server certificate."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(slots=True)
class _InteractionOutcome:
    html: str
    soup: BeautifulSoup | None = None
    screenshot: bytes | None = None
    screenshot_format: str | None = None
    actions_executed: list[ActionResult] | None = None
    # Populated when expansion navigated away and content fell back to a pre-navigation snapshot.
    snapshot_url: str | None = None
    snapshot_status: int | None = None
    snapshot_headers: dict[str, str] | None = None


@dataclass(slots=True)
class _LoadedPage:
    """A page that was navigated to and is ready for interactions."""

    response: Any
    unresolved_challenge: bool
    weak_main: bool
    page_deadline: float
    solver_info: SolverAttemptInfo | None
    # Identity of the document headers seen before solving, to tell whether the page reloaded.
    pre_solve_headers: dict[str, str] | None


class BrowserFetcher:
    """Coordinate retries, isolated contexts, readiness, solver handoff, and page interactions."""

    def __init__(
        self,
        config: PageFetchConfig,
        semaphore: asyncio.Semaphore,
        *,
        proxy: ProxySettings | None = None,
        solver_chain: SolverChain | None = None,
        on_clearance_cookies: Callable[..., Any] | None = None,
    ) -> None:
        self.config = config
        self.semaphore = semaphore
        self.solver_chain = solver_chain
        self.on_clearance_cookies = on_clearance_cookies
        self._runtime = BrowserRuntime(config, proxy=proxy, solver_chain=solver_chain)
        # Serializes initial page.goto() under authenticated proxy to avoid Firefox 407 races.
        self._proxy_nav_lock = asyncio.Lock()

    @property
    def proxy(self) -> ProxySettings | None:
        return self._runtime.proxy

    async def start(self) -> None:
        await self._runtime.start()

    async def close(self) -> None:
        await self._runtime.close()

    @staticmethod
    def _timeout_failure(exception_type: str | None = None) -> TransportFailure:
        # A timeout is always worth retrying; the loop stops when its time is used up.
        return TransportFailure(
            FetchErrorInfo("browser_timeout", "browser navigation timed out", True, exception_type)
        )

    @staticmethod
    def _ssrf_failure(_blocked_url: str = "") -> TransportFailure:
        return TransportFailure(
            FetchErrorInfo(
                "ssrf_blocked",
                "URL or redirect points to a restricted local or private network address (SSRF protection)",
                False,
            )
        )

    @classmethod
    def _classify_browser_error(cls, exc: Exception) -> TransportFailure:
        message = _engine_message(exc)
        engine_code = _ENGINE_ERROR_RE.search(message)
        reason = f": {engine_code[0]}" if engine_code else ""
        message = message.lower()
        proxy_tokens = (
            "err_tunnel_connection_failed",
            "ns_error_proxy_forbidden",
            "ns_error_proxy_connection_refused",
            "err_proxy_connection_failed",
            "proxy connection refused",
            "proxy error",
            "proxy 403",
        )
        if "timeout" in message:
            return cls._timeout_failure(type(exc).__name__)
        if any(token in message for token in proxy_tokens):
            code = "proxy_forbidden" if ("forbidden" in message or "403" in message) else "proxy_error"
            return TransportFailure(
                FetchErrorInfo(code, f"browser proxy connection failed{reason}", False, type(exc).__name__)
            )
        failure = TransportFailure(
            FetchErrorInfo(
                "browser_navigation_error", f"browser navigation failed{reason}", True, type(exc).__name__
            )
        )
        if engine_code and engine_code[0] in _SINGLE_RETRY_ERRORS:
            failure.max_retries = 1
        return failure

    async def _backoff_before_deadline(self, attempt: int, deadline: float) -> bool:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        delay = 0.5 * (2**attempt) + random.uniform(0, 0.50)
        await asyncio.sleep(min(delay, remaining))
        return time.monotonic() < deadline

    async def fetch(
        self,
        url: str,
        *,
        options: BrowserFetchOptions | None = None,
        proxy: ProxySettings | None = None,
        proxy_resolver: Any = None,
        cookie_profile: CookieProfile | None = None,
        cookie_rotator: Any = None,
    ) -> BrowserResponse:
        """Fetch a URL through the browser with adaptive retries and clean per-attempt contexts."""
        opts = options or BrowserFetchOptions()
        cfg = self.config
        # The clock starts once a browser slot is free and the browser runs.
        total_deadline: float | None = None
        short_page_retried = False
        active_cookie_profile = cookie_profile

        def _cookies_exhausted(profile: CookieProfile | None) -> bool:
            if profile is None or profile.ephemeral_clearance or cookie_rotator is None:
                return True
            owner = getattr(cookie_rotator, "__self__", None)
            if owner is not None and hasattr(owner, "has_alternatives"):
                return not bool(owner.has_alternatives)
            return False

        cookie_exhausted = _cookies_exhausted(active_cookie_profile)
        solver_attempted = False

        def _mark_solver_attempted() -> None:
            nonlocal solver_attempted
            solver_attempted = True

        # Once an action ran, a new attempt would send it again: no retry from then on.
        actions_started = False

        def _mark_actions_started() -> None:
            nonlocal actions_started
            actions_started = True

        last_failure: TransportFailure | None = None
        for attempt in range(cfg.retries + 1):
            # Set while the page waits for a slot with a running browser.
            waiting_since: float | None = None
            try:
                if total_deadline is not None and total_deadline - time.monotonic() <= 0:
                    raise self._timeout_failure()
                attempt_proxy = proxy
                waiting_since = time.monotonic()
                async with self._page_slot():
                    if total_deadline is None:
                        total_deadline = time.monotonic() + cfg.timeout
                    else:
                        # Time spent waiting for a slot or a browser start is not the page's.
                        total_deadline += time.monotonic() - waiting_since
                    waiting_since = None
                    remaining = total_deadline - time.monotonic()
                    if attempt < cfg.retries:
                        attempt_timeout = min(
                            remaining,
                            max(
                                15.0,
                                (cfg.timeout / (cfg.retries + 1)) * 1.6,
                                _PASSIVE_CHALLENGE_CAP + _ATTEMPT_OVERHEAD,
                            ),
                        )
                    else:
                        attempt_timeout = remaining
                    can_rotate_proxy = bool(
                        callable(proxy_resolver)
                        and attempt_proxy
                        and attempt_proxy.provider in {"decodo", "byteful"}
                        and attempt_proxy.url
                    )
                    allow_solver = bool(
                        self.solver_chain is not None
                        and self.solver_chain.is_active
                        and not solver_attempted
                        and (
                            attempt == cfg.retries
                            or (not can_rotate_proxy and cookie_exhausted)
                            # No further attempt fits, so this is the solver's only chance.
                            or remaining - attempt_timeout < _MIN_RETRY_BUDGET
                        )
                    )
                    result = await self._fetch_page_accepting_certificates(
                        url,
                        options=opts,
                        proxy=attempt_proxy,
                        cookie_profile=active_cookie_profile,
                        page_deadline=time.monotonic() + attempt_timeout,
                        allow_solver=allow_solver,
                        on_solver_invoked=_mark_solver_attempted,
                        on_actions_started=_mark_actions_started,
                    )
                if result.raw_content is not None:
                    return result
                report = apply_waf_header_downgrade(
                    await run_parsing(len(result.html), analyze_html, result.html, soup=result.soup),
                    result.headers,
                    status_code=result.status_code,
                    threshold=cfg.confidence_threshold,
                )
                result.confidence = report

                empty = not result.html.strip()
                very_low_threshold = min(0.40, cfg.confidence_threshold)
                has_substantive_content = (
                    not report.challenge
                    and not report.javascript_shell
                    and "very little visible text" not in report.reasons
                )
                is_site_block = result.status_code in {403, 429, 503} and not (
                    has_substantive_content and result.status_code == 503
                )
                transient_status = (
                    result.status_code in {407, 502, 504}
                    and report.score < cfg.confidence_threshold
                )
                little_text = (
                    empty
                    or report.javascript_shell
                    or (report.score < very_low_threshold and not has_substantive_content)
                )
                if result.status_code in _GONE_STATUS_CODES or (result.status_code == 200 and short_page_retried):
                    little_text = False
                needs_retry = little_text or report.challenge or is_site_block or transient_status
                can_retry_after_solve = not (
                    result.solver_info is not None
                    and not result.solver_info.solved
                    and not can_rotate_proxy
                )
                if needs_retry and not actions_started and attempt < cfg.retries and can_retry_after_solve:
                    if total_deadline - time.monotonic() < _MIN_RETRY_BUDGET:
                        return result
                    if cookie_rotator is not None and (is_site_block or report.challenge):
                        prev_id = active_cookie_profile.id if active_cookie_profile is not None else None
                        rotated = cookie_rotator(attempt + 1)
                        if rotated is None or rotated.id == prev_id or _cookies_exhausted(rotated):
                            cookie_exhausted = True
                        if rotated is not None or (
                            active_cookie_profile is not None
                            and active_cookie_profile.ephemeral_clearance
                        ):
                            active_cookie_profile = rotated
                    should_rotate_proxy = (
                        is_site_block
                        or report.challenge
                        or result.status_code in {502, 504}
                    )
                    short_page_retried = short_page_retried or (little_text and result.status_code == 200)
                    if should_rotate_proxy and callable(proxy_resolver):
                        new_proxy = proxy_resolver(attempt + 1)
                        if new_proxy is not None:
                            proxy = new_proxy
                    if not await self._backoff_before_deadline(attempt, total_deadline):
                        return result
                    continue

                return result
            except TimeoutError as exc:
                raise self._timeout_failure() from exc
            except TransportFailure as exc:
                last_failure = exc
                exc.actions_started = actions_started
                retry_limit = cfg.retries if exc.max_retries is None else min(cfg.retries, exc.max_retries)
                if actions_started or not exc.error.retryable or attempt >= retry_limit:
                    raise
                # A browser that did not start is retried like a failed page, and the time it
                # took is not the page's either.
                if total_deadline is None:
                    total_deadline = time.monotonic() + cfg.timeout
                elif waiting_since is not None:
                    total_deadline += time.monotonic() - waiting_since
                if callable(proxy_resolver):
                    new_proxy = proxy_resolver(attempt + 1)
                    if new_proxy is not None:
                        proxy = new_proxy
                cause_text = str(exc.__cause__ or exc).lower()
                browser_dead = (
                    exc.error.code == "browser_launch_error"
                    or not self._runtime.is_connected
                    or any(
                        tok in cause_text
                        for tok in (
                            "browser has been closed",
                            "target page, context or browser has been closed",
                            "connection closed",
                        )
                    )
                )
                if browser_dead:
                    # This page has left its slot; any other one still open keeps the browser.
                    if not await self._runtime.close_if_unused():
                        self._runtime.mark_needs_reset()
                if not await self._backoff_before_deadline(attempt, total_deadline):
                    raise self._timeout_failure() from exc
        raise AssertionError(
            f"browser retry loop exited without terminating: last_failure={last_failure!r}"
        )

    @asynccontextmanager
    async def _page_slot(self) -> AsyncIterator[None]:
        """Hold one browser slot with a running browser; only pages in a slot count as active."""
        async with self.semaphore:
            await self._runtime.wait_for_recycle()
            self._runtime.begin_request()
            try:
                await self.start()
                yield
            finally:
                await self._runtime.end_request()

    @asynccontextmanager
    async def _open_isolated_page(
        self,
        url: str,
        *,
        options: BrowserFetchOptions,
        effective_proxy: ProxySettings | None,
        cookie_profile: CookieProfile | None,
        setup_timeout: float | None = None,
        warnings: list[str] | None = None,
        ignore_https_errors: bool = False,
    ) -> AsyncIterator[tuple[Any, PageNetworkTracker, list[Any], asyncio.Event, bool]]:
        """Create and deterministically tear down an isolated context + tracked page."""
        cfg = self.config
        has_proxy = bool(effective_proxy and effective_proxy.url)
        # Honor explicit accept_language overrides; leave default unset so GeoIP/locale governs.
        base_lang = (
            {"Accept-Language": cfg.accept_language}
            if cfg.accept_language != "en-US,en;q=0.5"
            else None
        )
        context_headers = merge_headers(base_lang, options.headers)

        context_kwargs: dict[str, Any] = {
            "bypass_csp": False,
            "ignore_https_errors": ignore_https_errors,
            "java_script_enabled": True,
            "accept_downloads": True,
        }
        browser_proxy = effective_proxy.browser_config() if effective_proxy else None
        if browser_proxy:
            context_kwargs["proxy"] = browser_proxy

        context = None
        page = None
        downloads: list[Any] = []
        download_event = asyncio.Event()
        tracker = PageNetworkTracker(
            target_url=url,
            block_level=cfg.block_level,
            block_images=bool(cfg.block_images),
            has_proxy=has_proxy,
            capture_xhr=options.capture_xhr,
            screenshot=(options.screenshot != "none"),
            headers=context_headers,
            warnings=warnings,
            max_content_size=cfg.max_content_size,
            allow_private_network=cfg.allow_private_network,
        )
        try:
            async with asyncio.timeout(setup_timeout):
                context = await self._runtime.browser.new_context(**context_kwargs)
                if self.solver_chain is not None and self.solver_chain.is_active:
                    await context.add_init_script(f"mw:{PASSIVE_CHALLENGE_SPY_JS.lstrip()}")
                if cookie_profile is not None:
                    cookie_list = cookie_profile.to_playwright_cookies(url)
                    if cookie_list:
                        try:
                            await context.add_cookies(cookie_list)
                        except Exception:
                            target_host = urlsplit(url).hostname or "localhost"
                            fallback_list = [
                                {"name": c["name"], "value": c["value"], "domain": target_host, "path": "/"}
                                for c in cookie_list
                            ]
                            try:
                                await context.add_cookies(fallback_list)
                            except Exception as exc:
                                logger.debug("Failed to set cookies on browser context: %s", exc)

                page = await context.new_page()

                def _on_download(dl: Any) -> None:
                    downloads.append(dl)
                    download_event.set()

                page.on("download", _on_download)
                if context_headers:
                    try:
                        await page.set_extra_http_headers(context_headers)
                    except Exception:
                        pass
                await tracker.attach(page)
            has_auth_proxy = bool(browser_proxy and browser_proxy.get("username"))
            yield page, tracker, downloads, download_event, has_auth_proxy
        finally:
            for dl in downloads:
                await cleanup_download(dl, cancel=True)
            await tracker.detach(page)
            if page is not None:
                try:
                    await page.close()
                except Exception:
                    pass
            if context is not None:
                try:
                    await context.close()
                except Exception:
                    pass

    async def _try_resolve_interstitial(self, page: Any) -> bool:
        """Attempt a single click on a Turnstile widget or benign continue button."""
        try:
            box = await page.evaluate(
                """() => {
                    const el = document.querySelector(
                        '.cf-turnstile, [id^="cf-chl-widget"], #challenge-stage iframe, #challenge-stage input[type="checkbox"]'
                    );
                    if (el) {
                        const r = el.getBoundingClientRect();
                        if (r.width > 20 && r.height > 20) {
                            return {x: r.x + Math.min(28, r.width / 2), y: r.y + r.height / 2};
                        }
                    }
                    const hasTextInput = !!document.querySelector('input[type="text"], input[name*="field-keywords"]');
                    if (!hasTextInput) {
                        const btn = document.querySelector(
                            'form[action*="validateCaptcha" i] button[type="submit"], ' +
                            'form[action*="validateCaptcha" i] input[type="submit"]'
                        );
                        if (btn) {
                            const r = btn.getBoundingClientRect();
                            if (r.width > 10 && r.height > 10) {
                                return {x: r.x + r.width / 2, y: r.y + r.height / 2};
                            }
                        }
                    }
                    return null;
                }"""
            )
            if isinstance(box, dict) and "x" in box and "y" in box:
                await page.mouse.click(float(box["x"]), float(box["y"]))
                return True
        except Exception:
            pass
        return False

    @staticmethod
    async def _html_challenge(page: Any, probe: Any) -> bool:
        """HTML verdict for challenges the in-page probe misses; only low-text pages are parsed."""
        if probe["text"] >= 600:
            return False
        try:
            html = await page.content()
            return (await run_parsing(len(html), analyze_html, html)).challenge
        except Exception:
            return False

    async def _wait_initial_readiness(
        self,
        page: Any,
        tracker: PageNetworkTracker,
        *,
        page_deadline: float | None = None,
    ) -> tuple[bool, bool]:
        """Wait for initial DOM stability and passive challenge resolution."""
        timeout = self.config.timeout
        init_stab = min(2.5, timeout / 4)
        if page_deadline is not None:
            init_stab = min(init_stab, max(0.5, page_deadline - time.monotonic() - 3.0))
        await wait_for_stability(
            page,
            timeout=init_stab,
            network_activity=tracker.activity,
        )

        probe = await in_page_metrics(page)
        # A challenge without interstitial markers is still a challenge: the retry decision
        # downstream uses the HTML verdict, so the passive window must use the same verdict.
        html_verdict = not probe["challenge"] and await self._html_challenge(page, probe)
        if probe["challenge"] or html_verdict:
            challenge_timeout = _PASSIVE_CHALLENGE_CAP
            if page_deadline is not None:
                # Preserve headroom so the outer navigation timeout does not fire
                # before returning an unresolved challenge to the solver stage.
                challenge_timeout = min(
                    challenge_timeout,
                    max(1.0, page_deadline - time.monotonic() - 2.5),
                )
            challenge_started = time.monotonic()
            challenge_deadline = challenge_started + challenge_timeout
            clicked_interstitial = False
            empty_non_challenge_polls = 0
            while time.monotonic() < challenge_deadline:
                await asyncio.sleep(0.35)
                if not clicked_interstitial and (time.monotonic() - challenge_started) >= 2.0:
                    clicked_interstitial = await self._try_resolve_interstitial(page)
                probe = await in_page_metrics(page)
                active = probe["challenge"] or (
                    html_verdict and await self._html_challenge(page, probe)
                )
                if not active:
                    if probe["text"] > 0 or probe["main_text"] > 0:
                        break
                    empty_non_challenge_polls += 1
                    if empty_non_challenge_polls >= 3 and tracker.active == 0:
                        break
                else:
                    empty_non_challenge_polls = 0
            post_stab = min(3.0, timeout / 4)
            if page_deadline is not None:
                post_stab = min(post_stab, max(0.5, page_deadline - time.monotonic() - 1.0))
            await wait_for_stability(
                page,
                timeout=post_stab,
                stable_rounds=2,
                network_activity=tracker.activity,
            )
            probe = await in_page_metrics(page)
            if probe["challenge"] or (html_verdict and await self._html_challenge(page, probe)):
                return True, True

        weak_main = probe["text"] < 800 and probe["main_text"] < 300
        return False, weak_main

    async def _run_goto(
        self,
        page: Any,
        url: str,
        *,
        tracker: PageNetworkTracker,
        has_auth_proxy: bool,
        goto_timeout_ms: int,
    ) -> Any:
        # Only the proxy-auth handshake is serialized; the DOM wait runs outside the lock.
        # Both waits share one budget: the DOM wait gets only what commit did not use.
        started = time.monotonic()

        async def _commit(target: str) -> Any:
            nonlocal started
            if has_auth_proxy:
                async with self._proxy_nav_lock:
                    started = time.monotonic()
                    return await page.goto(target, wait_until="commit", timeout=goto_timeout_ms)
            return await page.goto(target, wait_until="commit", timeout=goto_timeout_ms)

        response = await _commit(url)
        if tracker.headers_lost_on(response):
            # A redirect within the target dropped the caller's headers: ask for that address directly.
            await tracker.rearm_headers()
            response = await _commit(response.url)
        remaining_ms = max(1, int(goto_timeout_ms - (time.monotonic() - started) * 1000))
        await page.wait_for_load_state("domcontentloaded", timeout=remaining_ms)
        return response

    @staticmethod
    def _check_tracker_abort(tracker: PageNetworkTracker) -> None:
        if tracker.ssrf_blocked_url:
            raise BrowserFetcher._ssrf_failure(tracker.ssrf_blocked_url)
        if tracker.unsupported_content_type is not None:
            raise unsupported_content_type_failure(
                tracker.unsupported_content_type,
                status_code=tracker.last_document_status,
            )
        if tracker.oversized_response:
            raise TransportFailure(
                FetchErrorInfo(
                    "content_too_large",
                    "response exceeds maximum content size",
                    False,
                ),
                status_code=tracker.last_document_status,
            )

    async def _navigate_and_await_readiness(
        self,
        page: Any,
        tracker: PageNetworkTracker,
        url: str,
        *,
        has_auth_proxy: bool,
        page_deadline: float,
    ) -> tuple[Any, bool, bool, bool]:
        rem_ms = max(5000.0, (page_deadline - time.monotonic()) * 1000)
        goto_timeout_ms = int(min(self.config.timeout * 1000, rem_ms))
        goto_task = asyncio.create_task(
            self._run_goto(
                page,
                url,
                tracker=tracker,
                has_auth_proxy=has_auth_proxy,
                goto_timeout_ms=goto_timeout_ms,
            )
        )
        abort_task = asyncio.create_task(tracker.abort_event.wait())
        try:
            try:
                done, _ = await asyncio.wait(
                    {goto_task, abort_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                # ``asyncio.wait`` leaves both tasks running when the caller is cancelled.
                for task in (goto_task, abort_task):
                    task.cancel()
                await asyncio.gather(goto_task, abort_task, return_exceptions=True)
            if abort_task in done:
                self._check_tracker_abort(tracker)
            response = goto_task.result()
        except TransportFailure:
            raise
        except Exception as exc:
            self._check_tracker_abort(tracker)
            if "download is starting" in str(exc).lower():
                return None, False, False, True
            raise

        doc_status, doc_headers = doc_status_and_headers(tracker, response)
        if doc_status is None:
            # Proxy-auth 407 hides the page's real status; Navigation Timing has it.
            nav_status = await navigation_response_status(page)
            if nav_status is not None:
                tracker.last_document_status = doc_status = nav_status
        ct_raw = header_value(doc_headers, "content-type")
        cd_raw = header_value(doc_headers, "content-disposition")
        page_url = page.url if is_http_url(getattr(page, "url", None)) else None
        target_url = (
            tracker.last_document_url
            if is_http_url(tracker.last_document_url)
            else (page_url or url)
        )
        if doc_status is None or doc_status < 400:
            raise_if_unsupported_binary(ct_raw, target_url, cd_raw, status_code=doc_status)
            if is_explicit_non_html_mime(ct_raw):
                return response, False, False, False

        unresolved_challenge, weak_main = await self._wait_initial_readiness(
            page,
            tracker,
            page_deadline=page_deadline,
        )
        return response, unresolved_challenge, weak_main, False

    async def _run_page_interactions(
        self,
        page: Any,
        tracker: PageNetworkTracker,
        response: Any,
        url: str,
        *,
        options: BrowserFetchOptions,
        page_deadline: float,
        unresolved_challenge: bool,
        weak_main: bool,
        warnings: list[str],
        on_actions_started: Callable[[], None] | None = None,
    ) -> _InteractionOutcome:
        """Run actions, scrolling, and expansion, returning captured DOM, media, and fallback metadata."""
        cfg = self.config
        actions_executed = None
        response_soup: BeautifulSoup | None = None
        screenshot_bytes: bytes | None = None
        screenshot_ext: str | None = None
        snapshot_url: str | None = None
        snapshot_status: int | None = None
        snapshot_headers: dict[str, str] | None = None

        if unresolved_challenge:
            html = await page.content()
            screenshot_bytes, screenshot_ext = await capture_screenshot(page, options, warnings)
            return _InteractionOutcome(
                html=html,
                screenshot=screenshot_bytes,
                screenshot_format=screenshot_ext,
            )

        await neutralize_overlays_and_unlock_scroll(page)
        if options.actions:
            from .actions import execute_page_actions

            if on_actions_started is not None:
                on_actions_started()
            actions_executed = await execute_page_actions(
                page,
                options.actions,
                humanize=bool(cfg.humanize),
                default_timeout=min(15.0, cfg.timeout),
                warnings=warnings,
                network_activity=tracker.activity,
            )
            await neutralize_overlays_and_unlock_scroll(page, named_only=True)

        scroll_budget_end = page_deadline - (3.5 if options.expand else 1.5)
        limit_reached = await controlled_scroll(
            page,
            max_scrolls=cfg.max_scroll_steps,
            max_height=cfg.max_scroll_height,
            sleep_early=0.12,
            sleep_late=0.18,
            deadline=max(time.monotonic() + 1.0, scroll_budget_end),
            network_activity=tracker.activity,
        )
        await wait_for_stability(
            page,
            timeout=min(2.5, cfg.timeout / 4),
            stable_rounds=2,
            network_activity=tracker.activity,
        )
        if limit_reached:
            warnings.append(
                "Full-page scroll reached configured step or height limit; returning all content loaded so far."
            )

        if options.expand:
            expand_deadline = max(time.monotonic() + 0.5, page_deadline - 1.0)
            # Snapshot first: if a click navigates away and cannot be undone, fall back to
            # this pre-expansion document and its HTTP metadata.
            pre_expand_url = page.url or url
            await self._annotate_dom(page, options)
            pre_expand_html = await page.content()
            pre_expand_status, pre_expand_headers = doc_status_and_headers(tracker, response)
            try:
                await expand_disclosures_only(
                    page, deadline=expand_deadline, network_activity=tracker.activity
                )
                screenshot_bytes, screenshot_ext = await capture_screenshot(page, options, warnings)
                await self._annotate_dom(page, options)
                baseline_html, raw_sections = await iterate_dynamic_tabs(
                    page, deadline=expand_deadline, network_activity=tracker.activity
                )
                html, response_soup = await run_parsing(
                    len(baseline_html), prepare_expanded_dom, baseline_html, raw_sections
                )
            except ExpansionNavigatedAway as exc:
                if exc.baseline_html is not None:
                    warnings.append(
                        "Tab expansion navigated away and the page could not be restored; "
                        "returned content captured before navigation."
                    )
                    html, response_soup = await run_parsing(
                        len(exc.baseline_html), prepare_expanded_dom, exc.baseline_html, exc.sections or []
                    )
                else:
                    warnings.append(
                        "Expansion navigated away and the page could not be restored; "
                        "returned pre-expansion content."
                    )
                    if options.screenshot != "none":
                        warnings.append(
                            "Screenshot unavailable because expansion navigated away."
                        )
                    html, response_soup = pre_expand_html, None
                    screenshot_bytes, screenshot_ext = None, None
                snapshot_url = pre_expand_url
                snapshot_status = pre_expand_status
                snapshot_headers = pre_expand_headers
        else:
            await self._annotate_dom(page, options)
            html = await page.content()
            screenshot_bytes, screenshot_ext = await capture_screenshot(page, options, warnings)

        # After a navigation that could not be undone, the page's frames are those of another document.
        if weak_main and snapshot_url is None:
            html, response_soup = await include_same_site_frames(
                page, html, page.url or url, warnings, response_soup
            )

        return _InteractionOutcome(
            html=html,
            soup=response_soup,
            screenshot=screenshot_bytes,
            screenshot_format=screenshot_ext,
            actions_executed=actions_executed,
            snapshot_url=snapshot_url,
            snapshot_status=snapshot_status,
            snapshot_headers=snapshot_headers,
        )

    @staticmethod
    async def _annotate_dom(page: Any, options: BrowserFetchOptions) -> None:
        """Record what only the live page knows, right before its HTML is captured."""
        await mark_hidden_text(page)
        if not options.tag_refs:
            return
        try:
            await page.evaluate(_JS_TAG_INTERACTIVE_ELEMENTS)
        except Exception as exc:
            logger.debug("Failed to number interactive elements: %s", exc)

    async def _solve_challenge_in_page(
        self,
        page: Any,
        tracker: PageNetworkTracker,
        response: Any,
        *,
        effective_proxy: ProxySettings | None,
        warnings: list[str],
        pre_html: str | None = None,
        persist_clearance: bool = True,
    ) -> tuple[bool, SolverAttemptInfo | None]:
        """Extract challenge metadata, solve via SolverChain, and verify clearance."""
        if self.solver_chain is None or not self.solver_chain.is_active:
            return True, None

        t0 = time.perf_counter()
        html = pre_html or ""
        if not html:
            try:
                html = await page.content()
            except Exception:
                pass
        doc_status, doc_headers = doc_status_and_headers(tracker, response)
        proxy_url = effective_proxy.url if effective_proxy else None
        challenge = await extract_challenge_context(
            page,
            html,
            doc_headers,
            status_code=doc_status,
            proxy_url=proxy_url,
            allow_unknown=(self.solver_chain.custom_solver is not None),
        )
        if challenge is None:
            return True, None

        verify_timeout = min(20.0, max(10.0, self.solver_chain.timeout))
        try:
            async with asyncio.timeout(self.solver_chain.timeout + verify_timeout + 5.0):
                solution, fallback_from = await self.solver_chain.solve(challenge)
                cleared = await inject_solution_and_verify(
                    page,
                    page.context,
                    challenge,
                    solution,
                    tracker,
                    timeout=verify_timeout,
                )
        except TimeoutError:
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            warnings.append("Challenge solver timed out.")
            return True, SolverAttemptInfo(
                provider="timeout",
                challenge_kind=challenge.kind,
                solved=False,
                duration_ms=elapsed,
                error="solver timed out",
            )
        except SolverError as exc:
            elapsed = round((time.perf_counter() - t0) * 1000, 2)
            warnings.append(f"Challenge solver failed: {exc}")
            return True, SolverAttemptInfo(
                provider=exc.provider or "none",
                challenge_kind=challenge.kind,
                solved=False,
                duration_ms=elapsed,
                fallback_from=exc.fallback_from,
                error=str(exc),
            )

        elapsed = round((time.perf_counter() - t0) * 1000, 2)
        if not cleared:
            warnings.append(
                f"Challenge solver ({solution.provider}) returned a solution, "
                "but verification did not clear the gate."
            )
            return True, SolverAttemptInfo(
                provider=solution.provider,
                challenge_kind=challenge.kind,
                solved=False,
                duration_ms=elapsed,
                fallback_from=fallback_from,
                error="challenge remained active after solution injection",
            )

        if self.on_clearance_cookies is not None and persist_clearance:
            try:
                cookies = await page.context.cookies()
                if cookies:
                    target_url = page.url or challenge.url
                    self.on_clearance_cookies(target_url, cookies)
            except Exception as exc:
                logger.debug("Failed to capture clearance cookies: %s", exc)

        return False, SolverAttemptInfo(
            provider=solution.provider,
            challenge_kind=challenge.kind,
            solved=True,
            duration_ms=elapsed,
            fallback_from=fallback_from,
        )

    async def _fetch_page_accepting_certificates(self, url: str, **kwargs: Any) -> BrowserResponse:
        """Open the page; an invalid certificate is accepted on a second opening that adds a warning."""
        try:
            return await self._fetch_page_once(url, **kwargs)
        except _InvalidCertificate as exc:
            # Not a retry: the same attempt, opened again at once.
            return await self._fetch_page_once(url, certificate_error=exc.code, **kwargs)

    async def _load_page(
        self,
        page: Any,
        tracker: PageNetworkTracker,
        downloads: list[Any],
        download_event: asyncio.Event,
        url: str,
        *,
        options: BrowserFetchOptions,
        effective_proxy: ProxySettings | None,
        has_auth_proxy: bool,
        page_deadline: float,
        warnings: list[str],
        allow_solver: bool,
        on_solver_invoked: Callable[[], None] | None,
        certificate_error: str | None,
    ) -> _LoadedPage | BrowserResponse:
        """Navigate to *url* and wait, solving a challenge if allowed.

        Returns a finished :class:`BrowserResponse` when the address is not an HTML page.
        """
        cfg = self.config
        pre_challenge_html: str | None = None
        async with asyncio.timeout(max(1.0, page_deadline - time.monotonic())):
            try:
                response, unresolved_challenge, weak_main, download_started = (
                    await self._navigate_and_await_readiness(
                        page,
                        tracker,
                        url,
                        has_auth_proxy=has_auth_proxy,
                        page_deadline=page_deadline,
                    )
                )
            except Exception as exc:
                match = _CERTIFICATE_ERROR_RE.search(_engine_message(exc))
                if match and certificate_error is None:
                    raise _InvalidCertificate(match[0]) from exc
                raise
            self._check_tracker_abort(tracker)
            blocked_url = await tracker.check_ssrf(getattr(page, "url", None))
            if blocked_url:
                raise self._ssrf_failure(blocked_url)
            non_html_resp = await build_non_html_response(
                page,
                tracker,
                response,
                downloads,
                download_event,
                url,
                options=options,
                max_content_size=cfg.max_content_size,
                timeout=cfg.timeout,
                download_started=download_started,
                page_deadline=page_deadline,
                warnings=warnings,
            )
            if non_html_resp is not None:
                return non_html_resp

            if not unresolved_challenge and allow_solver:
                pre_probe = await in_page_metrics(page)
                if pre_probe["text"] < 600:
                    pre_challenge_html = await page.content()
                    pre_status, pre_headers = doc_status_and_headers(tracker, response)
                    pre_report = apply_waf_header_downgrade(
                        await run_parsing(len(pre_challenge_html), analyze_html, pre_challenge_html),
                        pre_headers,
                        status_code=pre_status,
                        threshold=cfg.confidence_threshold,
                    )
                    if pre_report.challenge:
                        unresolved_challenge = True

        solver_info: SolverAttemptInfo | None = None
        pre_solve_headers_ref = tracker.last_document_headers
        if unresolved_challenge and allow_solver and self.solver_chain is not None:
            unresolved_challenge, solver_info = await self._solve_challenge_in_page(
                page,
                tracker,
                response,
                effective_proxy=effective_proxy,
                warnings=warnings,
                pre_html=pre_challenge_html,
                persist_clearance=options.persist_clearance,
            )
            if solver_info is not None and on_solver_invoked is not None:
                on_solver_invoked()
            post_budget = min(cfg.timeout, 30.0) if not unresolved_challenge else min(cfg.timeout, 15.0)
            if not unresolved_challenge:
                weak_main = False
            page_deadline = time.monotonic() + post_budget
        return _LoadedPage(
            response=response,
            unresolved_challenge=unresolved_challenge,
            weak_main=weak_main,
            page_deadline=page_deadline,
            solver_info=solver_info,
            pre_solve_headers=pre_solve_headers_ref,
        )

    async def _capture_result(
        self,
        page: Any,
        tracker: PageNetworkTracker,
        downloads: list[Any],
        download_event: asyncio.Event,
        url: str,
        *,
        options: BrowserFetchOptions,
        loaded: _LoadedPage,
        outcome: _InteractionOutcome,
        interaction_start_url: str,
        warnings: list[str],
    ) -> BrowserResponse:
        """Turn what the interactions left behind into the response of this address."""
        cfg = self.config
        response, solver_info = loaded.response, loaded.solver_info
        final_url = outcome.snapshot_url or page.url or url
        if tracker.prefetch_blocked:
            logger.debug("Blocked %d prefetch requests", tracker.prefetch_blocked)
        interaction_navigation = None
        if urldefrag(final_url)[0] != interaction_start_url:
            interaction_navigation = final_url
            warnings.append(
                f"Page URL changed during interaction ({interaction_start_url} → {final_url}); "
                "content may belong to a different view."
            )
        blocked_url = await tracker.check_ssrf(getattr(page, "url", None))
        if blocked_url:
            raise self._ssrf_failure(blocked_url)
        if downloads:
            dl_resp = await build_non_html_response(
                page,
                tracker,
                response,
                downloads,
                download_event,
                url,
                options=options,
                max_content_size=cfg.max_content_size,
                timeout=cfg.timeout,
                download_started=True,
                page_deadline=loaded.page_deadline,
                warnings=warnings,
                skip_screenshot=True,
            )
            if dl_resp is not None:
                dl_resp.actions_executed = outcome.actions_executed
                dl_resp.solver_info = solver_info
                if outcome.screenshot is not None:
                    dl_resp.screenshot = outcome.screenshot
                    dl_resp.screenshot_format = outcome.screenshot_format
                return dl_resp
        if len(outcome.html.encode("utf-8")) > cfg.max_content_size:
            raise TransportFailure(
                FetchErrorInfo("content_too_large", "rendered content exceeds maximum size", False)
            )
        xhr_responses = await tracker.finalize_xhr()
        if outcome.snapshot_url is not None:
            final_status, final_headers = outcome.snapshot_status, outcome.snapshot_headers
        else:
            final_status, final_headers = doc_status_and_headers(tracker, response)
        if final_status is None and getattr(response, "status", None) == 407:
            # Proxy auth failed and no page loaded: keep 407 so the client reports a proxy error.
            _page_soup = BeautifulSoup(outcome.html, "lxml")
            for _tag in _page_soup(["script", "style"]):
                _tag.decompose()
            if not _page_soup.get_text(" ", strip=True):
                final_status = 407
        # When a challenge clears in-place via AJAX without a document reload,
        # clear stale pre-solve challenge status/WAF headers so downstream checks
        # do not misclassify the unlocked DOM as still blocked.
        if (
            solver_info is not None
            and solver_info.solved
            and not loaded.unresolved_challenge
            and final_headers is loaded.pre_solve_headers
        ):
            if final_status in {202, 203, 403, 429, 503}:
                final_status = 200
            if final_headers:
                final_headers = {
                    k: v
                    for k, v in final_headers.items()
                    if str(k).lower() not in WAF_CHALLENGE_HEADERS
                }
        return BrowserResponse(
            url=final_url,
            status_code=final_status,
            html=outcome.html,
            warnings=warnings,
            confidence=ConfidenceReport(1.0, ()),
            soup=outcome.soup,
            screenshot=outcome.screenshot,
            screenshot_format=outcome.screenshot_format,
            actions_executed=outcome.actions_executed,
            xhr_responses=xhr_responses,
            headers=final_headers,
            solver_info=solver_info,
            interaction_navigation=interaction_navigation,
        )

    async def _fetch_page_once(
        self,
        url: str,
        *,
        options: BrowserFetchOptions,
        proxy: ProxySettings | None = None,
        cookie_profile: CookieProfile | None = None,
        page_deadline: float,
        allow_solver: bool = False,
        on_solver_invoked: Callable[[], None] | None = None,
        on_actions_started: Callable[[], None] | None = None,
        certificate_error: str | None = None,
    ) -> BrowserResponse:
        """Open an isolated context, navigate, interact/expand, and capture rendered HTML."""
        warnings: list[str] = []
        effective_proxy = proxy if proxy is not None else self.proxy
        if effective_proxy is not None and effective_proxy.url and not geoip_available():
            warnings.append(GEOIP_MISSING_WARNING)
        if certificate_error is not None:
            sent = " The headers and cookies you passed were sent over this connection."
            warnings.append(
                f"Invalid TLS certificate ({certificate_error}); the page was loaded anyway."
                + (sent if options.headers or cookie_profile is not None else "")
            )
        tracker_ref: PageNetworkTracker | None = None
        try:
            async with self._open_isolated_page(
                url,
                options=options,
                effective_proxy=effective_proxy,
                cookie_profile=cookie_profile,
                setup_timeout=max(5.0, page_deadline - time.monotonic()),
                warnings=warnings,
                ignore_https_errors=certificate_error is not None,
            ) as (page, tracker, downloads, download_event, has_auth_proxy):
                tracker_ref = tracker
                loaded = await self._load_page(
                    page,
                    tracker,
                    downloads,
                    download_event,
                    url,
                    options=options,
                    effective_proxy=effective_proxy,
                    has_auth_proxy=has_auth_proxy,
                    page_deadline=page_deadline,
                    warnings=warnings,
                    allow_solver=allow_solver,
                    on_solver_invoked=on_solver_invoked,
                    certificate_error=certificate_error,
                )
                if isinstance(loaded, BrowserResponse):
                    return loaded

                interaction_start_url = urldefrag(page.url or url)[0]
                async with asyncio.timeout(max(5.0, loaded.page_deadline - time.monotonic())):
                    outcome = await self._run_page_interactions(
                        page,
                        tracker,
                        loaded.response,
                        url,
                        options=options,
                        page_deadline=loaded.page_deadline,
                        unresolved_challenge=loaded.unresolved_challenge,
                        weak_main=loaded.weak_main,
                        warnings=warnings,
                        on_actions_started=on_actions_started,
                    )
                    return await self._capture_result(
                        page,
                        tracker,
                        downloads,
                        download_event,
                        url,
                        options=options,
                        loaded=loaded,
                        outcome=outcome,
                        interaction_start_url=interaction_start_url,
                        warnings=warnings,
                    )
        except (TransportFailure, _InvalidCertificate):
            raise
        except TimeoutError as exc:
            if tracker_ref is not None and tracker_ref.ssrf_blocked_url:
                raise self._ssrf_failure(tracker_ref.ssrf_blocked_url) from exc
            raise self._timeout_failure(type(exc).__name__) from exc
        except Exception as exc:
            if tracker_ref is not None:
                blocked_url = await tracker_ref.check_ssrf()
                if blocked_url:
                    raise self._ssrf_failure(blocked_url) from exc
            raise self._classify_browser_error(exc) from exc
