"""Browser fetch options, non-HTML download/inline capture, screenshots, and iframe merging."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urldefrag, urljoin

from bs4 import BeautifulSoup

from ..config import VALID_SCREENSHOT_FORMATS, VALID_SCREENSHOT_MODES
from ..exceptions import TransportFailure
from ..models import ActionResult, CapturedXHR, FetchErrorInfo, PageAction, SolverAttemptInfo
from ..processing.detector import ConfidenceReport
from ..processing.pipeline import (
    detect_document_kind,
    is_unsupported_binary_response,
    parse_content_type,
)
from ..utils.headers import header_value
from ..utils.offload import run_parsing
from ..utils.urls import registrable_host
from .expander import mark_hidden_text
from .interception import PageNetworkTracker
from .readiness import wait_for_stability

logger = logging.getLogger("pagefetch.fetching.browser")


@dataclass(slots=True, frozen=True)
class BrowserFetchOptions:
    """Per-request browser execution options passed across fetch, interaction, and capture layers."""

    actions: Sequence[PageAction] | None = None
    capture_xhr: bool | str | Sequence[str] = False
    headers: dict[str, str] | None = None
    expand: bool = False
    screenshot: str = "none"
    screenshot_format: str = "png"
    screenshot_max_bytes: int = 50 * 1024 * 1024
    persist_clearance: bool = True
    # Number the interactive elements before the page is captured (for ``structure``).
    tag_refs: bool = False

    def __post_init__(self) -> None:
        if self.screenshot not in VALID_SCREENSHOT_MODES:
            raise ValueError(f"screenshot must be one of {sorted(VALID_SCREENSHOT_MODES)}")
        if self.screenshot_format not in VALID_SCREENSHOT_FORMATS:
            raise ValueError(
                f"screenshot_format must be one of {sorted(VALID_SCREENSHOT_FORMATS)}"
            )
        if (
            not isinstance(self.screenshot_max_bytes, int)
            or isinstance(self.screenshot_max_bytes, bool)
            or self.screenshot_max_bytes <= 0
        ):
            raise ValueError("screenshot_max_bytes must be a positive integer")


@dataclass(slots=True)
class BrowserResponse:
    url: str
    status_code: int | None
    html: str
    warnings: list[str]
    confidence: ConfidenceReport
    soup: BeautifulSoup | None = None
    screenshot: bytes | None = None
    screenshot_format: str | None = None
    actions_executed: list[ActionResult] | None = None
    xhr_responses: list[CapturedXHR] | None = None
    headers: dict[str, str] | None = None
    content_type: str | None = None
    raw_content: bytes | None = None
    suggested_filename: str | None = None
    solver_info: SolverAttemptInfo | None = None
    # Landed URL when interactions changed the page URL and nothing restored it.
    interaction_navigation: str | None = None


def is_http_url(value: str | None) -> bool:
    return bool(value and value.startswith(("http://", "https://")))


def doc_status_and_headers(
    tracker: PageNetworkTracker,
    response: Any,
) -> tuple[int | None, dict[str, str] | None]:
    """Resolve the active document HTTP status and headers from *tracker* or *response*."""
    response_status = response.status if response else None
    status = tracker.last_document_status if tracker.last_document_status is not None else response_status
    if status == 407:
        # A proxy-auth handshake answer is not the page: never report it as the document status.
        return None, None
    headers = tracker.last_document_headers
    if headers is None and response_status != 407 and isinstance(getattr(response, "headers", None), dict):
        headers = dict(response.headers)
    return status, headers


def unsupported_content_type_failure(
    content_type: str,
    *,
    status_code: int | None = None,
) -> TransportFailure:
    normalized_ct = parse_content_type(content_type)
    return TransportFailure(
        FetchErrorInfo(
            "unsupported_content_type",
            f"Content type {normalized_ct!r} is an unsupported binary format",
            False,
        ),
        status_code=status_code,
    )


def raise_if_unsupported_binary(
    content_type: str,
    url: str,
    content_disposition: str = "",
    *,
    status_code: int | None = None,
) -> None:
    if is_unsupported_binary_response(content_type, url, content_disposition):
        raise unsupported_content_type_failure(content_type, status_code=status_code)


async def capture_screenshot(
    page: Any,
    options: BrowserFetchOptions,
    warnings: list[str],
) -> tuple[bytes | None, str | None]:
    if options.screenshot == "none":
        return None, None
    try:
        screenshot_bytes = await page.screenshot(
            full_page=(options.screenshot == "full"),
            type=options.screenshot_format,
        )
        if len(screenshot_bytes) > options.screenshot_max_bytes:
            warnings.append("Screenshot exceeded max size; discarded.")
            return None, None
        return screenshot_bytes, options.screenshot_format
    except Exception as exc:
        logger.warning("screenshot capture failed: %s", exc, exc_info=True)
        warnings.append("Screenshot capture failed; continuing without it.")
        return None, None


async def cleanup_download(dl: Any, *, cancel: bool = False) -> None:
    if dl is None:
        return
    if cancel:
        try:
            await dl.cancel()
        except Exception:
            pass
    try:
        await dl.delete()
    except Exception:
        pass


async def read_download_bytes(
    dl: Any,
    *,
    max_content_size: int,
    page_deadline: float,
) -> bytes:
    rem = max(1.0, page_deadline - time.monotonic())
    try:
        failure_reason = await asyncio.wait_for(dl.failure(), timeout=rem)
        if failure_reason:
            await cleanup_download(dl, cancel=True)
            raise TransportFailure(
                FetchErrorInfo(
                    "browser_navigation_error",
                    f"browser download failed: {failure_reason}",
                    True,
                )
            )
        rem = max(0.5, page_deadline - time.monotonic())
        dl_path_str = await asyncio.wait_for(dl.path(), timeout=rem)
    except TimeoutError as exc:
        await cleanup_download(dl, cancel=True)
        raise TransportFailure(
            FetchErrorInfo("browser_timeout", "browser download timed out", True, "TimeoutError")
        ) from exc
    if not dl_path_str:
        await cleanup_download(dl, cancel=True)
        raise TransportFailure(
            FetchErrorInfo("browser_navigation_error", "browser download failed to produce a file", True)
        )
    dl_path = Path(dl_path_str)
    try:
        size = await asyncio.to_thread(lambda: dl_path.stat().st_size)
        if size > max_content_size:
            raise TransportFailure(
                FetchErrorInfo("content_too_large", "response exceeds maximum content size", False)
            )
        return await asyncio.to_thread(dl_path.read_bytes)
    finally:
        await cleanup_download(dl, cancel=False)


async def build_non_html_response(
    page: Any,
    tracker: PageNetworkTracker,
    response: Any,
    downloads: list[Any],
    download_event: asyncio.Event,
    url: str,
    *,
    options: BrowserFetchOptions,
    max_content_size: int,
    timeout: float,
    download_started: bool,
    page_deadline: float,
    warnings: list[str],
    skip_screenshot: bool = False,
) -> BrowserResponse | None:
    """Return a :class:`BrowserResponse` for downloaded or inline non-HTML payloads, else ``None``."""
    doc_status, doc_headers = doc_status_and_headers(tracker, response)
    page_url = page.url if is_http_url(getattr(page, "url", None)) else None
    target_url = (
        tracker.last_document_url
        if is_http_url(tracker.last_document_url)
        else (page_url or url)
    )
    ct_raw = header_value(doc_headers, "content-type")

    if download_started or downloads:
        if download_started and not downloads:
            wait_sec = min(2.0, max(0.1, page_deadline - time.monotonic()))
            try:
                await asyncio.wait_for(download_event.wait(), timeout=wait_sec)
            except TimeoutError:
                pass
        dl = downloads[-1] if downloads else None
        dl_url = getattr(dl, "url", None) if dl is not None else None
        dl_target_url = dl_url if is_http_url(dl_url) else target_url
        if (
            is_http_url(dl_url)
            and is_http_url(tracker.last_document_url)
            and urldefrag(str(dl_url))[0] != urldefrag(str(tracker.last_document_url))[0]
        ):
            # Download originated from a prior HTML page rather than the tracked document URL.
            dl_headers: dict[str, str] | None = None
            dl_status: int | None = None
        else:
            dl_headers = doc_headers
            dl_status = doc_status
        dl_ct = header_value(dl_headers, "content-type")
        dl_cd = header_value(dl_headers, "content-disposition")
        suggested_name = (getattr(dl, "suggested_filename", None) or "").strip() if dl else ""
        effective_cd = dl_cd or (f'attachment; filename="{suggested_name}"' if suggested_name else "")
        if is_unsupported_binary_response(dl_ct, dl_target_url, effective_cd):
            await cleanup_download(dl, cancel=True)
            raise unsupported_content_type_failure(dl_ct, status_code=dl_status)
        declared_len = header_value(dl_headers, "content-length").strip()
        if declared_len.isdigit() and int(declared_len) > max_content_size:
            await cleanup_download(dl, cancel=True)
            raise TransportFailure(
                FetchErrorInfo("content_too_large", "response exceeds maximum content size", False),
                status_code=dl_status,
            )
        if dl_status is not None and dl_status >= 400:
            await cleanup_download(dl, cancel=True)
            return BrowserResponse(
                url=dl_target_url,
                status_code=dl_status,
                html="",
                warnings=warnings,
                confidence=ConfidenceReport(1.0, ()),
                headers=dl_headers,
                content_type=dl_ct or None,
            )
        if dl is None:
            raise TransportFailure(
                FetchErrorInfo(
                    "browser_navigation_error",
                    "browser download started without a capture handle",
                    True,
                ),
                status_code=dl_status,
            )
        raw_content = await read_download_bytes(
            dl,
            max_content_size=max_content_size,
            page_deadline=page_deadline,
        )
        if not skip_screenshot and options.screenshot != "none":
            warnings.append("Screenshot unavailable for downloaded attachment.")
        xhr_responses = await tracker.finalize_xhr()
        return BrowserResponse(
            url=dl_target_url,
            status_code=dl_status or 200,
            html="",
            warnings=warnings,
            confidence=ConfidenceReport(1.0, ()),
            xhr_responses=xhr_responses,
            headers=dl_headers,
            content_type=dl_ct or None,
            raw_content=raw_content,
            suggested_filename=suggested_name or None,
        )

    if doc_status is None or doc_status < 400:
        raise_if_unsupported_binary(
            ct_raw,
            target_url,
            header_value(doc_headers, "content-disposition"),
            status_code=doc_status,
        )
        ct_norm = parse_content_type(ct_raw)
        is_html_ct = ct_norm in ("text/html", "application/xhtml+xml")
        should_probe_body = not is_html_ct
        if is_html_ct:
            try:
                should_probe_body = bool(
                    await page.evaluate(
                        "() => { const t = (document.body?.textContent || '').slice(0, 8); "
                        "return t.startsWith('%PDF-') || t.startsWith('PK\\x03\\x04'); }"
                    )
                )
            except Exception:
                should_probe_body = False
        if should_probe_body:
            doc_resp = tracker.last_document_response or response
            raw_content = None
            if doc_resp is not None and hasattr(doc_resp, "body"):
                try:
                    raw_content = await doc_resp.body()
                except Exception:
                    raw_content = None
            if raw_content is not None and len(raw_content) > max_content_size:
                raise TransportFailure(
                    FetchErrorInfo("content_too_large", "response exceeds maximum content size", False),
                    status_code=doc_status,
                )
            if raw_content is None:
                return None
            kind = detect_document_kind(ct_raw, raw_content, url=target_url)
            if kind == "html" or (kind == "unknown" and not ct_raw):
                return None
            if not skip_screenshot and options.screenshot != "none":
                await wait_for_stability(
                    page,
                    timeout=min(1.5, timeout / 6),
                    stable_rounds=2,
                    network_activity=tracker.activity,
                )
            screenshot_bytes, screenshot_ext = (
                (None, None)
                if skip_screenshot
                else await capture_screenshot(page, options, warnings)
            )
            xhr_responses = await tracker.finalize_xhr()
            return BrowserResponse(
                url=target_url,
                status_code=doc_status,
                html="",
                warnings=warnings,
                confidence=ConfidenceReport(1.0, ()),
                screenshot=screenshot_bytes,
                screenshot_format=screenshot_ext,
                xhr_responses=xhr_responses,
                headers=doc_headers,
                content_type=ct_raw or None,
                raw_content=raw_content,
            )
    return None


async def include_same_site_frames(
    page: Any,
    html: str,
    main_url: str,
    warnings: list[str],
    soup: BeautifulSoup | None = None,
) -> tuple[str, BeautifulSoup | None]:
    """Inline up to three same-site iframe documents when the main frame has weak content.

    *soup* is the parsed form of *html* when the caller has one; both are returned updated.
    """
    if len(page.frames) <= 1:
        return html, soup
    if soup is None:
        soup = await run_parsing(len(html), BeautifulSoup, html, "lxml")
    main_site = registrable_host(main_url)
    matched_iframes: set[int] = set()
    frame_count = 0
    for frame in page.frames[1:]:
        frame_url = frame.url
        depth = 0
        parent = frame.parent_frame
        while parent is not None:
            depth += 1
            parent = parent.parent_frame
        if depth > 2:
            warnings.append("Same-domain iframe depth limit was reached.")
            continue

        is_srcdoc = frame_url in {"about:blank", "about:srcdoc"}
        if not frame_url or (not is_srcdoc and registrable_host(frame_url) != main_site):
            continue
        try:
            await mark_hidden_text(frame)
            content = await frame.content()
            if not content:
                continue
            section = soup.new_tag("section")
            section["data-pagefetch-iframe"] = frame_url
            frame_soup = BeautifulSoup(content, "lxml")
            frame_root = frame_soup.body or frame_soup
            for child in list(frame_root.contents):
                section.append(child.extract())

            target = None
            for iframe in soup.find_all("iframe"):
                if id(iframe) in matched_iframes:
                    continue
                source = iframe.get("src")
                source_matches = source and urldefrag(urljoin(main_url, str(source)))[0] == urldefrag(frame_url)[0]
                if source_matches or (is_srcdoc and iframe.has_attr("srcdoc")):
                    target = iframe
                    matched_iframes.add(id(iframe))
                    break
            if target is not None:
                target.insert_after(section)
            else:
                (soup.body or soup).append(section)
            frame_count += 1
            if frame_count >= 3:
                warnings.append("Same-domain iframe limit was reached.")
                break
        except Exception:
            warnings.append("Same-domain iframe could not be accessed.")
    return await run_parsing(len(html), str, soup), soup
