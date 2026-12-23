"""Content processing pipeline and FetchResult builders for different content kinds."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from ..constants import SAFE_RESPONSE_HEADERS
from ..exceptions import TransportFailure
from ..models import FetchErrorInfo, FetchResult
from ..utils.headers import header_value
from .detector import ConfidenceReport
from .html import process_html
from .non_html import (
    DOCUMENT_PROCESSORS,
    DocumentTooLarge,
    MissingOptionalDependency,
    process_docx,
)
from .sections import pop_section_attrs, render_clean_raw_html, restore_section_attrs
from .structure import INTERNAL_PAGE_ATTRS, extract_structure


# The parser writes a value that holds double quotes in single quotes.
_INTERNAL_ATTR_RE = re.compile(rf'''\s+(?:{"|".join(sorted(INTERNAL_PAGE_ATTRS))})=(?:"[^"]*"|'[^']*')''')

_META_CHARSET_RE = re.compile(
    rb"""<meta\s+[^>]*?(?:charset\s*=\s*['"]?([a-zA-Z0-9_\-]+)|content\s*=\s*['"][^'"]*?charset=\s*['"]?([a-zA-Z0-9_\-]+))""",
    re.IGNORECASE,
)
_XML_ENCODING_RE = re.compile(
    rb"""^\s*<\?xml\b[^>]*?\bencoding\s*=\s*['"]([a-zA-Z0-9_\-]+)['"]""",
    re.IGNORECASE,
)


@dataclass(slots=True, frozen=True)
class DocumentPayload:
    """In-memory document payload and headers ready for extraction."""

    url: str
    status_code: int
    headers: Mapping[str, str]
    content: bytes
    encoding: str | None = None


def decode_response_body(response: DocumentPayload) -> str:
    """Decode raw response bytes into string using declared charset, response encoding, or utf-8."""
    # Sniff HTML <meta charset> or XML <?xml encoding="..."?> from the first 4096 bytes
    sniffed_encoding: str | None = None
    if response.content:
        head = response.content[:4096]
        match = _META_CHARSET_RE.search(head)
        raw_bytes = (match.group(1) or match.group(2)) if match else None
        if raw_bytes is None:
            xml_match = _XML_ENCODING_RE.search(head)
            if xml_match:
                raw_bytes = xml_match.group(1)
        if raw_bytes:
            raw_enc = raw_bytes.decode("ascii", errors="ignore").strip().lower()
            try:
                import codecs

                codecs.lookup(raw_enc)
                sniffed_encoding = raw_enc
            except (LookupError, ValueError):
                sniffed_encoding = None

    candidates: list[str] = []
    if sniffed_encoding:
        candidates.append(sniffed_encoding)
    resp_enc = response.encoding.lower() if response.encoding else None
    # Explicit Content-Type charset has high priority unless it is a generic ISO-8859-1 fallback.
    if resp_enc and resp_enc != "iso-8859-1" and resp_enc not in candidates:
        candidates.append(resp_enc)
    if "utf-8" not in candidates:
        candidates.append("utf-8")
    if resp_enc and resp_enc not in candidates:
        candidates.append(resp_enc)

    for enc in candidates:
        try:
            return response.content.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return response.content.decode("utf-8", errors="replace")


SUPPORTED_DOC_EXTENSIONS: tuple[str, ...] = (
    ".pdf",
    ".docx",
    ".csv",
    ".tsv",
    ".json",
    ".xml",
    ".txt",
    ".md",
    ".html",
    ".htm",
)
_UNSUPPORTED_ARCHIVE_TYPES: frozenset[str] = frozenset(
    {
        "application/zip",
        "application/x-zip-compressed",
        "application/x-rar-compressed",
        "application/x-7z-compressed",
        "application/gzip",
        "application/x-tar",
    }
)
_DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
_EXTENSION_KIND_MAP: dict[str, str] = {
    ".csv": "csv",
    ".tsv": "tsv",
    ".json": "json",
    ".xml": "xml",
    ".txt": "text",
    ".md": "text",
}


def parse_content_type(header: str | None) -> str:
    """Extract normalized MIME type from Content-Type header."""
    return (header or "application/octet-stream").split(";", 1)[0].strip().lower()


def _effective_mime(headers: Mapping[str, str] | None, fallback: str) -> str:
    """Return normalized Content-Type header unless missing or generic octet-stream."""
    ct = parse_content_type(header_value(headers, "Content-Type"))
    return fallback if ct == "application/octet-stream" else ct


def is_explicit_non_html_mime(content_type: str | None) -> bool:
    """Return True when *content_type* explicitly declares a supported non-HTML MIME."""
    if not content_type:
        return False
    ct = parse_content_type(content_type)
    return (
        ct
        in (
            "application/pdf",
            "application/x-pdf",
            _DOCX_MIME,
            "text/csv",
            "application/csv",
            "text/tab-separated-values",
            "text/tsv",
            "application/json",
            "text/json",
            "application/xml",
            "text/xml",
        )
        or ct.startswith("text/plain")
        or ct.endswith("+json")
        or ("+xml" in ct and ct != "application/xhtml+xml")
    )


def _clean_url_path(url: str | None) -> str:
    if not url:
        return ""
    return urlsplit(url).path.lower()


def is_unsupported_binary_response(
    content_type: str,
    url: str,
    content_disposition: str = "",
) -> bool:
    """Return True when HTTP response headers indicate a non-text binary stream to abort early."""
    normalized_ct = parse_content_type(content_type)
    clean_path = _clean_url_path(url)
    cd_lower = (content_disposition or "").lower()
    is_doc_ext = clean_path.endswith(SUPPORTED_DOC_EXTENSIONS) or any(
        ext in cd_lower for ext in SUPPORTED_DOC_EXTENSIONS
    )
    return (
        normalized_ct.startswith(("video/", "audio/"))
        or (normalized_ct.startswith("image/") and normalized_ct != "image/svg+xml")
        or (normalized_ct in _UNSUPPORTED_ARCHIVE_TYPES and not is_doc_ext)
    )


def _is_html_mime(content_type: str) -> bool:
    return content_type in ("text/html", "application/xhtml+xml")


def looks_like_html(content: bytes) -> bool:
    """Heuristic HTML sniff for responses with ambiguous content types."""
    stripped = content.lstrip()
    if not stripped:
        return False
    head = stripped[:512].lower()
    if head.startswith(b"<?xml"):
        return False
    return stripped.startswith(b"<") and any(
        marker in head
        for marker in (
            b"<!doctype html",
            b"<html",
            b"<head",
            b"<body",
            b"<title",
            b"<meta",
            b"<div",
            b"<p",
            b"<a ",
        )
    )


def detect_document_kind(
    content_type: str,
    content: bytes,
    url: str | None = None,
    *,
    filename: str | None = None,
) -> str:
    """Detect high-level document kind from magic bytes, declared MIME, filename, and URL."""
    ct = parse_content_type(content_type)
    clean_path = _clean_url_path(url)
    clean_name = (filename or "").strip().lower()

    # Unambiguous binary signatures always win even over misconfigured text/html headers.
    if content and content.startswith(b"%PDF-"):
        return "pdf"
    is_zip = bool(content and content.startswith(b"PK\x03\x04"))
    if is_zip and (b"word/document.xml" in content[:65536] or b"word/" in content[:65536]):
        return "docx"

    explicit_non_html = is_explicit_non_html_mime(ct)
    # Declared text/html or HTML byte sniff beats misleading URL extensions (.md, .pdf).
    if _is_html_mime(ct) or (not explicit_non_html and looks_like_html(content)):
        return "html"

    has_pdf_ext = clean_path.endswith(".pdf") or clean_name.endswith(".pdf")
    if ct in ("application/pdf", "application/x-pdf") or (has_pdf_ext and not content):
        return "pdf"

    has_docx_ext = clean_path.endswith(".docx") or clean_name.endswith(".docx")
    if ct == _DOCX_MIME or (has_docx_ext and (not content or is_zip)):
        return "docx"

    if ct in ("text/csv", "application/csv"):
        return "csv"
    if ct in ("text/tab-separated-values", "text/tsv"):
        return "tsv"
    if ct in ("application/json", "text/json") or ct.endswith("+json"):
        return "json"
    if ct in ("application/xml", "text/xml") or ("+xml" in ct and ct != "application/xhtml+xml"):
        return "xml"
    if ct.startswith("text/plain"):
        return "text"

    if content and content.lstrip()[:64].lower().startswith((b"<?xml", b"<rss", b"<feed")):
        return "xml"

    for ext, kind in _EXTENSION_KIND_MAP.items():
        if clean_name.endswith(ext) or clean_path.endswith(ext):
            return kind
    if clean_name.endswith((".html", ".htm")):
        return "html"
    return "unknown"


def build_document_result(
    url: str,
    response: DocumentPayload,
    proxy: str,
    doc: Any,
    method: str,
    content_type: str,
    *,
    raw_source: str | None = None,
) -> FetchResult:
    """Wrap a processed non-HTML document into a FetchResult."""
    doc.metadata["headers"] = {
        str(key).lower(): str(value)
        for key, value in response.headers.items()
        if str(key).lower() in SAFE_RESPONSE_HEADERS
    }
    return FetchResult(
        url=url,
        final_url=response.url,
        status_code=response.status_code,
        success=True,
        content_type=content_type,
        encoding=response.encoding,
        title=doc.title,
        markdown=doc.markdown,
        html=raw_source,
        text=doc.text,
        metadata=doc.metadata,
        fetch_method=method,
        proxy_provider=proxy,
        content_confidence=1.0,
        fetched_at=datetime.now(UTC),
        warnings=doc.warnings,
    )


def build_html_result(
    *,
    original_url: str,
    final_url: str,
    status_code: int | None,
    html: str,
    content_type: str,
    encoding: str | None,
    proxy: str,
    method: str,
    cleaning_level: str = "standard",
    hidden_text: str = "mark",
    response_headers: Mapping[str, str] | None = None,
    soup: BeautifulSoup | None = None,
    confidence: ConfidenceReport | None = None,
    include_structure: bool = False,
) -> FetchResult:
    """Transform raw HTML and metadata into a fully structured FetchResult."""
    # Capture clean raw HTML and structural summary BEFORE process_html mutates soup in place.
    if soup is not None:
        saved_section_attrs = pop_section_attrs(soup)
        try:
            structure = extract_structure(soup, final_url) if include_structure else None
            clean_raw_html = str(soup) if saved_section_attrs else html
        finally:
            if saved_section_attrs:
                restore_section_attrs(saved_section_attrs)
    else:
        clean_raw_html = render_clean_raw_html(html, None)
        structure = extract_structure(clean_raw_html, final_url) if include_structure else None
    clean_raw_html = _INTERNAL_ATTR_RE.sub("", clean_raw_html)

    try:
        processed = process_html(
            html,
            final_url,
            response_headers,
            soup=soup,
            confidence=confidence,
            cleaning_level=cleaning_level,
            hidden_text=hidden_text,
        )
    except Exception as exc:
        raise TransportFailure(
            FetchErrorInfo(
                "parse_error",
                "HTML content could not be processed",
                False,
                type(exc).__name__,
            )
        ) from exc

    return FetchResult(
        url=original_url,
        final_url=final_url,
        status_code=status_code,
        success=True,
        content_type=content_type,
        encoding=encoding,
        title=processed.title,
        markdown=processed.markdown,
        html=clean_raw_html,
        text=processed.text,
        metadata=processed.metadata,
        links=processed.links,
        images=processed.images,
        structure=structure,
        fetch_method=method,
        proxy_provider=proxy,
        content_confidence=processed.confidence.score,
        fetched_at=datetime.now(UTC),
        warnings=processed.warnings,
        sections=processed.sections or None,
    )


@dataclass(slots=True, frozen=True)
class _NonHtmlSpec:
    method: str
    fallback_mime: str
    fixed_mime: bool = False
    error_code: str | None = None
    error_message: str | None = None
    include_exc_detail: bool = False
    include_raw_source: bool = False


_NON_HTML_SPECS: dict[str, _NonHtmlSpec] = {
    "pdf": _NonHtmlSpec(
        "pdf",
        "application/pdf",
        fixed_mime=True,
        error_code="pdf_parse_error",
        error_message="PDF could not be parsed",
    ),
    "docx": _NonHtmlSpec(
        "docx",
        _DOCX_MIME,
        fixed_mime=True,
        error_code="docx_parse_error",
        error_message="DOCX could not be parsed",
        include_exc_detail=True,
    ),
    "csv": _NonHtmlSpec(
        "csv",
        "text/csv",
        error_code="csv_parse_error",
        error_message="CSV could not be parsed",
        include_exc_detail=True,
    ),
    "tsv": _NonHtmlSpec(
        "csv",
        "text/tab-separated-values",
        error_code="csv_parse_error",
        error_message="CSV could not be parsed",
        include_exc_detail=True,
    ),
    "json": _NonHtmlSpec("json", "application/json"),
    "xml": _NonHtmlSpec(
        "xml",
        "application/xml",
        error_code="xml_parse_error",
        error_message="XML could not be parsed",
        include_raw_source=True,
    ),
    "text": _NonHtmlSpec("text", "text/plain"),
}


def build_non_html_result(
    kind: str,
    url: str,
    response: DocumentPayload,
    proxy: str,
    *,
    max_content_size: int,
) -> FetchResult | None:
    """Dispatch a classified non-HTML document response to its FetchResult builder."""
    spec = _NON_HTML_SPECS.get(kind)
    processor = DOCUMENT_PROCESSORS.get(kind)
    if spec is None or processor is None:
        return None
    try:
        doc = (
            process_docx(response.content, max_content_size)
            if kind == "docx"
            else processor(response.content, response.encoding)
        )
    except DocumentTooLarge as exc:
        raise TransportFailure(
            FetchErrorInfo("content_too_large", str(exc), False, type(exc).__name__)
        ) from exc
    except MissingOptionalDependency as exc:
        raise TransportFailure(
            FetchErrorInfo("missing_dependency", str(exc), False, type(exc).__name__)
        ) from exc
    except Exception as exc:
        if spec.error_code is None:
            raise
        message = (
            f"{spec.error_message}: {exc}"
            if spec.include_exc_detail
            else (spec.error_message or str(exc))
        )
        raise TransportFailure(
            FetchErrorInfo(spec.error_code, message, False, type(exc).__name__)
        ) from exc

    content_type = (
        spec.fallback_mime
        if spec.fixed_mime
        else _effective_mime(response.headers, spec.fallback_mime)
    )
    raw_source = decode_response_body(response) if spec.include_raw_source else None
    return build_document_result(
        url,
        response,
        proxy,
        doc,
        spec.method,
        content_type,
        raw_source=raw_source,
    )


