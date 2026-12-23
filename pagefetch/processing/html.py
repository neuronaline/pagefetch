"""HTML processing orchestration."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from bs4 import BeautifulSoup, Comment, Doctype

from ..models import ExpandedSection, ImageInfo, LinkInfo
from .cleaner import (
    apply_hidden_text,
    clean_html,
    is_hidden_tag,
    is_substantive_hidden_content,
    unwrap_fallbacks,
)
from .detector import ConfidenceReport, analyze_html
from .images import extract_images
from .links import extract_links
from .markdown import html_to_markdown
from .metadata import extract_metadata
from .sections import extract_sections


@dataclass(slots=True)
class ProcessedHTML:
    title: str | None
    markdown: str
    text: str
    metadata: dict[str, Any]
    links: list[LinkInfo]
    images: list[ImageInfo]
    confidence: ConfidenceReport
    warnings: list[str]
    sections: list[ExpandedSection]


def _primary_region_len(soup: BeautifulSoup) -> int:
    """Return visible text length of the page's primary content region (0 when absent)."""
    node = soup.find("main") or soup.find(attrs={"role": "main"}) or soup.find("article")
    if node is None:
        return 0
    ignored_ids: set[int] = set()
    for desc in node.find_all(True):
        if desc.name in {"script", "style", "noscript", "template"} or (
            is_hidden_tag(desc) and not is_substantive_hidden_content(desc)
        ):
            ignored_ids.add(id(desc))
    parts: list[str] = []
    for string in node.find_all(string=True):
        if isinstance(string, (Comment, Doctype)):
            continue
        parent = string.parent
        skip = False
        while parent is not None and parent is not node:
            if id(parent) in ignored_ids:
                skip = True
                break
            parent = parent.parent
        if not skip and (stripped := str(string).strip()):
            parts.append(stripped)
    return len(" ".join(parts))


def _plain_text(soup: BeautifulSoup) -> str:
    root = soup.body if soup.body is not None else soup
    return "\n".join(line.strip() for line in root.get_text("\n").splitlines() if line.strip())


def process_html(
    html: str,
    base_url: str,
    response_headers: Mapping[str, str] | None = None,
    soup: BeautifulSoup | None = None,
    confidence: ConfidenceReport | None = None,
    cleaning_level: Literal["minimal", "standard", "maximum"] = "standard",
    hidden_text: Literal["mark", "drop"] = "mark",
) -> ProcessedHTML:
    """Extract a high-fidelity structured representation from HTML.

    *soup* and *confidence* avoid redundant parse/analysis when the caller
    already has a BeautifulSoup tree or ConfidenceReport from an earlier step.
    *cleaning_level* selects how aggressively non-content DOM is removed before
    extraction: ``minimal`` only removes non-substantive hidden elements, 1x1
    tracking pixels, and redundant fallbacks; ``standard`` (default) additionally
    strips ads, consent banners, short ``aria-hidden`` chrome, navigation,
    sidebars, and site chrome; ``maximum`` also strips explicit comment,
    sharing, and related/recommended blocks. *hidden_text* marks or drops the blocks the
    browser reported as hidden from visitors.
    """
    raw_soup = soup or BeautifulSoup(html, "lxml")
    title, metadata, warnings = extract_metadata(raw_soup, base_url, response_headers)
    if confidence is None:
        confidence = analyze_html(html, soup=raw_soup)
    unwrap_fallbacks(raw_soup)
    links = extract_links(raw_soup, base_url)
    images = extract_images(raw_soup, base_url)
    source_main_len = _primary_region_len(raw_soup)
    cleaned = clean_html(raw_soup, cleaning_level, copy=False, fallbacks_unwrapped=True)
    text = _plain_text(cleaned)
    # Guard against boilerplate false positives deleting <main> or its wrapper.
    # Under "maximum", intentional removal of comments/related sections inside <main>
    # is expected, so only treat the primary region as lost when nearly wiped out.
    cleaned_main_len = _primary_region_len(cleaned)
    main_lost = source_main_len >= 300 and (
        cleaned_main_len < 50
        if cleaning_level == "maximum"
        else cleaned_main_len < source_main_len / 2
    )
    empty_after_clean = len(text) < 50 and confidence.score >= 0.40
    if cleaning_level != "minimal" and (empty_after_clean or main_lost):
        fallback_soup = clean_html(BeautifulSoup(html, "lxml"), "minimal", copy=False)
        fallback_text = _plain_text(fallback_soup)
        fallback_recovers_main = (
            main_lost
            and _primary_region_len(fallback_soup) >= max(source_main_len * 0.5, cleaned_main_len * 1.5)
            and len(fallback_text) >= 100
        )
        fallback_recovers_empty = empty_after_clean and len(fallback_text) >= max(100, len(text) * 3)
        if fallback_recovers_main or fallback_recovers_empty:
            cleaned = fallback_soup
            if fallback_recovers_main:
                warnings.append(
                    f"{cleaning_level.capitalize()} cleaning removed most of the main content; "
                    "used minimal cleaning instead."
                )
    # After the cleaning decision, so hidden text never looks like lost or recovered content.
    finish = apply_hidden_text(cleaned, hidden_text)
    sections = [
        ExpandedSection(
            title=finish(section.title),
            kind=section.kind,
            markdown=finish(section.markdown),
            text=finish(section.text),
            html=section.html and finish(section.html),
        )
        for section in extract_sections(cleaned, base_url)
    ]
    markdown = finish(html_to_markdown(cleaned, base_url))
    text = finish(_plain_text(cleaned))
    if not text.strip() and not markdown.strip() and confidence.score >= 0.20:
        reasons = tuple(dict.fromkeys((*confidence.reasons, "empty body after cleaning")))
        confidence = ConfidenceReport(
            score=min(confidence.score, 0.10),
            reasons=reasons,
            challenge=confidence.challenge,
            javascript_shell=True,
        )
    return ProcessedHTML(title, markdown, text, metadata, links, images, confidence, warnings, sections)
