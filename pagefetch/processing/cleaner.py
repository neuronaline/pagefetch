"""Conservative DOM cleaning.

This module strips strongly identified non-content from HTML documents:
tracking pixels, cookie banners, share widgets, navigation, sidebars, and
site chrome. The rules are intentionally narrow — a tag is removed only
when there is unambiguous evidence that it is not part of the page's
editorial content. False positives (deleting real content) are far more
costly than false negatives (leaving some noise behind), so every
classifier errs on the side of caution.

Cleaning levels
---------------

- ``minimal``  — only universally safe removals (1x1 tracking pixels,
  already-redundant ``<noscript>`` fallbacks, and non-substantive
  ``hidden`` / ``display:none`` blocks).
- ``standard`` — additionally strips cookie/consent banners, advertising
  slots, short ``aria-hidden`` chrome, navigation, sidebars, and site
  headers/footers outside main content.
- ``maximum``  — strips all standard non-content chrome plus explicit
  comment, sharing, and related/recommended content blocks.

All levels are conservative: when in doubt, the tag is kept.
"""

from __future__ import annotations

import copy as _copy
import re
import secrets
from collections.abc import Callable
from typing import Literal

from bs4 import BeautifulSoup, NavigableString, Tag
from bs4.element import TemplateString

from ..constants import VALID_CLEANING_LEVELS
from .sections import HIDDEN_STYLE_RE as _HIDDEN_STYLE_RE, promote_static_panels, unhide_tag

_NOISE_RE = re.compile(
    r"(?:^|[-_\s])(cookie[-_\s]?(?:banner|consent|notice|law|bar|modal|popup|dialog|overlay|wrap(?:per)?|container)|"
    r"consent[-_\s]?(?:banner|modal|popup|overlay|root|wrapper|bar|dialog)|"
    r"advert(?:isement)?|ad-slot|ad-container|ad-wrapper|ad-banner|"
    r"tracking-pixel|modal-overlay|onetrust(?:-consent-sdk)?|cybotcookiebot|"
    r"cookiebot|didomi(?:-host)?|klaro|sp_message|qc-cmp\d?|usercentrics|"
    r"trustarc|fc-consent-root|cookie-law-info|gdpr[-_\s]?(?:banner|modal|consent|overlay|popup)|"
    r"ccpa-banner)(?:$|[-_\s])",
    re.IGNORECASE,
)
_AD_RE = re.compile(
    r"(?:^|[-_\s])(advert(?:isement)?|ad-slot|ad-container|ad-wrapper|ad-banner|tracking-pixel)(?:$|[-_\s])",
    re.IGNORECASE,
)
_MAX_BLOCK_RE = re.compile(
    r"(?:^|[-_\s])(comments?|comment-section|disqus|share|sharing|social-share|"
    r"related|related-content|related-posts|recommend(?:ed|ation)?s?|"
    r"recommended-content)(?:$|[-_\s])",
    re.IGNORECASE,
)
_CONTENT_CONTAINER_RE = re.compile(
    r"(?:^|[-_\s])(entry[-_]content|post[-_]content|article[-_]body|story[-_]content|"
    r"article[-_]content|main[-_]content|post[-_]body|article[-_]text|news[-_]content|"
    r"story[-_]body|page[-_]content|content[-_]area|content|prose|markdown-body|"
    r"documentation|article)(?:$|[-_\s])",
    re.IGNORECASE,
)
_SIDEBAR_RE = re.compile(
    r"(?:^|[-_\s])(sidebar|secondary|widget-area)(?:$|[-_\s])",
    re.IGNORECASE,
)
# Tightened pattern: only match explicit site/page chrome class names, not
# the bare words ``header``/``footer`` or ``page-header`` (which commonly wraps
# the primary ``<h1>`` article/page title in Bootstrap, Docusaurus, and blogs).
_SITE_CHROME_RE = re.compile(
    r"(?:^|[-_\s])(site-header|site-footer|page-footer|masthead)(?:$|[-_\s])",
    re.IGNORECASE,
)
_DISCLOSURE_PANEL_RE = re.compile(
    r"(?:^|[-_\s])(tab[-_]?pane|tab[-_]?panel|tab[-_]?content|ant-tabs-tabpane|"
    r"accordion[-_]?(?:collapse|body|content|panel)|collapse[-_]?(?:body|content|panel)|"
    r"read[-_]?more[-_]?(?:content|text|body)|show[-_]?more[-_]?(?:content|text|body)|"
    r"more[-_]?text|expanded[-_]?content|spoiler[-_]?(?:content|body))(?:$|[-_\s])",
    re.IGNORECASE,
)
_NON_CONTENT_ROLES = frozenset(
    {
        "dialog",
        "alertdialog",
        "menu",
        "menubar",
        "navigation",
        "banner",
        "contentinfo",
        "tooltip",
        "status",
        "alert",
        "combobox",
        "listbox",
    }
)
EXPLICIT_JS_PHRASES: tuple[str, ...] = (
    "enable javascript",
    "javascript is required",
    "you need to enable javascript",
    "please turn on javascript",
)
JS_NOTICE_PHRASES: tuple[str, ...] = (
    *EXPLICIT_JS_PHRASES,
    "requires javascript",
    "javascript is disabled",
    "javascript to run",
    "turn on javascript",
    "support javascript",
)
_CONTENT_SLOTS = frozenset({"contents", "content", "main", "body", "article"})
_EDITORIAL_TAGS = ("p", "article", "section", "h1", "h2", "h3", "h4", "h5", "h6", "table", "ul", "ol")


_HIDDEN_PHRASES = ("[hidden:", "]", "[Hidden on the page]", "[End of hidden text]")
# The same phrases written by the page itself, which could end a hidden block early.
_FORGED_PHRASE_RE = re.compile(
    r"\\?\[(?=(?:[^\w\[\]]|_)*(?:hidden\s*:|hidden[\W_]+on[\W_]+the[\W_]+page|end[\W_]+of[\W_]+hidden[\W_]+text))",
    re.IGNORECASE,
)
_INLINE_MARK_TAGS = frozenset(
    "a abbr b bdi bdo button cite code del dfn em font i ins kbd label mark q s samp small span strong "
    "sub sup time u var".split()
)
# Blocks that cannot hold a paragraph of their own, or are one: the marks join their text.
_TEXT_FRAMED_TAGS = frozenset(
    "p li tr td th tbody thead tfoot dt dd caption figcaption summary h1 h2 h3 h4 h5 h6".split()
)


def apply_hidden_text(soup: BeautifulSoup, mode: str) -> Callable[[str], str]:
    """Frame (``mark``) or remove (``drop``) the blocks the page script reported as hidden.

    The frames are random tokens until the returned function finishes the rendered output: only there
    can a phrase the page split across tags be told from a real one.
    """
    key = secrets.token_hex(8)
    tokens = [f"pf{key}n{index}" for index in range(len(_HIDDEN_PHRASES))]
    inline_start, inline_end, block_start, block_end = tokens

    for tag in soup.find_all(attrs={"data-pf-hidden": True}):
        if tag.decomposed:
            continue
        del tag["data-pf-hidden"]
        if not tag.get_text(strip=True):
            continue
        if mode == "drop":
            tag.decompose()
        elif tag.name == "a":
            tag.insert_before(f"{inline_start} ")
            tag.insert_after(inline_end)
        elif tag.name in _INLINE_MARK_TAGS:
            _frame_text(tag, f"{inline_start} ", inline_end)
        elif tag.name in _TEXT_FRAMED_TAGS:
            _frame_text(tag, f"{block_start} ", f" {block_end}")
        else:
            _frame_block(soup, tag, block_start, block_end)

    def finish(rendered: str) -> str:
        rendered = _FORGED_PHRASE_RE.sub("(", rendered)
        for token, phrase in zip(tokens, _HIDDEN_PHRASES, strict=True):
            rendered = rendered.replace(token, phrase)
        return rendered

    return finish


def _frame_text(tag: Tag, start: str, end: str) -> None:
    """Put *start* and *end* onto the first and last text inside *tag*."""
    strings = [s for s in tag.find_all(string=True) if type(s) is NavigableString and s.strip()]
    if not strings:
        return
    if len(strings) == 1:
        strings[0].replace_with(f"{start}{strings[0].strip()}{end}")
        return
    strings[0].replace_with(f"{start}{strings[0].lstrip()}")
    strings[-1].replace_with(f"{strings[-1].rstrip()}{end}")


def _frame_block(soup: BeautifulSoup, tag: Tag, start: str, end: str) -> None:
    """Put *start* and *end* around *tag* as paragraphs of their own."""
    before, after = soup.new_tag("p"), soup.new_tag("p")
    before.string, after.string = start, end
    if tag.name in {"table", "ul", "ol", "dl", "pre"}:
        tag.insert_before(before)
        tag.insert_after(after)
    else:
        tag.insert(0, before)
        tag.append(after)


def is_hidden_tag(tag: Tag) -> bool:
    """Return True when *tag* carries HTML ``hidden`` or inline CSS hide declarations."""
    style = str(tag.get("style", "")).lower()
    return tag.has_attr("hidden") or bool(_HIDDEN_STYLE_RE.search(style))


def is_short_aria_hidden_chrome(tag: Tag) -> bool:
    """Return True for short ``aria-hidden="true"`` chrome (excluding modal-masked app roots)."""
    return (
        str(tag.get("aria-hidden", "")).lower() == "true"
        and tag.name not in {"html", "body", "main", "article"}
        and str(tag.get("role", "")).lower() != "main"
        and not _has_main_region(tag)
        and len(tag.get_text(" ", strip=True)) < 200
    )


def is_js_notice_text(text: str) -> bool:
    """Return True when *text* is a short JavaScript-required notice rather than article content."""
    if len(text) >= 350:
        return False
    lowered = text.lower()
    return any(phrase in lowered for phrase in JS_NOTICE_PHRASES)


def is_substantive_template(tpl: Tag) -> bool:
    """Return True when a ``<template>`` tag holds server-rendered editorial content.

    Distinguishes SSR content projection (e.g. Wiki.js ``<template slot="contents">``,
    Declarative Shadow DOM ``<template shadowrootmode="open">``, or large SSR content
    payloads) from inert UI modals, cookie banners, and client-side repeater templates.
    """
    if not tpl.parent:
        return False
    if any(getattr(p, "name", None) in {"head", "script", "style", "template"} for p in tpl.parents):
        return False

    ident_parts = [str(tpl.get("id", "")), " ".join(_class_list(tpl))]
    first_el = tpl.find(True)
    if isinstance(first_el, Tag):
        role = str(first_el.get("role", "")).lower()
        if role in {"dialog", "alertdialog"} or str(first_el.get("aria-modal", "")).lower() == "true":
            return False
        ident_parts.extend([str(first_el.get("id", "")), " ".join(_class_list(first_el))])
    if _NOISE_RE.search(" ".join(ident_parts)) is not None:
        return False

    tpl_text = tpl.get_text(" ", strip=True)
    if len(tpl_text) < 150 or is_js_notice_text(tpl_text):
        return False
    if "{{" in tpl_text and "}}" in tpl_text:
        return False

    slot = str(tpl.get("slot", "")).lower()
    is_content_projection = (
        slot in _CONTENT_SLOTS
        or tpl.has_attr("shadowrootmode")
        or tpl.has_attr("shadowroot")
    )
    if is_content_projection:
        return slot in _CONTENT_SLOTS or tpl.find(_EDITORIAL_TAGS) is not None
    return len(tpl_text) >= 400 and len(tpl.find_all(_EDITORIAL_TAGS, limit=2)) >= 2


def _parse_raw_fallback_children(tag: Tag) -> None:
    """Parse raw HTML string inside a fallback tag when the treebuilder left it unparsed."""
    if not tag.find(True) and "<" in str(tag.string or ""):
        frag = BeautifulSoup(str(tag.string), "lxml")
        if frag.find(True) is not None:
            tag.clear()
            frag_root = frag.body or frag
            for child in list(frag_root.contents):
                tag.append(child.extract())


def unwrap_fallbacks(soup: BeautifulSoup) -> None:
    """Promote substantive ``<noscript>`` and ``<template>`` fallbacks in-place.

    Also converts ``TemplateString`` nodes inside unwrapped ``<template>`` tags
    to standard ``NavigableString`` instances so downstream ``get_text()`` calls
    on ``soup``, ``<code>``, ``<pre>``, and ``<a>`` include the unwrapped text.
    """
    noscripts = soup.find_all("noscript")
    templates = soup.find_all("template")
    if not noscripts and not templates:
        return

    rendered_strings: list[str] = [
        stripped
        for node in soup.strings
        if (stripped := str(node).strip())
        and not any(
            getattr(parent, "name", None) in {"noscript", "script", "style", "template"}
            for parent in getattr(node, "parents", ())
        )
    ]
    visible_text = " ".join(rendered_strings)

    for tag in list(noscripts):
        if not tag.parent:
            continue
        _parse_raw_fallback_children(tag)
        fallback = tag.get_text(" ", strip=True)
        has_tracking_iframe = bool(
            tag.find("iframe", src=re.compile(r"googletagmanager|analytics|facebook|doubleclick", re.I))
        )
        if is_js_notice_text(fallback) or has_tracking_iframe or (fallback and len(fallback) >= 20 and fallback in visible_text):
            tag.decompose()
        elif len(visible_text) < 250 and len(fallback) >= 80:
            tag.unwrap()

    if len(visible_text) < 250:
        for tpl in list(templates):
            if not tpl.parent:
                continue
            _parse_raw_fallback_children(tpl)
            if is_substantive_template(tpl):
                for node in tpl.find_all(string=lambda s: type(s) is TemplateString):
                    if not any(getattr(p, "name", None) == "template" and p is not tpl for p in node.parents):
                        node.__class__ = NavigableString
                tpl.unwrap()


_UTILITY_CLASS_PREFIXES = ("no-", "without-", "has-", "with-")


def _class_list(tag: Tag) -> list[str]:
    """Return ``class`` as a list regardless of parser quirks.

    BeautifulSoup normally yields ``class`` as a list, but a few parsers
    (lxml-xml, html5lib in some modes) surface it as a plain string.
    ``" ".join("my-class")`` would then split into individual characters
    and silently corrupt the noise-regex matches downstream.
    ``get_attribute_list`` is the parser-agnostic accessor that always
    returns a list — ``or []`` covers the missing-attribute case.

    Utility-class tokens (Tailwind variants such as ``site-header:min-h-…``,
    arbitrary values such as ``pl-[…]``, and layout flags such as ``no-sidebar``)
    describe styling or layout state, not the component named by the token,
    so they are dropped to keep the boilerplate regexes from matching them.
    """
    return [
        token
        for item in (tag.get_attribute_list("class") or [])
        if item
        and (token := str(item))
        and not any(ch in token for ch in ":[(")
        and not token.lower().startswith(_UTILITY_CLASS_PREFIXES)
    ]


def is_substantive_hidden_content(tag: Tag) -> bool:
    """Return True when a CSS-hidden ``tag`` holds legitimate tab/disclosure content."""
    if not isinstance(tag, Tag) or tag.attrs is None or not tag.parent:
        return False
    if tag.name in {
        "html", "body", "head", "script", "style", "noscript", "template",
        "svg", "iframe", "input", "select", "textarea", "meta", "link", "img",
    }:
        return False

    role = str(tag.get("role", "")).lower()
    if role in _NON_CONTENT_ROLES or str(tag.get("aria-modal", "")).lower() == "true":
        return False

    classes = " ".join(_class_list(tag))
    identity = f"{tag.get('id', '')} {classes}"
    if (
        _NOISE_RE.search(identity) is not None
        or _SITE_CHROME_RE.search(identity) is not None
        or _SIDEBAR_RE.search(identity) is not None
    ):
        return False

    in_content = _inside_content(tag)
    for parent in tag.parents:
        if not isinstance(parent, Tag) or parent.attrs is None:
            continue
        p_role = str(parent.get("role", "")).lower()
        if p_role in _NON_CONTENT_ROLES or str(parent.get("aria-modal", "")).lower() == "true":
            return False
        if parent.name in {"nav", "footer"} and not in_content:
            return False
        p_ident = f"{parent.get('id', '')} {' '.join(_class_list(parent))}"
        if _NOISE_RE.search(p_ident) is not None:
            return False

    text = tag.get_text(" ", strip=True)
    if len(text) < 20 or is_js_notice_text(text) or ("{{" in text and "}}" in text):
        return False

    is_explicit_panel = (
        role == "tabpanel"
        or getattr(tag.parent, "name", None) == "details"
        or tag.has_attr("data-tab-panel")
        or tag.has_attr("data-tab-content")
        or _DISCLOSURE_PANEL_RE.search(identity) is not None
    )
    if is_explicit_panel:
        return True

    return (
        in_content
        and len(text) >= 120
        and tag.find(["p", "table", "dl", "pre", "blockquote"]) is not None
    )


def clean_html(
    html: str | BeautifulSoup,
    cleaning_level: Literal["minimal", "standard", "maximum"] = "standard",
    *,
    copy: bool = False,
    fallbacks_unwrapped: bool = False,
) -> BeautifulSoup:
    """Remove only strongly identified non-content from an HTML document.

    ``minimal`` drops only non-substantive hidden elements, 1x1 tracking pixels, and
    redundant ``<noscript>`` fallbacks.
    ``standard`` (default) additionally strips ads, consent banners, short ``aria-hidden``
    chrome, navigation, sidebars, and site headers/footers outside main content.
    ``maximum`` additionally strips blocks explicitly marked as comments, sharing, or
    related/recommended content.

    :param html: Input HTML string or parsed BeautifulSoup tree.
    :param cleaning_level: Aggressiveness of noise reduction.
    :param copy: When False (default) and *html* is a :class:`BeautifulSoup`, cleaning operates
        in-place directly on the tree to avoid deep copying overhead. Pass ``copy=True`` when the
        caller requires an independent copy and wishes to preserve the original tree unmodified.
    :param fallbacks_unwrapped: Set True when the caller already invoked :func:`unwrap_fallbacks`
        on *html* to avoid a redundant pass.
    """
    if cleaning_level not in VALID_CLEANING_LEVELS:
        raise ValueError(f"cleaning_level must be one of {sorted(VALID_CLEANING_LEVELS)}")
    if not isinstance(html, str | BeautifulSoup):
        raise TypeError(
            f"clean_html expects str or BeautifulSoup, got {type(html).__name__}"
        )
    soup = (
        _copy.deepcopy(html)
        if (copy and isinstance(html, BeautifulSoup))
        else (html if isinstance(html, BeautifulSoup) else BeautifulSoup(html, "lxml"))
    )

    if not fallbacks_unwrapped or isinstance(html, str):
        unwrap_fallbacks(soup)
    promote_static_panels(soup, is_substantive_hidden=is_substantive_hidden_content)

    is_standard_or_max = cleaning_level in ("standard", "maximum")
    is_maximum = cleaning_level == "maximum"

    for tag in list(soup.find_all(True)):
        if not isinstance(tag, Tag) or tag.parent is None or tag.attrs is None:
            continue
        tiny_image = tag.name == "img" and str(tag.get("width")) == "1" and str(tag.get("height")) == "1"
        if tiny_image:
            tag.decompose()
            continue
        if is_hidden_tag(tag):
            if is_substantive_hidden_content(tag):
                unhide_tag(tag)
            else:
                tag.decompose()
                continue
        if not is_standard_or_max or tag.name in {"html", "body", "h1", "h2", "h3", "h4", "h5", "h6"}:
            continue

        classes = " ".join(_class_list(tag))
        identity = f"{tag.get('id', '')} {classes}"

        if _NOISE_RE.search(identity) is not None:
            is_ad = _AD_RE.search(identity) is not None
            is_safe_container = (
                tag.name in {"main", "article"}
                or str(tag.get("role", "")).lower() == "main"
                or _CONTENT_CONTAINER_RE.search(identity) is not None
                or _has_main_region(tag)
                or (not is_ad and _inside_content(tag))
            )
            if not is_safe_container:
                tag.decompose()
                continue
        elif is_short_aria_hidden_chrome(tag):
            tag.decompose()
            continue

        if _should_remove_boilerplate_tag(tag, identity, is_maximum=is_maximum):
            tag.decompose()

    return soup


def _inside_content(tag: Tag) -> bool:
    """Return whether a tag is inside an article's main content region."""
    for parent in tag.parents:
        if not isinstance(parent, Tag):
            continue
        if parent.name in {"main", "article"}:
            return True
        if str(parent.get("role", "")).lower() == "main":
            return True
        parent_id = str(parent.get("id", ""))
        parent_classes = " ".join(_class_list(parent))
        parent_ident = f"{parent_id} {parent_classes}"
        if _CONTENT_CONTAINER_RE.search(parent_ident) is not None:
            return True
    return False


def _has_main_region(tag: Tag) -> bool:
    """Return whether *tag* wraps a main/article region (so it is a page wrapper, not chrome)."""
    return (
        tag.find(["main", "article"]) is not None
        or tag.find(attrs={"role": "main"}) is not None
    )


def _should_remove_boilerplate_tag(tag: Tag, identity: str, *, is_maximum: bool = False) -> bool:
    """Return True if *tag* is unambiguous navigation, sidebar, chrome, or auxiliary boilerplate."""
    if tag.name in {"main", "article"}:
        return False
    role = str(tag.get("role", "")).lower()
    if role == "main":
        return False
    if role in {"navigation", "menubar"}:
        return not _has_main_region(tag)

    nav_cand = tag.name == "nav"
    sidebar_cand = (
        tag.name == "aside"
        or role == "complementary"
        or _SIDEBAR_RE.search(identity) is not None
    )
    chrome_cand = role in {"banner", "contentinfo"} or _SITE_CHROME_RE.search(identity) is not None
    header_footer_cand = tag.name in {"header", "footer"}
    aux_cand = is_maximum and _MAX_BLOCK_RE.search(identity) is not None
    if not (nav_cand or sidebar_cand or chrome_cand or header_footer_cand or aux_cand):
        return False

    in_content: bool | None = None
    has_primary_heading: bool | None = None
    has_main: bool | None = None

    def _get_in_content() -> bool:
        nonlocal in_content
        if in_content is None:
            in_content = _inside_content(tag)
        return in_content

    def _get_has_primary_heading() -> bool:
        nonlocal has_primary_heading
        if has_primary_heading is None:
            has_primary_heading = tag.find(["h1", "h2"]) is not None
        return has_primary_heading

    def _get_has_main() -> bool:
        nonlocal has_main
        if has_main is None:
            has_main = _has_main_region(tag)
        return has_main

    if nav_cand and not _get_in_content() and not _get_has_main():
        return True
    # A wrapper that holds the page's main region or its h1 is a layout container,
    # never a sidebar. Checked lazily, only for candidates that already matched.
    if sidebar_cand and not _get_in_content() and not _get_has_main() and tag.find("h1") is None:
        return True
    if chrome_cand and not _get_in_content() and not _get_has_primary_heading() and not _get_has_main():
        return True
    if header_footer_cand and not _get_in_content() and not _get_has_primary_heading() and not _get_has_main():
        return True
    if aux_cand:
        is_safe_article = (
            tag.name in {"html", "body"}
            or _CONTENT_CONTAINER_RE.search(identity) is not None
            or _get_has_main()
            or _get_has_primary_heading()
        )
        return not is_safe_article
    return False
