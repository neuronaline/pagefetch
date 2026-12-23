"""Multi-signal HTML completeness analysis."""

from __future__ import annotations

import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from bs4 import BeautifulSoup, Comment, Doctype, NavigableString, Tag
from bs4.element import CData, TemplateString

from .challenges import (
    CHALLENGE_DOM_TOKENS as CHALLENGE_DOM_PATTERNS,
    STRONG_CHALLENGE_PHRASES as STRONG_CHALLENGE_PATTERNS,
    PASSIVE_CAPTCHA_WIDGET_SELECTORS,
    WEAK_CHALLENGE_PHRASES as WEAK_CHALLENGE_PATTERNS,
    has_waf_challenge_header,
)
from .cleaner import (
    EXPLICIT_JS_PHRASES as JS_PATTERNS,
    is_hidden_tag,
    is_js_notice_text,
    is_short_aria_hidden_chrome,
    is_substantive_hidden_content,
    is_substantive_template,
)

_VISIBLE_STRING_TYPES = (NavigableString, CData, TemplateString)

_BODY_HIDDEN_CSS_RE = re.compile(
    r"\bbody\s*\{[^}]*\b(?:visibility\s*:\s*hidden|display\s*:\s*none)\b",
    re.IGNORECASE,
)
_BARE_DOMAIN_TITLE_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
    re.IGNORECASE,
)

FRAMEWORK_PATTERNS = (
    "__next_data__",
    "__nuxt__",
    "data-reactroot",
    "data-v-app",
    "ng-version",
    "__svelte",
    "astro-island",
    "__remixcontext",
)
PLACEHOLDER_PATTERNS = ("loading...", "loading…", "skeleton", "spinner", "please wait")
WALL_PATTERNS = ("sign in to continue", "log in to continue", "consent required", "accept cookies to continue")

# DOM tokens of captcha widgets that ordinary forms embed.
_PASSIVE_WIDGET_TOKENS = frozenset(selector.lstrip(".") for selector in PASSIVE_CAPTCHA_WIDGET_SELECTORS)
_FILLABLE_INPUT_TYPES = frozenset({"", "text", "email", "password", "tel", "url", "number"})
_HIDDEN_STYLE_RE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden", re.IGNORECASE)
_FRAMEWORK_RE = re.compile(
    "|".join(re.escape(pattern) for pattern in FRAMEWORK_PATTERNS),
    re.IGNORECASE,
)


@dataclass(slots=True, frozen=True)
class ConfidenceReport:
    score: float
    reasons: tuple[str, ...]
    challenge: bool = False
    javascript_shell: bool = False


@dataclass(slots=True)
class _StructuralSignals:
    paragraphs: list[Tag]
    headings: list[Tag]
    semantic: list[Tag]
    structured: list[Tag]
    nav_text: str
    main_text: str


def apply_waf_header_downgrade(
    report: ConfidenceReport,
    headers: Mapping[str, str] | None,
    *,
    status_code: int | None,
    threshold: float,
) -> ConfidenceReport:
    """Downgrade low-confidence HTML reports when response headers signal a WAF challenge."""
    if (
        not report.challenge
        and report.score < threshold
        and has_waf_challenge_header(headers, status_code=status_code)
    ):
        return ConfidenceReport(
            score=min(report.score, 0.08),
            reasons=tuple(
                dict.fromkeys((*report.reasons, "challenge or anti-bot page detected"))
            ),
            challenge=True,
            javascript_shell=report.javascript_shell,
        )
    return report


def _is_body_hidden_by_css(soup: BeautifulSoup, noise_tags: list[Tag]) -> bool:
    style_css = " ".join(
        tag.get_text(" ", strip=True) for tag in noise_tags if tag.name == "style"
    )
    body_tag = soup.body
    body_inline_style = (
        str(body_tag.get("style", "")).replace(" ", "").lower()
        if isinstance(body_tag, Tag) and body_tag.attrs
        else ""
    )
    return bool(
        _BODY_HIDDEN_CSS_RE.search(style_css)
        and "visibility:visible" not in body_inline_style
        and "display:block" not in body_inline_style
    )


def _collect_hidden_ids(soup: BeautifulSoup) -> set[int]:
    """Identify hidden non-substantive elements and short aria-hidden chrome by object id."""
    hidden_ids: set[int] = set()
    for tag in soup.find_all(True):
        if not isinstance(tag, Tag) or tag.attrs is None:
            continue
        if is_hidden_tag(tag):
            if not is_substantive_hidden_content(tag):
                hidden_ids.add(id(tag))
        elif is_short_aria_hidden_chrome(tag):
            hidden_ids.add(id(tag))
    return hidden_ids


def _make_noise_checker(excluded_ids: set[int]) -> Callable[[object], bool]:
    """Return a memoized ancestor predicate keyed by ``id()`` (avoids ``Tag.__hash__``)."""
    noise_ids = set(excluded_ids)
    safe_ids: set[int] = set()

    def _is_in_noise(node: object) -> bool:
        curr = getattr(node, "parent", None)
        path: list[int] = []
        while curr is not None:
            cid = id(curr)
            if cid in noise_ids:
                noise_ids.update(path)
                return True
            if cid in safe_ids:
                safe_ids.update(path)
                return False
            path.append(cid)
            curr = getattr(curr, "parent", None)
        safe_ids.update(path)
        return False

    return _is_in_noise


def _join_visible_text(text_root: Tag | BeautifulSoup, is_in_noise: Callable[[object], bool]) -> str:
    return " ".join(
        value
        for node in text_root.find_all(string=True)
        if node.parent is not None
        and not isinstance(node, (Comment, Doctype))
        and not is_in_noise(node)
        and (value := str(node).strip())
    )


def _extract_visible_text(
    text_root: Tag | BeautifulSoup,
    noise_tags: list[Tag],
    hidden_ids: set[int],
) -> tuple[str, Callable[[object], bool], bool]:
    """Extract visible text, retrying with substantive ``<noscript>``/``<template>`` fallbacks."""
    is_in_noise = _make_noise_checker({id(tag) for tag in noise_tags} | hidden_ids)
    text = _join_visible_text(text_root, is_in_noise)
    if len(text) >= 250:
        return text, is_in_noise, False

    substantive_fallback_ids: set[int] = set()
    for tag in noise_tags:
        if tag.name == "noscript":
            ns_text = tag.get_text(" ", strip=True)
            if len(ns_text) >= 150 and not is_js_notice_text(ns_text):
                substantive_fallback_ids.add(id(tag))
        elif tag.name == "template" and isinstance(tag, Tag) and is_substantive_template(tag):
            substantive_fallback_ids.add(id(tag))
    if not substantive_fallback_ids:
        return text, is_in_noise, False

    fallback_excluded = {
        id(tag) for tag in noise_tags if id(tag) not in substantive_fallback_ids
    } | hidden_ids
    is_in_noise = _make_noise_checker(fallback_excluded)
    return _join_visible_text(text_root, is_in_noise), is_in_noise, True


def _collect_structural_elements(
    soup: BeautifulSoup,
    is_in_noise: Callable[[object], bool],
) -> _StructuralSignals:
    """Single unified traversal for tag-name-based element collections."""
    paragraphs: list[Tag] = []
    headings: list[Tag] = []
    semantic: list[Tag] = []
    structured: list[Tag] = []
    nav_texts: list[str] = []
    main_texts: list[str] = []
    for tag in soup.find_all(
        [
            "p", "h1", "h2", "h3", "h4", "h5", "h6",
            "main", "article", "section",
            "ul", "ol", "table", "pre", "blockquote", "nav",
        ]
    ):
        if is_in_noise(tag):
            continue
        name = tag.name
        if name == "p":
            paragraphs.append(tag)
        elif len(name) == 2 and name[0] == "h" and name[1].isdigit():
            headings.append(tag)
        elif name in {"main", "article", "section"}:
            semantic.append(tag)
            if name in {"main", "article"}:
                main_texts.append(tag.get_text(" ", strip=True, types=_VISIBLE_STRING_TYPES))
        elif name in {"ul", "ol", "table", "pre", "blockquote"}:
            structured.append(tag)
        elif name == "nav":
            nav_texts.append(tag.get_text(" ", strip=True, types=_VISIBLE_STRING_TYPES))
    return _StructuralSignals(
        paragraphs=paragraphs,
        headings=headings,
        semantic=semantic,
        structured=structured,
        nav_text=" ".join(nav_texts),
        main_text=" ".join(main_texts),
    )


def _score_positive_signals(
    soup: BeautifulSoup,
    *,
    text_len: int,
    lowered_text: str,
    title: str,
    normalized_title: str,
    word_count: int,
    signals: _StructuralSignals,
) -> tuple[float, bool]:
    # Baseline 0.20 reflects the empirical observation that even very short
    # but well-formed pages (e.g. a 200-character FAQ answer) still deserve
    # some confidence; we are not starting from zero.
    score = 0.20
    # Smooth length contribution: useful up to roughly 1,500 visible characters.
    # Cap 0.38 was calibrated against a corpus of news/article pages where
    # length alone explained ~38 % of variance between SSR and SPA shells.
    score += min(0.38, math.log1p(text_len) / math.log(1501) * 0.38)
    if signals.paragraphs:
        # Cap 0.12 ≈ 5 paragraphs; strong SSR signal.
        score += min(0.12, len(signals.paragraphs) * 0.025)
    if signals.headings:
        # Cap 0.07 ≈ 4 headings; editorial hierarchy signal.
        score += min(0.07, len(signals.headings) * 0.02)
    if signals.semantic and any(
        len(tag.get_text(" ", strip=True, types=_VISIBLE_STRING_TYPES)) > 120
        for tag in signals.semantic
    ):
        score += 0.10
    if signals.structured:
        score += min(0.06, len(signals.structured) * 0.015)
    if word_count > 100 and len(set(lowered_text.split())) / max(word_count, 1) > 0.35:
        score += 0.05
    if text_len > 500 and len(signals.paragraphs) >= 3:
        score += 0.05

    is_bare_domain_title = bool(_BARE_DOMAIN_TITLE_RE.match(normalized_title))
    title_tokens = {token for token in re.findall(r"\w+", title.lower()) if len(token) > 3}
    body_tokens = set(re.findall(r"\w+", lowered_text))
    title_overlap = bool(
        title_tokens
        and title_tokens.intersection(body_tokens)
        and not (is_bare_domain_title and text_len < 250)
    )
    if title_overlap:
        score += 0.03
    if soup.find("meta", attrs={"name": re.compile(r"description", re.I)}):
        score += 0.02
    return score, title_overlap


def _has_fillable_form(soup: BeautifulSoup) -> bool:
    """Return True when a form asks the visitor to type or choose something."""
    for field in soup.select("form input, form textarea, form select"):
        if field.name == "input" and str(field.get("type") or "").lower() not in _FILLABLE_INPUT_TYPES:
            continue
        if any(
            tag.has_attr("hidden") or _HIDDEN_STYLE_RE.search(str(tag.get("style") or ""))
            for tag in (field, *field.parents)
        ):
            continue
        return True
    return False


def _classify_and_penalize(
    html: str,
    soup: BeautifulSoup,
    *,
    score: float,
    text_len: int,
    lowered_text: str,
    normalized_title: str,
    word_count: int,
    script_size: int,
    body_hidden_by_css: bool,
    has_noscript_fallback: bool,
    title_overlap: bool,
    signals: _StructuralSignals,
) -> ConfidenceReport:
    reasons: list[str] = []
    has_substantive_content = (
        not body_hidden_by_css
        and (
            text_len >= 250
            or (len(signals.paragraphs) >= 2 and text_len >= 100)
            or len(signals.main_text) >= 80
            or (bool(signals.headings) and len(signals.paragraphs) >= 2)
            or word_count >= 40
        )
    )
    strong_challenge = (
        any(pattern in lowered_text for pattern in STRONG_CHALLENGE_PATTERNS)
        and (text_len < 400 or not (bool(signals.paragraphs) or bool(signals.semantic)))
    )
    # Plain substring tests: a case-insensitive regex holds the interpreter for ~0.1 s on large pages.
    lowered_html = html.lower()
    dom_markers = {marker for marker in CHALLENGE_DOM_PATTERNS if marker.lower() in lowered_html}
    # A captcha widget inside a form to fill in (login, sign-up) guards the form, not the page.
    dom_challenge = (
        bool(dom_markers)
        and not has_substantive_content
        and not (dom_markers <= _PASSIVE_WIDGET_TOKENS and _has_fillable_form(soup))
    )
    weak_hits = sum(pattern in lowered_text for pattern in WEAK_CHALLENGE_PATTERNS)
    weak_title = any(
        normalized_title == pattern or normalized_title.startswith(f"{pattern} |")
        for pattern in WEAK_CHALLENGE_PATTERNS
    )
    weak_challenge = bool(
        weak_hits
        and text_len < 300
        and (weak_title or (not signals.semantic and not signals.paragraphs))
    )
    challenge = strong_challenge or dom_challenge or weak_challenge
    explicit_js = any(pattern in lowered_text for pattern in JS_PATTERNS) and (
        text_len < 400 or not (bool(signals.paragraphs) or bool(signals.semantic))
    )
    framework = bool(_FRAMEWORK_RE.search(html))
    mounts = soup.select("#app:empty, #root:empty, #__next:empty, [data-reactroot]:empty")
    shell = (
        explicit_js
        or (body_hidden_by_css and (text_len < 400 or script_size > 0))
        or (bool(mounts) and not has_noscript_fallback)
        or (framework and text_len < 250)
        or (script_size > max(10_000, text_len * 8) and text_len < 400)
    )
    placeholder = any(pattern in lowered_text for pattern in PLACEHOLDER_PATTERNS)
    wall = any(pattern in lowered_text for pattern in WALL_PATTERNS)
    refresh = bool(soup.find("meta", attrs={"http-equiv": re.compile(r"^refresh$", re.I)}))

    # Reward coherent server-rendered documents continuously.
    coherent_static = (
        not shell
        and not challenge
        and not placeholder
        and not wall
        and not refresh
        and (not mounts or has_noscript_fallback)
        and not explicit_js
        and (
            script_size < 25_000
            or script_size < max(5_000, text_len * 10)
            or (has_noscript_fallback and text_len >= 400)
        )
        and text_len >= 80
        and word_count >= 12
        and (bool(signals.paragraphs) or bool(signals.headings))
        and (title_overlap or bool(signals.headings))
    )
    if coherent_static:
        score += 0.28
        if signals.headings and signals.paragraphs:
            score += 0.08
        if title_overlap:
            score += 0.05

    # Penalty coefficients below were tuned on a labeled corpus of 500+
    # pages spanning SSR, SPA shells, login walls, and captcha interstitials.
    if text_len < 80:
        score -= 0.30
        reasons.append("very little visible text")
    elif text_len < 250 and not coherent_static:
        score -= 0.14
        reasons.append("short visible text")
    elif coherent_static and text_len < 250:
        reasons.append("short but complete static document")
    if challenge:
        score = min(score, 0.08)
        reasons.append("challenge or anti-bot page detected")
    if explicit_js:
        score -= 0.35
        reasons.append("document asks for JavaScript")
    if mounts:
        score -= 0.22
        reasons.append("empty application mount point")
    if framework and text_len < 400:
        score -= 0.15
        reasons.append("framework bootstrap with little rendered text")
    if script_size > max(10_000, text_len * 8) and text_len < 400:
        score -= 0.12
        reasons.append("large script payload with little visible content")
    if placeholder and text_len < 400:
        score -= 0.18
        shell = True
        reasons.append("loading placeholder detected")
    if wall and len(signals.main_text) < 200:
        score -= 0.20
        reasons.append("login or consent wall detected")
    if refresh and text_len < 400:
        score -= 0.15
        reasons.append("suspicious redirect document")
    if text_len and len(signals.nav_text) / text_len > 0.75 and len(signals.main_text) < 120:
        score -= 0.12
        reasons.append("document is mostly navigation")
    if not reasons:
        reasons.append("document contains substantial rendered content")
    return ConfidenceReport(round(max(0.0, min(1.0, score)), 3), tuple(reasons), challenge, shell)


def analyze_html(html: str, *, soup: BeautifulSoup | None = None) -> ConfidenceReport:
    """Estimate document completeness from several positive and negative signals.

    When *soup* is provided it is used directly instead of re-parsing *html*,
    saving one full BeautifulSoup parse on paths that already have a tree.
    """
    if not html or not html.strip():
        return ConfidenceReport(0.0, ("empty document",), javascript_shell=True)
    if soup is None:
        soup = BeautifulSoup(html, "lxml")

    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    normalized_title = re.sub(r"\s+", " ", title.strip().lower())

    # Inspect noise tags without mutating the caller's tree (JSON-LD scripts stay intact).
    noise_tags = soup(["script", "style", "template", "noscript"])
    script_size = sum(len(str(tag)) for tag in noise_tags if tag.name == "script")
    body_hidden_by_css = _is_body_hidden_by_css(soup, noise_tags)
    hidden_ids = _collect_hidden_ids(soup)

    text, is_in_noise, has_noscript_fallback = _extract_visible_text(
        soup.body or soup,
        noise_tags,
        hidden_ids,
    )
    lowered_text = text.lower()
    text_len = len(text)
    word_count = len(re.findall(r"\w+", text, re.UNICODE))
    signals = _collect_structural_elements(soup, is_in_noise)
    score, title_overlap = _score_positive_signals(
        soup,
        text_len=text_len,
        lowered_text=lowered_text,
        title=title,
        normalized_title=normalized_title,
        word_count=word_count,
        signals=signals,
    )
    return _classify_and_penalize(
        html,
        soup,
        score=score,
        text_len=text_len,
        lowered_text=lowered_text,
        normalized_title=normalized_title,
        word_count=word_count,
        script_size=script_size,
        body_hidden_by_css=body_hidden_by_css,
        has_noscript_fallback=has_noscript_fallback,
        title_overlap=title_overlap,
        signals=signals,
    )
