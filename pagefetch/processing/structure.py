"""Static page structure extraction for developer inspection.

The extractor walks the DOM and reports a bounded tree of element summaries,
external stylesheet/script references, and inline ``<style>`` / ``<script>``
previews. It deliberately avoids:

* downloading external CSS or JavaScript files,
* capturing runtime state, event listeners, network traffic, or Shadow DOM,
* unbounded recursion, text, or inline source length.

These limits keep ``FetchResult.structure`` predictable in size regardless of
the page being inspected.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from urllib.parse import urljoin

from bs4 import BeautifulSoup, Comment, Doctype, Tag

from ..models import (
    InlineScript,
    InlineStylesheet,
    InteractiveElement,
    PageStructure,
    ScriptInfo,
    StructureNode,
    StylesheetInfo,
)

# Default safety limits. Callers can override via ``StructureLimits`` if a
# project genuinely needs deeper trees or longer inline previews.
DEFAULT_STRUCTURE_MAX_DEPTH = 12
DEFAULT_STRUCTURE_MAX_NODES = 800
_DEFAULT_MAX_DEPTH = DEFAULT_STRUCTURE_MAX_DEPTH
_DEFAULT_MAX_NODES = DEFAULT_STRUCTURE_MAX_NODES
_DEFAULT_TEXT_PREVIEW = 120
_DEFAULT_INLINE_SOURCE_LIMIT = 4_096
_DEFAULT_MAX_ASSET_ITEMS = 100
_DEFAULT_MAX_ASSET_BYTES = 64 * 1024
_MAX_INTERACTIVE_ELEMENTS = 2_000


@dataclass(slots=True, frozen=True)
class StructureLimits:
    """Bounds for the structure extractor.

    ``inline_source_limit`` is applied per ``<style>`` / ``<script>`` block.
    Compact LLM-friendly projection is handled purely during serialization
    (``PageStructure.to_dict(compact=True)`` / ``FetchResult.json(compact_structure=True)``).
    """

    max_depth: int = _DEFAULT_MAX_DEPTH
    max_nodes: int = _DEFAULT_MAX_NODES
    text_preview: int = _DEFAULT_TEXT_PREVIEW
    inline_source_limit: int = _DEFAULT_INLINE_SOURCE_LIMIT
    max_asset_items: int = _DEFAULT_MAX_ASSET_ITEMS
    max_asset_bytes: int = _DEFAULT_MAX_ASSET_BYTES

    def __post_init__(self) -> None:
        for name in ("max_depth", "max_nodes", "text_preview", "inline_source_limit", "max_asset_items", "max_asset_bytes"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


@dataclass(slots=True)
class _AssetBudget:
    items_left: int
    bytes_left: int
    truncated: bool = False

    def reserve_item(self) -> bool:
        if self.items_left <= 0:
            self.truncated = True
            return False
        self.items_left -= 1
        return True

    def content(self, text: str, per_item_limit: int) -> tuple[str, bool]:
        # Cap by *per_item_limit* and the remaining budget in one shot, then
        # decode the truncated byte slice so the result is always on a valid
        # UTF-8 character boundary (cheaper and safer than the previous
        # char-by-char binary search).
        limit = min(per_item_limit, self.bytes_left)
        encoded = text.encode("utf-8", errors="replace")
        truncated = len(encoded) > limit
        if truncated:
            encoded = encoded[:limit]
            content = encoded.decode("utf-8", errors="ignore")
        else:
            content = text
        self.bytes_left -= len(encoded)
        self.truncated = self.truncated or truncated
        return content, truncated


def extract_structure(
    html_or_soup: str | BeautifulSoup,
    base_url: str | None = None,
    *,
    limits: StructureLimits | None = None,
) -> PageStructure:
    """Return a bounded :class:`PageStructure` summary of the supplied HTML.

    *base_url* is used to absolutize external asset references; pass ``None``
    when the document was loaded from a local file or the absolute URLs are
    already present in the markup.
    """
    if limits is None:
        limits = StructureLimits()
    soup = (
        html_or_soup
        if isinstance(html_or_soup, BeautifulSoup)
        else BeautifulSoup(html_or_soup, "lxml")
    )

    # Single-pass pre-count of IDs and tag names avoids O(N^2) select queries per node
    id_counts: dict[str, int] = {}
    tag_counts: dict[str, int] = {}
    for el in soup.find_all(True):
        tag_counts[el.name] = tag_counts.get(el.name, 0) + 1
        ident = el.get("id")
        if ident and isinstance(ident, str):
            id_counts[ident] = id_counts.get(ident, 0) + 1
    positions: dict[int, dict[int, int]] = {}
    root, node_count, truncated = _walk(
        soup, limits=limits, id_counts=id_counts, tag_counts=tag_counts, positions=positions
    )
    interactive, interactive_truncated = _collect_interactive(soup, id_counts, positions)
    truncated = truncated or interactive_truncated

    budget = _AssetBudget(limits.max_asset_items, limits.max_asset_bytes)
    stylesheets, inline_styles = _collect_styles(soup, base_url, limits=limits, budget=budget)
    scripts, inline_scripts = _collect_scripts(soup, base_url, limits=limits, budget=budget)

    truncated = budget.truncated or truncated or any(item.truncated for item in inline_styles) or any(
        item.truncated for item in inline_scripts
    )

    return PageStructure(
        root=root,
        stylesheets=stylesheets,
        inline_styles=inline_styles,
        scripts=scripts,
        inline_scripts=inline_scripts,
        truncated=truncated,
        node_count=node_count,
        max_depth=limits.max_depth,
        interactive=interactive,
    )


INTERACTIVE_TAGS = frozenset({"button", "select", "textarea", "summary", "option"})
INTERACTIVE_ROLES = frozenset(
    {
        "button",
        "link",
        "textbox",
        "searchbox",
        "combobox",
        "checkbox",
        "radio",
        "switch",
        "menuitem",
        "tab",
        "option",
    }
)


def build_js_interactive_tagger() -> str:
    """Compile the in-page script that numbers every interactive element of the main document.

    Each element gets ``data-pf-action-id`` (document order), ``data-pf-name`` and an identity
    code in ``data-pf-code``. The code comes from what the element is, not where it is, so it
    survives insertions above it. Elements that look the same also hash the text around them, and
    those that still cannot be told apart their position and count, which makes every code unique.
    """
    tags_literal = json.dumps(sorted(INTERACTIVE_TAGS))
    roles_literal = json.dumps(sorted(INTERACTIVE_ROLES))
    return f"""() => {{
    const interactiveTags = new Set({tags_literal});
    const interactiveRoles = new Set({roles_literal});
    const isInteractive = (el) => {{
        if (el.hasAttribute('disabled') || el.hasAttribute('hidden')) return false;
        if (el.getAttribute('aria-hidden') === 'true') return false;
        const tag = el.tagName.toLowerCase();
        if (interactiveTags.has(tag)) return true;
        if (tag === 'a' && el.hasAttribute('href') && el.getAttribute('href').trim() !== '') return true;
        if (tag === 'input') {{
            const t = (el.getAttribute('type') || 'text').toLowerCase();
            return t !== 'hidden';
        }}
        const role = (el.getAttribute('role') || '').toLowerCase();
        if (interactiveRoles.has(role)) return true;
        const ce = el.getAttribute('contenteditable');
        if (ce === '' || ce === 'true') return true;
        const ti = el.getAttribute('tabindex');
        if (ti !== null && !isNaN(parseInt(ti, 10)) && parseInt(ti, 10) >= 0) return true;
        return false;
    }};
    const clean = (s) => (s || '').replace(/\\s+/g, ' ').trim();
    const nameOf = (el) => {{
        const tag = el.tagName.toLowerCase();
        let name = el.getAttribute('aria-label');
        if (!clean(name)) {{
            name = (el.getAttribute('aria-labelledby') || '').split(/\\s+/)
                .map((id) => (id && document.getElementById(id)?.textContent) || '').join(' ');
        }}
        if (!clean(name) && el.labels && el.labels.length) name = el.labels[0].textContent;
        if (!clean(name)) {{
            if (tag === 'input') {{
                const t = (el.getAttribute('type') || '').toLowerCase();
                if (['button', 'submit', 'reset', 'image'].includes(t)) {{
                    name = el.getAttribute('value') || el.getAttribute('alt');
                }}
            }} else if (tag !== 'select' && tag !== 'textarea' && !el.isContentEditable) {{
                name = el.textContent;
            }}
        }}
        if (!clean(name)) {{
            name = el.getAttribute('placeholder') || el.getAttribute('title')
                || el.querySelector('img[alt]')?.getAttribute('alt') || el.getAttribute('name');
        }}
        return clean(name).slice(0, 100);
    }};
    const texts = new Map();
    const textOf = (el) => {{
        if (!texts.has(el)) {{
            const text = clean(el.textContent);
            texts.set(el, {{ length: text.length, start: text.slice(0, 200) }});
        }}
        return texts.get(el);
    }};
    const rowTextOf = (el) => {{
        const row = el.closest('li, tr, article, [role="row"], [role="listitem"]');
        return row ? textOf(row).start : '';
    }};
    // Of the nearest ancestor that says more than the element itself, such as a product card.
    const nearbyTextOf = (el) => {{
        let around = el.parentElement;
        while (around && textOf(around).length <= textOf(el).length) around = around.parentElement;
        return around ? textOf(around).start : '';
    }};
    const hash = (s) => {{
        let a = 0xdeadbeef, b = 0x41c6ce57;
        for (let i = 0; i < s.length; i++) {{
            const c = s.charCodeAt(i);
            a = Math.imul(a ^ c, 2654435761);
            b = Math.imul(b ^ c, 1597334677);
        }}
        a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909);
        return (a >>> 0).toString(16).padStart(8, '0').slice(0, 6);
    }};

    for (const el of document.querySelectorAll('[data-pf-action-id], [data-pf-code]')) {{
        for (const attr of ['data-pf-action-id', 'data-pf-code', 'data-pf-name']) el.removeAttribute(attr);
    }}
    const elements = Array.from(document.querySelectorAll('*')).filter(isInteractive);
    const names = elements.map(nameOf);
    const keys = elements.map((el, i) => [
        el.tagName.toLowerCase(), el.getAttribute('role'), el.getAttribute('type'),
        el.getAttribute('name'), names[i], el.getAttribute('href'), rowTextOf(el),
    ].join('\\u0001'));
    const codes = keys.map(hash);
    for (let round = 0; round < 5; round++) {{
        const groups = new Map();
        codes.forEach((code, i) => {{
            if (!groups.has(code)) groups.set(code, []);
            groups.get(code).push(i);
        }});
        let duplicates = false;
        for (const group of groups.values()) {{
            if (group.length < 2) continue;
            duplicates = true;
            group.forEach((i, position) => {{
                keys[i] += round === 0
                    ? `\\u0001${{nearbyTextOf(elements[i])}}`
                    : `|${{position + 1}}/${{group.length}}`;
                codes[i] = hash(keys[i]);
            }});
        }}
        if (!duplicates) break;
    }}
    elements.forEach((el, i) => {{
        el.setAttribute('data-pf-action-id', String(i + 1));
        el.setAttribute('data-pf-code', codes[i]);
        el.setAttribute('data-pf-name', names[i]);
    }});
    return elements.length;
}}"""


# Attributes the page scripts add for this module and the cleaner; never part of the returned HTML.
INTERNAL_PAGE_ATTRS: frozenset[str] = frozenset(
    {"data-pf-action-id", "data-pf-code", "data-pf-name", "data-pf-hidden"}
)


def _collect_interactive(
    soup: BeautifulSoup,
    id_counts: dict[str, int],
    positions: dict[int, dict[int, int]],
) -> tuple[list[InteractiveElement], bool]:
    """Flat list of the elements the page script numbered, independent of the tree limits."""
    elements: list[InteractiveElement] = []
    seen: set[str] = set()
    for tag in soup.find_all(attrs={"data-pf-code": True}):
        code = str(tag["data-pf-code"])
        if code in seen:
            continue
        if len(elements) >= _MAX_INTERACTIVE_ELEMENTS:
            return elements, True
        seen.add(code)
        ident = str(tag.get("id") or "")
        if ident and id_counts.get(ident) == 1:
            selector = f"#{_css_escape(ident)}"
        else:
            chain = [tag, *(parent for parent in tag.parents if parent.parent is not None)]
            selector = " > ".join(
                _path_segment(node, _filtered_attrs(node), id_counts, positions) for node in reversed(chain)
            )
        elements.append(
            InteractiveElement(
                ref=f"{tag['data-pf-action-id']}-{code}",
                tag=tag.name,
                role=str(tag.get("role") or ""),
                name=str(tag.get("data-pf-name") or ""),
                selector=selector,
            )
        )
    return elements, False


def _is_interactive(tag: Tag) -> bool:
    """Evaluate interactivity against raw *tag* attributes (compact-mode invariant)."""
    if tag.has_attr("disabled") or tag.has_attr("hidden"):
        return False
    if _stringify(tag.attrs.get("aria-hidden", "")).strip() == "true":
        return False
    tag_name = tag.name.lower()
    if tag_name in INTERACTIVE_TAGS:
        return True
    if tag_name == "a" and tag.has_attr("href") and _stringify(tag.attrs.get("href", "")).strip() != "":
        return True
    if tag_name == "input":
        inp_type = _stringify(tag.attrs.get("type", "text")).lower()
        return inp_type != "hidden"
    role = _stringify(tag.attrs.get("role", "")).lower()
    if role in INTERACTIVE_ROLES:
        return True
    if tag.has_attr("contenteditable"):
        ce = _stringify(tag.attrs.get("contenteditable", ""))
        if ce in {"", "true"}:
            return True
    if tag.has_attr("tabindex"):
        tabindex = _stringify(tag.attrs.get("tabindex", ""))
        try:
            if int(tabindex.strip()) >= 0:
                return True
        except ValueError:
            pass
    return False


def _walk(
    soup: BeautifulSoup,
    *,
    limits: StructureLimits,
    id_counts: dict[str, int],
    tag_counts: dict[str, int],
    positions: dict[int, dict[int, int]],
) -> tuple[StructureNode | None, int, bool]:
    """Build the bounded DOM tree starting at the document root."""
    counters = [0]
    root_tag = _first_element(soup)
    if root_tag is None:
        return None, 0, False
    node, truncated = _describe(
        root_tag,
        depth=0,
        counters=counters,
        limits=limits,
        id_counts=id_counts,
        tag_counts=tag_counts,
        positions=positions,
    )
    return node, counters[0], truncated


def _first_element(soup: BeautifulSoup) -> Tag | None:
    """Return the first non-doctype / non-comment element in the document."""
    for child in soup.contents:
        if isinstance(child, Doctype):
            continue
        if isinstance(child, Comment):
            continue
        if isinstance(child, Tag):
            return child
    # Fall back to ``find`` for documents where the root is not the first child.
    if soup.html:
        return soup.html
    return soup.find()


def _describe(
    tag: Tag,
    *,
    depth: int,
    counters: list[int],
    limits: StructureLimits,
    id_counts: dict[str, int],
    tag_counts: dict[str, int],
    positions: dict[int, dict[int, int]],
    parent_path: str = "",
) -> tuple[StructureNode, bool]:
    """Recursively describe *tag* within the configured depth/node budget."""
    counters[0] += 1
    truncated = False
    text = _short_text(tag, limits.text_preview)
    attrs = _filtered_attrs(tag)
    selector = _build_selector(tag, attrs)
    segment = _path_segment(tag, attrs, id_counts, positions)
    path = f"{parent_path} > {segment}" if parent_path else segment

    code = tag.get("data-pf-code")
    is_interactive = code is not None or _is_interactive(tag)
    action_id = int(str(tag["data-pf-action-id"])) if code is not None else None

    # Derive unique_selector in O(1) using precomputed single-pass counts.
    ident = attrs.get("id")
    if ident and id_counts.get(ident, 0) == 1:
        unique_selector = f"#{_css_escape(ident)}"
    elif tag_counts.get(tag.name, 0) == 1:
        unique_selector = tag.name
    else:
        unique_selector = path

    children: list[StructureNode] = []
    has_element_children = any(isinstance(child, Tag) for child in tag.children)
    if depth + 1 < limits.max_depth and counters[0] < limits.max_nodes:
        for child in tag.children:
            if not isinstance(child, Tag):
                continue
            child_node, child_truncated = _describe(
                child,
                depth=depth + 1,
                counters=counters,
                limits=limits,
                id_counts=id_counts,
                tag_counts=tag_counts,
                positions=positions,
                parent_path=path,
            )
            children.append(child_node)
            if child_truncated:
                truncated = True
            if counters[0] >= limits.max_nodes:
                truncated = True
                break
    node = StructureNode(
        tag=tag.name,
        selector=selector,
        attrs=attrs,
        text=text,
        children=children,
        path=path,
        unique_selector=unique_selector,
        interactive=is_interactive,
        action_id=action_id,
        action_ref=f"{action_id}-{code}" if action_id is not None else None,
    )
    if depth + 1 >= limits.max_depth and has_element_children:
        truncated = True
    return node, truncated


def _short_text(tag: Tag, limit: int) -> str:
    """Return a collapsed, length-capped preview of the element's own text."""
    pieces: list[str] = []
    for child in tag.children:
        if isinstance(child, str):
            stripped = " ".join(child.split())
            if stripped:
                pieces.append(stripped)
            if sum(len(part) for part in pieces) >= limit:
                break
    text = " ".join(pieces).strip()
    if len(text) > limit:
        return text[:limit].rstrip() + "…"
    return text


_ATTR_BLACKLIST = frozenset(
    {
        "style",  # noisy inline CSS — kept in inline_styles when needed
        "onclick",
        "ondblclick",
        "onload",
        "onerror",
        "onmouseover",
        "onfocus",
        "onblur",
        "onsubmit",
    }
)


def _filtered_attrs(tag: Tag) -> dict[str, str]:
    """Return a JSON-safe attribute map, dropping event handlers and inline styles."""
    attrs: dict[str, str] = {}
    for key, value in tag.attrs.items():
        if key.startswith("on") or key in _ATTR_BLACKLIST or key in INTERNAL_PAGE_ATTRS:
            continue
        attrs[str(key)] = _stringify(value)
    return attrs


def _stringify(value: object) -> str:
    if isinstance(value, list):
        return " ".join(str(part) for part in value)
    return str(value)


def _build_selector(tag: Tag, attrs: dict[str, str]) -> str:
    """Build a compact CSS selector for *tag* using id/class hints."""
    parts: list[str] = [tag.name]
    ident = attrs.get("id")
    if ident:
        parts.append(f"#{_css_escape(ident)}")
    classes = attrs.get("class")
    if classes:
        parts.extend(f".{_css_escape(token)}" for token in classes.split() if token)
    return "".join(parts)


def _path_segment(
    tag: Tag,
    attrs: dict[str, str],
    id_counts: dict[str, int],
    positions: dict[int, dict[int, int]],
) -> str:
    """Build a deterministic path segment that identifies *tag* among siblings."""
    ident = attrs.get("id")
    if ident and id_counts.get(ident) == 1:
        return f"{tag.name}#{_css_escape(ident)}"

    segment = tag.name
    classes = attrs.get("class")
    if classes:
        segment += "".join(f".{_css_escape(token)}" for token in classes.split() if token)

    parent = tag.parent
    if parent is None:
        return segment
    # Position by identity (``list.index`` compares content, so equal siblings would all be first).
    # 0 means the tag is the only one of its name; cached per parent to stay linear.
    known = positions.get(id(parent))
    if known is None:
        by_name: dict[str, list[Tag]] = {}
        for sibling in parent.children:
            if isinstance(sibling, Tag):
                by_name.setdefault(sibling.name, []).append(sibling)
        known = positions[id(parent)] = {
            id(sibling): index if len(group) > 1 else 0
            for group in by_name.values()
            for index, sibling in enumerate(group, 1)
        }
    if known[id(tag)]:
        segment += f":nth-of-type({known[id(tag)]})"
    return segment


def _css_escape(value: str) -> str:
    """Escape an identifier for safe use in a generated CSS selector."""
    escaped: list[str] = []
    for index, char in enumerate(value):
        if char.isalnum() or char in {"-", "_"}:
            if index == 0 and char.isdigit():
                escaped.append(f"\\3{char} ")
            else:
                escaped.append(char)
        else:
            escaped.append(f"\\{char}")
    return "".join(escaped)


def _collect_styles(
    soup: BeautifulSoup,
    base_url: str | None,
    *,
    limits: StructureLimits,
    budget: _AssetBudget,
) -> tuple[list[StylesheetInfo], list[InlineStylesheet]]:
    stylesheets: list[StylesheetInfo] = []
    inline_styles: list[InlineStylesheet] = []
    for tag in soup.find_all(["link", "style"]):
        if tag.name == "link":
            rel = tag.get("rel") or []
            rel_values = rel if isinstance(rel, list) else [str(rel)]
            if "stylesheet" not in {str(value).lower() for value in rel_values}:
                continue
            href = tag.get("href")
            if not href:
                continue
            if not budget.reserve_item():
                break
            url = urljoin(base_url, str(href)) if base_url else str(href)
            stylesheets.append(
                StylesheetInfo(
                    url=url,
                    media=str(tag.get("media")) if tag.get("media") else None,
                    integrity=str(tag.get("integrity")) if tag.get("integrity") else None,
                    crossorigin=str(tag.get("crossorigin")) if tag.get("crossorigin") else None,
                )
            )
        else:
            if not budget.reserve_item():
                break
            content, truncated = budget.content(_full_text(tag), limits.inline_source_limit)
            inline_styles.append(
                InlineStylesheet(
                    content=content,
                    truncated=truncated,
                )
            )
    return stylesheets, inline_styles


def _collect_scripts(
    soup: BeautifulSoup,
    base_url: str | None,
    *,
    limits: StructureLimits,
    budget: _AssetBudget,
) -> tuple[list[ScriptInfo], list[InlineScript]]:
    scripts: list[ScriptInfo] = []
    inline_scripts: list[InlineScript] = []
    for tag in soup.find_all("script"):
        if not budget.reserve_item():
            break
        src = tag.get("src")
        if src:
            url = urljoin(base_url, str(src)) if base_url else str(src)
            scripts.append(
                ScriptInfo(
                    url=url,
                    type=str(tag.get("type")) if tag.get("type") else None,
                    async_=tag.has_attr("async"),
                    defer=tag.has_attr("defer"),
                    integrity=str(tag.get("integrity")) if tag.get("integrity") else None,
                    crossorigin=str(tag.get("crossorigin")) if tag.get("crossorigin") else None,
                )
            )
            continue
        content, truncated = budget.content(_full_text(tag), limits.inline_source_limit)
        inline_scripts.append(
            InlineScript(
                content=content,
                truncated=truncated,
                type=str(tag.get("type")) if tag.get("type") else None,
            )
        )
    return scripts, inline_scripts


def _full_text(tag: Tag) -> str:
    if tag.string is not None:
        return str(tag.string)
    return tag.get_text()


__all__ = [
    "DEFAULT_STRUCTURE_MAX_DEPTH",
    "DEFAULT_STRUCTURE_MAX_NODES",
    "INTERACTIVE_ROLES",
    "INTERACTIVE_TAGS",
    "StructureLimits",
    "build_js_interactive_tagger",
    "extract_structure",
]
