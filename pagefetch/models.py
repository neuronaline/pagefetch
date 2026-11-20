"""Structured public result models."""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import asdict, dataclass, fields, is_dataclass, replace
from datetime import datetime
from typing import Any

_LOGGER = logging.getLogger("pagefetch.models")

# Compact serialization bounds. Kept conservative so the LLM-facing JSON
# payload never balloons even for pages with megabyte-sized inline scripts.
_COMPACT_INLINE_PREVIEW = 160
_COMPACT_STRUCTURE_SCHEMA = "pagefetch.structure.compact.v1"


@dataclass(slots=True)
class LinkInfo:
    text: str
    url: str
    internal: bool
    rel: list[str]
    target: str | None
    index: int


@dataclass(slots=True)
class ImageInfo:
    url: str
    alt: str | None
    title: str | None
    index: int


@dataclass(slots=True)
class FetchErrorInfo:
    code: str
    message: str
    retryable: bool
    exception_type: str | None = None
    provider: str | None = None
    domain: str | None = None
    status_code: int | None = None
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "exception_type": self.exception_type,
        }
        if self.provider is not None:
            payload["provider"] = self.provider
        if self.domain is not None:
            payload["domain"] = self.domain
        if self.status_code is not None:
            payload["status_code"] = self.status_code
        if self.hint is not None:
            payload["hint"] = self.hint
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FetchErrorInfo:
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass(slots=True)
class ExpandedSection:
    """A captured or unhidden page section (tab panel, accordion, disclosure)."""

    title: str
    kind: str = "tab"
    markdown: str = ""
    text: str = ""
    html: str | None = None

    def to_dict(self, *, include_html: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "title": self.title,
            "kind": self.kind,
            "markdown": self.markdown,
            "text": self.text,
        }
        if include_html and self.html is not None:
            payload["html"] = self.html
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExpandedSection:
        return cls(
            title=str(data.get("title", "")),
            kind=str(data.get("kind", "tab")),
            markdown=str(data.get("markdown", "")),
            text=str(data.get("text", "")),
            html=data.get("html"),
        )


VALID_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "click",
        "fill",
        "type",
        "press",
        "select",
        "wait_for_selector",
        "wait",
        "scroll",
        "hover",
        "check",
        "uncheck",
        "evaluate",
    }
)


@dataclass(slots=True, init=False)
class PageAction:
    type: str
    selector: str | int | None
    value: Any
    timeout: float | None
    optional: bool

    def __init__(
        self,
        type: str,
        selector: str | int | None = None,
        value: Any = None,
        timeout: float | None = None,
        optional: bool = False,
        *,
        text: Any = None,
        script: Any = None,
        key: Any = None,
        milliseconds: Any = None,
        direction: Any = None,
    ) -> None:
        self.type = type
        self.selector = selector
        val = value
        if val is None:
            for candidate in (text, script, key, milliseconds, direction):
                if candidate is not None:
                    val = candidate
                    break
        self.value = val
        self.timeout = timeout
        self.optional = optional

    @property
    def text(self) -> Any:
        return self.value

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"type": self.type}
        if self.selector is not None:
            data["selector"] = self.selector
        if self.value is not None:
            data["value"] = self.value
        if self.timeout is not None:
            data["timeout"] = self.timeout
        if self.optional:
            data["optional"] = True
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PageAction:
        val = data.get("value")
        if val is None:
            for k in ("text", "script", "key", "milliseconds", "direction", "seconds"):
                if data.get(k) is not None:
                    val = data.get(k)
                    break
        return cls(
            type=str(data.get("type", "")),
            selector=data.get("selector"),
            value=val,
            timeout=float(data["timeout"]) if data.get("timeout") is not None else None,
            optional=bool(data.get("optional", False)),
        )


@dataclass(slots=True)
class ActionResult:
    index: int
    type: str
    selector: str | None = None
    success: bool = True
    duration_ms: float = 0.0
    error: str | None = None
    result: Any = None


@dataclass(slots=True)
class CapturedXHR:
    url: str
    method: str
    status_code: int
    content_type: str | None = None
    body: Any = None
    truncated: bool = False
    headers: dict[str, str] | None = None
    duration_ms: float | None = None


@dataclass(slots=True)
class StructureNode:
    """A DOM node described with scraper-oriented selector paths."""

    tag: str
    selector: str
    attrs: dict[str, str]
    text: str
    children: list[StructureNode]
    path: str = ""
    unique_selector: str = ""
    interactive: bool = False
    action_id: int | None = None

    def to_dict(self, *, compact: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {"tag": self.tag}
        if self.selector:
            payload["selector"] = self.selector
        if self.path:
            payload["path"] = self.path
        if (not compact or self.interactive) and self.unique_selector:
            payload["unique_selector"] = self.unique_selector
        if self.attrs:
            payload["attrs"] = self.attrs
        if self.text:
            payload["text"] = self.text
        if self.interactive:
            payload["interactive"] = True
            if self.action_id is not None:
                payload["action_id"] = self.action_id
        if self.children:
            payload["children"] = [child.to_dict(compact=compact) for child in self.children]
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> StructureNode:
        return cls(
            tag=data["tag"],
            selector=data.get("selector", data.get("path", "")),
            attrs=dict(data.get("attrs", {})),
            text=data.get("text", ""),
            children=[cls.from_dict(child) for child in data.get("children", [])],
            path=data.get("path", ""),
            unique_selector=data.get("unique_selector", data.get("path", "")),
            interactive=bool(data.get("interactive", False)),
            action_id=data.get("action_id"),
        )


@dataclass(slots=True)
class StylesheetInfo:
    """An external stylesheet reference discovered on the page."""

    url: str
    media: str | None = None
    integrity: str | None = None
    crossorigin: str | None = None


@dataclass(slots=True)
class InlineStylesheet:
    """An inline ``<style>`` block with a bounded preview of its contents."""

    content: str
    truncated: bool


@dataclass(slots=True)
class ScriptInfo:
    """An external script reference discovered on the page."""

    url: str
    type: str | None = None
    async_: bool = False
    defer: bool = False
    integrity: str | None = None
    crossorigin: str | None = None

    def __init__(
        self,
        url: str,
        *,
        type: str | None = None,
        async_: bool = False,
        defer: bool = False,
        integrity: str | None = None,
        crossorigin: str | None = None,
    ) -> None:
        self.url = url
        self.type = type
        self.async_ = async_
        self.defer = defer
        self.integrity = integrity
        self.crossorigin = crossorigin


@dataclass(slots=True)
class InlineScript:
    """An inline ``<script>`` block with a bounded preview of its contents."""

    content: str
    truncated: bool
    type: str | None = None


def _compact_inline(item: InlineStylesheet | InlineScript) -> dict[str, Any]:
    """Return a compact ``{length, preview, truncated?}`` view of inline content.

    ``preview`` is bounded to :data:`_COMPACT_INLINE_PREVIEW` chars so the JSON
    payload stays predictable even for huge inline ``<script>`` blocks.
    """
    content = item.content
    truncated = bool(getattr(item, "truncated", False)) or len(content) > _COMPACT_INLINE_PREVIEW
    preview = content[:_COMPACT_INLINE_PREVIEW]
    payload: dict[str, Any] = {"length": len(content), "preview": preview}
    if truncated:
        payload["truncated"] = True
    return payload


@dataclass(slots=True)
class PageStructure:
    """Static structure summary of a fetched HTML page.

    The tree is built with bounded depth, node count, and inline-source sizes
    so that inspecting a page never produces a runaway payload.
    """

    root: StructureNode | None
    stylesheets: list[StylesheetInfo]
    inline_styles: list[InlineStylesheet]
    scripts: list[ScriptInfo]
    inline_scripts: list[InlineScript]
    truncated: bool
    node_count: int
    max_depth: int

    def to_dict(self, *, compact: bool = False) -> dict[str, Any]:
        """Serialize a PageStructure, mapping ``async_`` back to ``async``."""
        def script_to_dict(item: ScriptInfo) -> dict[str, Any]:
            payload: dict[str, Any] = {"url": item.url}
            if compact:
                return payload
            payload["type"] = item.type
            payload["async"] = item.async_
            payload["defer"] = item.defer
            if item.integrity:
                payload["integrity"] = item.integrity
            if item.crossorigin:
                payload["crossorigin"] = item.crossorigin
            return payload

        if compact:
            stylesheets = [{"url": item.url} for item in self.stylesheets]
            inline_styles = [_compact_inline(item) for item in self.inline_styles]
            inline_scripts = [_compact_inline(item) for item in self.inline_scripts]
        else:
            stylesheets = [asdict(item) for item in self.stylesheets]
            inline_styles = [asdict(item) for item in self.inline_styles]
            inline_scripts = [asdict(item) for item in self.inline_scripts]

        return {
            "schema": _COMPACT_STRUCTURE_SCHEMA if compact else "pagefetch.structure.v1",
            "root": self.root.to_dict(compact=compact) if self.root is not None else None,
            "stylesheets": stylesheets,
            "inline_styles": inline_styles,
            "scripts": [script_to_dict(item) for item in self.scripts],
            "inline_scripts": inline_scripts,
            "truncated": self.truncated,
            "node_count": self.node_count,
            "max_depth": self.max_depth,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PageStructure:
        """Inverse of the lossless structure representation."""
        if data.get("schema") == _COMPACT_STRUCTURE_SCHEMA:
            raise ValueError(
                "compact structure payloads are inspection-only and cannot be reconstructed"
            )

        def script_from_dict(item: dict[str, Any]) -> ScriptInfo:
            return ScriptInfo(
                url=item["url"],
                type=item.get("type"),
                async_=bool(item.get("async", item.get("async_", False))),
                defer=bool(item.get("defer", False)),
                integrity=item.get("integrity"),
                crossorigin=item.get("crossorigin"),
            )

        return cls(
            root=StructureNode.from_dict(data["root"]) if data.get("root") is not None else None,
            stylesheets=[StylesheetInfo(**item) for item in data.get("stylesheets", [])],
            inline_styles=[InlineStylesheet(**item) for item in data.get("inline_styles", [])],
            scripts=[script_from_dict(item) for item in data.get("scripts", [])],
            inline_scripts=[InlineScript(**item) for item in data.get("inline_scripts", [])],
            truncated=bool(data.get("truncated", False)),
            node_count=int(data.get("node_count", 0)),
            max_depth=int(data.get("max_depth", 0)),
        )


@dataclass(slots=True, frozen=True)
class SolverAttemptInfo:
    """Observability metadata for an in-page challenge solver attempt."""

    provider: str
    challenge_kind: str
    solved: bool
    duration_ms: float
    fallback_from: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "provider": self.provider,
            "challenge_kind": self.challenge_kind,
            "solved": self.solved,
            "duration_ms": self.duration_ms,
        }
        if self.fallback_from is not None:
            payload["fallback_from"] = self.fallback_from
        if self.error is not None:
            payload["error"] = self.error
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SolverAttemptInfo:
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass(slots=True)
class FetchResult:
    url: str
    final_url: str | None = None
    status_code: int | None = None
    success: bool = False
    content_type: str | None = None
    encoding: str | None = None
    title: str | None = None
    markdown: str | None = None
    html: str | None = None
    text: str | None = None
    metadata: dict[str, Any] | None = None
    links: list[LinkInfo] | None = None
    images: list[ImageInfo] | None = None
    structure: PageStructure | None = None
    screenshot: bytes | None = None
    screenshot_format: str | None = None
    fetch_method: str | None = None
    proxy_provider: str = "none"
    content_confidence: float | None = None
    from_cache: bool = False
    duration_ms: float | None = None
    fetched_at: datetime | None = None
    warnings: list[str] | None = None
    error: FetchErrorInfo | None = None
    actions_executed: list[ActionResult] | None = None
    xhr_responses: list[CapturedXHR] | None = None
    sections: list[ExpandedSection] | None = None
    solver_info: SolverAttemptInfo | None = None

    def __post_init__(self) -> None:
        self.metadata = {} if self.metadata is None else self.metadata
        self.links = [] if self.links is None else self.links
        self.images = [] if self.images is None else self.images
        self.warnings = [] if self.warnings is None else self.warnings

    def clone(self) -> FetchResult:
        """Return an independent copy safe to mutate without aliasing siblings.

        Immutable payloads (``html``, ``markdown``, ``text``, ``screenshot``
        bytes, ``structure``, ``error``, primitive scalars, ``datetime``)
        are shared by reference — copying them would balloon memory and
        block the event loop in :func:`copy.deepcopy` for nothing. Only the
        mutable containers that callers are expected to mutate — ``metadata``,
        ``links``, ``images``, ``warnings`` — receive shallow list/dict
        copies via :func:`dataclasses.replace`.
        """
        return replace(
            self,
            metadata=dict(self.metadata),
            links=list(self.links),
            images=list(self.images),
            warnings=list(self.warnings),
            actions_executed=list(self.actions_executed) if self.actions_executed is not None else None,
            xhr_responses=list(self.xhr_responses) if self.xhr_responses is not None else None,
            sections=list(self.sections) if self.sections is not None else None,
        )

    def to_dict(
        self,
        *,
        include_html: bool = False,
        include_structure: bool = False,
        compact_structure: bool = False,
        include_screenshot: bool = False,
    ) -> dict[str, Any]:
        """Return a JSON-compatible dictionary.

        Raw HTML and the page structure summary are excluded by default; opt
        in with ``include_html=True`` and ``include_structure=True``. When
        ``compact_structure=True`` (and ``include_structure=True``) the
        structure payload is trimmed to the fields most useful for LLM
        consumers and developer inspection: empty fields are dropped,
        stylesheet/script entries shrink to ``{"url": ...}``, and inline
        ``<style>``/``<script>`` previews are returned as ``{length, preview}``
        instead of the full content. Compact structures are inspection-only and
        cannot be reconstructed with :meth:`from_dict`, because their inline
        source content is deliberately lossy.

        ``include_screenshot=True`` opt-in emits the screenshot bytes as a
        base64-encoded ``screenshot`` field alongside ``screenshot_format``.
        Screenshots are never serialized by default.
        """
        output: dict[str, Any] = {}
        for field in fields(self):
            if field.name == "html" and not include_html:
                continue
            if field.name == "structure" and not include_structure:
                continue
            if field.name == "screenshot" and not include_screenshot:
                continue
            value = getattr(self, field.name)
            if field.name == "actions_executed" and not value:
                continue
            if field.name == "xhr_responses" and not value:
                continue
            if field.name == "sections" and not value:
                continue
            if field.name == "solver_info" and value is None:
                continue
            if isinstance(value, datetime):
                output[field.name] = value.isoformat()
            elif field.name in {"links", "images"}:
                output[field.name] = [asdict(item) for item in value]
            elif field.name == "actions_executed" and value is not None:
                output[field.name] = [asdict(item) if is_dataclass(item) else dict(item) for item in value]
            elif field.name == "xhr_responses" and value is not None:
                output[field.name] = [asdict(item) if is_dataclass(item) else dict(item) for item in value]
            elif field.name == "sections" and value is not None:
                output[field.name] = [
                    item.to_dict(include_html=include_html) if isinstance(item, ExpandedSection) else dict(item)
                    for item in value
                ]
            elif field.name == "error" and value is not None:
                output[field.name] = value.to_dict() if hasattr(value, "to_dict") else asdict(value)
            elif field.name == "solver_info" and value is not None:
                output[field.name] = value.to_dict() if hasattr(value, "to_dict") else asdict(value)
            elif field.name == "structure" and value is not None:
                output[field.name] = value.to_dict(compact=compact_structure)
            elif field.name == "screenshot" and value is not None:
                output[field.name] = base64.b64encode(value).decode("ascii")
            else:
                output[field.name] = value
        return output

    def json(
        self,
        *,
        include_html: bool = False,
        include_structure: bool = False,
        compact_structure: bool = False,
        include_screenshot: bool = False,
        indent: int | None = None,
    ) -> str:
        """Serialize the result as UTF-8 friendly JSON.

        ``compact_structure`` mirrors :meth:`to_dict` and only affects the
        payload when ``include_structure=True``. ``include_screenshot=True``
        opt-in emits the screenshot bytes as base64.
        """
        return json.dumps(
            self.to_dict(
                include_html=include_html,
                include_structure=include_structure,
                compact_structure=compact_structure,
                include_screenshot=include_screenshot,
            ),
            ensure_ascii=False,
            indent=indent,
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FetchResult:
        """Reconstruct a result from cached serialized data."""
        values = dict(data)
        values["links"] = [LinkInfo(**item) for item in values.get("links", [])]
        values["images"] = [ImageInfo(**item) for item in values.get("images", [])]
        error = values.get("error")
        values["error"] = FetchErrorInfo.from_dict(error) if isinstance(error, dict) else error
        solver_info = values.get("solver_info")
        values["solver_info"] = (
            SolverAttemptInfo.from_dict(solver_info)
            if isinstance(solver_info, dict)
            else solver_info
        )
        structure = values.get("structure")
        values["structure"] = PageStructure.from_dict(structure) if structure else None
        if values.get("actions_executed"):
            values["actions_executed"] = [
                ActionResult(**item) if isinstance(item, dict) else item
                for item in values["actions_executed"]
            ]
        if values.get("xhr_responses"):
            values["xhr_responses"] = [
                CapturedXHR(**item) if isinstance(item, dict) else item
                for item in values["xhr_responses"]
            ]
        if values.get("sections"):
            values["sections"] = [
                ExpandedSection.from_dict(item) if isinstance(item, dict) else item
                for item in values["sections"]
            ]
        screenshot = values.get("screenshot")
        if isinstance(screenshot, str):
            try:
                values["screenshot"] = base64.b64decode(screenshot, validate=True)
            except (ValueError, TypeError):
                values["screenshot"] = None
        elif screenshot is not None:
            # Cache corruption / schema drift: ``screenshot`` should be a
            # base64 string or ``None`` — silently coercing other types
            # to ``None`` would mask the bug downstream as a misleading
            # "screenshot not cached" warning.
            _LOGGER.warning(
                "FetchResult.from_dict received unexpected screenshot type %s; "
                "expected str or None — dropping to None.",
                type(screenshot).__name__,
            )
            values["screenshot"] = None
        values["screenshot_format"] = values.get("screenshot_format")
        fetched_at = values.get("fetched_at")
        if isinstance(fetched_at, str):
            values["fetched_at"] = datetime.fromisoformat(fetched_at)
        return cls(**values)
