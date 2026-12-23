"""Declarative in-page browser interaction primitives."""

from __future__ import annotations

import asyncio
import fnmatch
import logging
import random
import re
import time
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

from ..exceptions import TransportFailure
from ..models import ActionResult, FetchErrorInfo, PageAction, VALID_ACTION_TYPES
from ..processing.structure import build_js_interactive_tagger
from .readiness import wait_for_stability

logger = logging.getLogger("pagefetch.fetching.actions")

_JS_TAG_INTERACTIVE_ELEMENTS = build_js_interactive_tagger()

_SELECTOR_ONLY_METHODS: dict[str, str] = {
    "click": "click",
    "check": "check",
    "uncheck": "uncheck",
    "hover": "hover",
    "wait_for_selector": "wait_for_selector",
}
_SELECTOR_REQUIRED_ACTIONS: frozenset[str] = frozenset(
    (*_SELECTOR_ONLY_METHODS, "fill", "type", "select")
)
# ``@12-3f9ac1`` / ``#12-3f9ac1``; the code is optional only so a bare number gets a clear error.
_REF_RE = re.compile(r"^[@#](\d+)(?:-([0-9a-f]{6}))?$")


class ActionTargetChanged(Exception):
    """No element on the page matches the identity code of a reference."""


def _missing_code_error(number: str | int) -> ValueError:
    return ValueError(
        f"@{number} has no identity code; use the full reference from the page structure, "
        f"for example @{number}-3f9ac1"
    )


def _split_selector_value(rest: str) -> tuple[str, str] | None:
    """Split ``selector=value`` or ``selector:value``, returning ``None`` if no separator exists.

    Separators inside brackets, parentheses and quotes belong to the selector. ``=`` wins over
    ``:``, so that pseudo-classes such as ``li:nth-of-type(2)=x`` stay whole.
    """
    found: dict[str, int] = {}
    depth = 0
    quote = ""
    for index, char in enumerate(rest):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char in "[(":
            depth += 1
        elif char in "])":
            depth -= 1
        elif char in "=:" and depth <= 0:
            found.setdefault(char, index)
    cut = found.get("=", found.get(":"))
    if cut is None:
        return None
    return rest[:cut].strip(), rest[cut + 1 :].strip()


def parse_action(spec: str) -> PageAction:
    """Parse shorthand action strings like 'click:#btn', 'fill:#q=hello', 'fill?:#user:admin', 'wait:2s'.

    ``type?:...`` makes any action optional. A trailing ``?`` does so only for actions without
    a value, so that a value may end with a question mark.
    """
    spec = spec.strip()
    if spec.startswith("{"):
        import json as _json

        return PageAction.from_dict(_json.loads(spec))

    head, separator, rest = spec.partition(":")
    action_type = head.strip().lower()
    rest = rest.strip()
    optional = action_type.endswith("?")
    if optional:
        action_type = action_type[:-1].strip()
    if action_type not in VALID_ACTION_TYPES:
        raise ValueError(f"Unknown action type: {action_type!r}. Must be one of {sorted(VALID_ACTION_TYPES)}")
    if not separator:
        return PageAction(type=action_type, optional=optional)

    if action_type in _SELECTOR_ONLY_METHODS:
        if rest.endswith("?"):
            optional, rest = True, rest[:-1].strip()
        return PageAction(type=action_type, selector=rest, optional=optional)

    if action_type in {"fill", "type", "select"}:
        split = _split_selector_value(rest)
        selector, value = split if split is not None else (rest, "")
        return PageAction(type=action_type, selector=selector, value=value, optional=optional)

    if action_type == "press":
        split = _split_selector_value(rest)
        if split is not None:
            return PageAction(type=action_type, selector=split[0], value=split[1], optional=optional)
        return PageAction(type=action_type, selector=None, value=rest, optional=optional)

    return PageAction(type=action_type, value=rest, optional=optional)


def normalize_actions(
    raw_actions: Sequence[PageAction | dict[str, Any] | str] | None,
) -> list[PageAction]:
    """Normalize action inputs (PageAction instances, dicts, or shorthand strings) into PageActions."""
    if not raw_actions:
        return []
    normalized: list[PageAction] = []
    for item in raw_actions:
        if isinstance(item, PageAction):
            normalized.append(item)
        elif isinstance(item, dict):
            normalized.append(PageAction.from_dict(item))
        elif isinstance(item, str):
            normalized.append(parse_action(item))
        else:
            raise TypeError(f"Unsupported action type: {type(item).__name__}")
    for action in normalized:
        if action.type.lower() not in VALID_ACTION_TYPES:
            raise ValueError(f"Unknown action type: {action.type!r}. Must be one of {sorted(VALID_ACTION_TYPES)}")
        # Refused before any page is loaded. ``#12`` may be a literal id, so it waits for the page.
        selector = action.selector
        if isinstance(selector, int):
            raise _missing_code_error(selector)
        if isinstance(selector, str) and selector.strip().startswith("@") and selector.strip()[1:].isdigit():
            raise _missing_code_error(selector.strip()[1:])
    return normalized


async def resolve_selector(page: Any, selector: str | int | None) -> str | None:
    """Resolve a selector, translating ``@N-code`` references to the element with that code."""
    if selector is None:
        return None
    if isinstance(selector, int):
        raise _missing_code_error(selector)

    sel_str = str(selector).strip()
    match = _REF_RE.match(sel_str)
    if match is None:
        return sel_str
    number, code = match.groups()
    if sel_str.startswith("#") and await page.evaluate(
        "(id) => !!document.getElementById(id)", sel_str[1:]
    ):
        return f'[id="{sel_str[1:]}"]'
    if code is None:
        raise _missing_code_error(number)
    # Number again each time: an earlier action may have changed the page.
    await page.evaluate(_JS_TAG_INTERACTIVE_ELEMENTS)
    target = f'[data-pf-code="{code}"]'
    if not await page.evaluate("(s) => !!document.querySelector(s)", target):
        raise ActionTargetChanged(
            f"no element matches {sel_str}: the page no longer has the element the reference was made for"
        )
    return target


async def execute_page_actions(
    page: Any,
    actions: Sequence[PageAction],
    *,
    humanize: bool = False,
    default_timeout: float = 10.0,
    warnings: list[str] | None = None,
    network_activity: Callable[[], tuple[int, float]] | None = None,
) -> list[ActionResult]:
    """Execute a sequence of browser actions on page."""
    if warnings is None:
        warnings = []
    results: list[ActionResult] = []

    for idx, action in enumerate(actions, 1):
        start_t = time.perf_counter()
        target: str | None = None
        action_timeout = (action.timeout or default_timeout) * 1000  # ms for Playwright

        try:
            target = await resolve_selector(page, action.selector)

            if humanize:
                await asyncio.sleep(random.uniform(0.04, 0.12))

            action_type = action.type.lower()
            return_value: Any = None

            if action_type in _SELECTOR_REQUIRED_ACTIONS and not target:
                raise ValueError(f"{action_type} action requires a selector")

            if action_type in _SELECTOR_ONLY_METHODS:
                await getattr(page, _SELECTOR_ONLY_METHODS[action_type])(
                    target, timeout=action_timeout
                )

            elif action_type == "fill":
                val = "" if action.value is None else str(action.value)
                await page.fill(target, val, timeout=action_timeout)

            elif action_type == "type":
                val = "" if action.value is None else str(action.value)
                if humanize:
                    delay = random.uniform(25, 65)
                    await page.type(target, val, delay=delay, timeout=action_timeout)
                else:
                    await page.type(target, val, timeout=action_timeout)

            elif action_type == "press":
                key = str(action.value or "Enter")
                if target:
                    await page.press(target, key, timeout=action_timeout)
                else:
                    await page.keyboard.press(key)

            elif action_type == "select":
                val = action.value
                options = [str(val)] if isinstance(val, (str, int, float)) else [str(x) for x in val or []]
                await page.select_option(target, options, timeout=action_timeout)

            elif action_type == "wait":
                val = action.value if action.value is not None else 1.0
                delay_sec: float
                if isinstance(val, (int, float)):
                    delay_sec = float(val) / 1000.0 if float(val) >= 50.0 else float(val)
                else:
                    val_str = str(val).strip().lower()
                    if val_str.endswith("ms"):
                        delay_sec = float(val_str[:-2]) / 1000.0
                    elif val_str.endswith("s"):
                        delay_sec = float(val_str[:-1])
                    else:
                        num = float(val_str)
                        delay_sec = num / 1000.0 if num >= 50.0 else num
                await asyncio.sleep(max(0.0, delay_sec))

            elif action_type == "scroll":
                if target:
                    await page.locator(target).scroll_into_view_if_needed(timeout=action_timeout)
                elif action.value is not None:
                    val_str = str(action.value).strip().lower()
                    if val_str == "bottom":
                        await page.evaluate("() => window.scrollTo(0, document.body.scrollHeight)")
                    elif val_str == "top":
                        await page.evaluate("() => window.scrollTo(0, 0)")
                    elif val_str == "down":
                        await page.evaluate("() => window.scrollBy(0, window.innerHeight)")
                    elif val_str == "up":
                        await page.evaluate("() => window.scrollBy(0, -window.innerHeight)")
                    else:
                        try:
                            px = float(val_str)
                            await page.evaluate(f"() => window.scrollBy(0, {px})")
                        except ValueError:
                            pass
                else:
                    await page.evaluate("() => window.scrollBy(0, window.innerHeight)")

            elif action_type == "evaluate":
                expr = str(action.value or "")
                return_value = await page.evaluate(expr)

            else:
                raise ValueError(f"Unknown action type: {action_type!r}")

            # Post-action readiness wait on mutating actions
            if action_type in {"click", "fill", "type", "press", "select", "check", "uncheck", "evaluate"}:
                await wait_for_stability(
                    page,
                    timeout=min(2.0, default_timeout),
                    network_activity=network_activity,
                )

            duration_ms = round((time.perf_counter() - start_t) * 1000, 2)
            results.append(
                ActionResult(
                    index=idx,
                    type=action.type,
                    selector=str(action.selector) if action.selector is not None else None,
                    success=True,
                    duration_ms=duration_ms,
                    result=return_value,
                )
            )

        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_t) * 1000, 2)
            err_msg = str(exc)
            results.append(
                ActionResult(
                    index=idx,
                    type=action.type,
                    selector=str(action.selector) if action.selector is not None else None,
                    success=False,
                    duration_ms=duration_ms,
                    error=err_msg,
                )
            )
            if action.optional:
                warnings.append(
                    f"Optional action #{idx} ({action.type}) failed: {err_msg}"
                )
                logger.debug("Optional action #%d (%s) failed: %s", idx, action.type, exc)
            else:
                failure = TransportFailure(
                    FetchErrorInfo(
                        "action_target_changed" if isinstance(exc, ActionTargetChanged) else "action_failed",
                        f"Action #{idx} ({action.type}) failed: {err_msg}",
                        False,
                        type(exc).__name__,
                    )
                )
                setattr(failure, "actions_executed", results)
                raise failure from exc

    return results


def matches_xhr_pattern(url: str, pattern: bool | str | Sequence[str]) -> bool:
    """Return True if url matches capture_xhr pattern(s)."""
    if pattern is True:
        return True
    if not pattern:
        return False
    if isinstance(pattern, str):
        patterns = (
            [p.strip() for p in pattern.split(",") if p.strip()]
            if ("," in pattern and not pattern.startswith("re:"))
            else [pattern]
        )
    else:
        patterns = list(pattern)
    norm_url = url.lower()
    parsed_path = urlsplit(url).path.lower()
    for pat in patterns:
        if pat.startswith("re:"):
            import re

            if re.search(pat[3:], url):
                return True
            continue
        p = pat.lower()
        if p.startswith("/"):
            if fnmatch.fnmatch(parsed_path, p) or parsed_path.startswith(p):
                return True
        elif "*" in p or "?" in p:
            if fnmatch.fnmatch(norm_url, p):
                return True
        elif p in norm_url:
            return True
    return False
