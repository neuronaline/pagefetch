"""Run page parsing away from the event loop when a page is large."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any, TypeVar

_T = TypeVar("_T")

_OFF_LOOP_SIZE = 256 * 1024


async def run_parsing(size: int, func: Callable[..., _T], /, *args: Any, **kwargs: Any) -> _T:
    """Call *func*, in a thread when the page holds more than 256 KB.

    A parsed document must not be shared by two calls running at the same time.
    """
    if size <= _OFF_LOOP_SIZE:
        return func(*args, **kwargs)
    return await asyncio.to_thread(func, *args, **kwargs)
