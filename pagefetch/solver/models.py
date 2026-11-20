"""Internal models, protocols, and budget control for challenge solvers."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

ChallengeKind = Literal[
    "recaptcha_v2",
    "recaptcha_v2_enterprise",
    "recaptcha_v3",
    "recaptcha_v3_enterprise",
    "turnstile",
    "cloudflare_challenge",
    "hcaptcha",
    "unknown",
]


@dataclass(slots=True, frozen=True)
class ChallengeContext:
    """Extracted metadata describing an active challenge on a live browser page."""

    kind: ChallengeKind
    url: str
    sitekey: str | None = None
    action: str | None = None
    is_invisible: bool = False
    is_enterprise: bool = False
    api_domain: str | None = None
    enterprise_payload: dict[str, Any] | None = None
    cdata: str | None = None
    pagedata: str | None = None
    user_agent: str | None = None
    proxy_url: str | None = None
    html: str | None = None
    callback_name: str | None = None


@dataclass(slots=True, frozen=True)
class SolverSolution:
    """Result returned by a challenge solver provider or custom hook."""

    provider: str
    token: str | None = None
    cookies: dict[str, str] | list[dict[str, Any]] | None = None
    user_agent: str | None = None


CustomSolverFn = Callable[[ChallengeContext], Awaitable[SolverSolution | str | None]]


class SolverError(RuntimeError):
    """Structured error raised by a solver provider during task execution."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "solver_error",
        retryable: bool = False,
        unsupported: bool = False,
        provider: str | None = None,
        fallback_from: str | None = None,
    ) -> None:
        self.code = code
        self.retryable = retryable
        self.unsupported = unsupported
        self.provider = provider
        self.fallback_from = fallback_from
        super().__init__(message)


class SolverProvider(Protocol):
    """Protocol implemented by built-in external challenge solver providers."""

    name: str

    def supports(self, ctx: ChallengeContext) -> bool:
        """Return True if this provider can attempt to solve *ctx*."""
        ...

    async def solve(self, ctx: ChallengeContext, *, timeout: float) -> SolverSolution:
        """Submit and poll a challenge task until completion or raise :class:`SolverError`."""
        ...


class SolverBudget:
    """Asyncio-safe client-wide call counter for paid/custom solver invocations."""

    def __init__(self, limit: int | None) -> None:
        self.limit = limit
        self._used = 0
        self._lock = asyncio.Lock()

    @property
    def used(self) -> int:
        return self._used

    async def try_reserve(self) -> bool:
        """Atomically reserve one call slot if within ``limit``."""
        if self.limit is None:
            async with self._lock:
                self._used += 1
            return True
        async with self._lock:
            if self._used >= self.limit:
                return False
            self._used += 1
            return True

    async def release(self) -> None:
        """Return an unused reservation (e.g. when a provider skips an unsupported task)."""
        async with self._lock:
            if self._used > 0:
                self._used -= 1
