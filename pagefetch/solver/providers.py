"""Zero-dependency JSON API v2 challenge solver providers and fallback chain."""

from __future__ import annotations

import asyncio
import json
import logging
import time
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from .models import (
    ChallengeContext,
    CustomSolverFn,
    SolverBudget,
    SolverError,
    SolverProvider,
    SolverSolution,
)

_LOGGER = logging.getLogger("pagefetch.solver")

CAPSOLVER_API_URL = "https://api.capsolver.com"
TWOCAPTCHA_API_URL = "https://api.2captcha.com"

_DEFAULT_HTTP_TIMEOUT = 15.0

_UNSUPPORTED_ERROR_CODES = frozenset({"ERROR_TASK_NOT_SUPPORTED"})
_NON_RETRYABLE_FALLBACK_CODES = frozenset(
    {
        "ERROR_TASK_NOT_SUPPORTED",
        "ERROR_ZERO_BALANCE",
        "ERROR_KEY_DOES_NOT_EXIST",
        "ERROR_NO_SLOT_AVAILABLE",
        "ERROR_CAPTCHA_UNSOLVABLE",
        "ERROR_SERVICE_UNAVAILABLE",
        "ERROR_PROXY_BANNED",
    }
)


def _format_capsolver_proxy(proxy_url: str | None) -> str | None:
    """Convert a URL proxy string into CapSolver's ``[scheme:]host:port[:user:pass]`` format."""
    if not proxy_url:
        return None
    try:
        parsed = urlsplit(proxy_url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not host or not port:
        return None
    scheme = (parsed.scheme or "http").lower()
    if scheme == "socks5h":
        scheme = "socks5"
    elif scheme == "socks4a":
        scheme = "socks4"
    prefix = f"{scheme}:" if scheme in {"https", "socks4", "socks5"} else ""
    base = f"{prefix}{host}:{port}"
    if parsed.username is not None:
        user = unquote(parsed.username)
        password = unquote(parsed.password or "")
        return f"{base}:{user}:{password}"
    return base


def _post_json_sync(url: str, payload: dict[str, Any], http_timeout: float) -> dict[str, Any]:
    """Perform a blocking JSON POST using stdlib urllib (never logs secret keys)."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "pagefetch-solver/1.0",
        },
        method="POST",
    )
    status_code: int | None = None
    try:
        with urllib.request.urlopen(req, timeout=http_timeout) as resp:
            status_code = getattr(resp, "status", 200)
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else ""
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed.get("errorId", 0) != 0:
                return parsed
        except (ValueError, TypeError):
            pass
        raise SolverError(
            f"solver HTTP {status_code} response from {urlsplit(url).netloc}",
            code=f"http_{status_code}",
            retryable=status_code >= 500 or status_code == 429,
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SolverError(
            f"solver transport error talking to {urlsplit(url).netloc}: {type(exc).__name__}",
            code="solver_transport_error",
            retryable=True,
        ) from None

    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        raise SolverError(
            f"solver returned invalid JSON (HTTP {status_code})",
            code="solver_invalid_json",
            retryable=False,
        ) from None
    if not isinstance(parsed, dict):
        raise SolverError(
            "solver returned non-object JSON payload",
            code="solver_invalid_json",
            retryable=False,
        )
    return parsed


class _JsonTaskClient:
    """Shared async createTask/getTaskResult client over stdlib ``urllib.request``."""

    def __init__(self, base_url: str, client_key: str, *, http_timeout: float = _DEFAULT_HTTP_TIMEOUT) -> None:
        self.base_url = base_url.rstrip("/")
        self._client_key = client_key
        self._http_timeout = http_timeout

    async def _post(self, endpoint: str, payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        req_timeout = min(self._http_timeout, max(timeout, 0.2))
        return await asyncio.to_thread(
            _post_json_sync,
            f"{self.base_url}{endpoint}",
            payload,
            req_timeout,
        )

    @staticmethod
    def _raise_if_error(data: dict[str, Any], provider_name: str) -> None:
        error_id = data.get("errorId", 0)
        if not error_id:
            return
        error_code = str(data.get("errorCode") or f"error_{error_id}")
        desc = str(data.get("errorDescription") or error_code)
        raise SolverError(
            f"{provider_name} error ({error_code}): {desc}",
            code=error_code,
            retryable=error_code not in _NON_RETRYABLE_FALLBACK_CODES,
            unsupported=error_code in _UNSUPPORTED_ERROR_CODES,
            provider=provider_name,
        )

    async def create_and_poll(
        self,
        provider_name: str,
        task: dict[str, Any],
        *,
        timeout: float,
        initial_delay: float,
        poll_interval: float,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        create_resp = await self._post(
            "/createTask",
            {"clientKey": self._client_key, "task": task},
            timeout=timeout,
        )
        self._raise_if_error(create_resp, provider_name)

        # Some CapSolver instant tasks return solution inline on createTask.
        if create_resp.get("status") == "ready" and isinstance(create_resp.get("solution"), dict):
            return create_resp["solution"]

        task_id = create_resp.get("taskId")
        if task_id is None:
            raise SolverError(
                f"{provider_name} createTask returned neither taskId nor solution",
                code="solver_missing_task_id",
                provider=provider_name,
            )

        wait_s = initial_delay
        consecutive_poll_errors = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SolverError(
                    f"{provider_name} timed out after {timeout:.1f}s waiting for solution",
                    code="solver_timeout",
                    retryable=True,
                    provider=provider_name,
                )
            await asyncio.sleep(min(wait_s, remaining))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SolverError(
                    f"{provider_name} timed out after {timeout:.1f}s waiting for solution",
                    code="solver_timeout",
                    retryable=True,
                    provider=provider_name,
                )
            try:
                poll_resp = await self._post(
                    "/getTaskResult",
                    {"clientKey": self._client_key, "taskId": task_id},
                    timeout=remaining,
                )
                self._raise_if_error(poll_resp, provider_name)
                consecutive_poll_errors = 0
            except SolverError as exc:
                # Tolerate brief transport/5xx hiccups while a paid task is still solving.
                if exc.retryable and consecutive_poll_errors < 2 and (deadline - time.monotonic()) > 1.0:
                    consecutive_poll_errors += 1
                    wait_s = poll_interval
                    continue
                raise

            status = str(poll_resp.get("status") or "").lower()
            if status == "ready":
                solution = poll_resp.get("solution")
                if not isinstance(solution, dict):
                    raise SolverError(
                        f"{provider_name} returned ready status without solution object",
                        code="solver_empty_solution",
                        provider=provider_name,
                    )
                return solution
            if status in {"failed", "error"}:
                raise SolverError(
                    f"{provider_name} task ended with status {status!r}",
                    code="solver_task_failed",
                    provider=provider_name,
                )
            wait_s = poll_interval


class CapSolverProvider:
    """CapSolver JSON API v2 provider."""

    name = "capsolver"

    def __init__(self, api_key: str, *, base_url: str = CAPSOLVER_API_URL) -> None:
        self._client = _JsonTaskClient(base_url, api_key)

    def supports(self, ctx: ChallengeContext) -> bool:
        if ctx.kind in {
            "recaptcha_v2",
            "recaptcha_v2_enterprise",
            "recaptcha_v3",
            "recaptcha_v3_enterprise",
            "turnstile",
            "hcaptcha",
        }:
            return bool(ctx.sitekey)
        if ctx.kind == "cloudflare_challenge":
            return _format_capsolver_proxy(ctx.proxy_url) is not None
        return False

    def _build_task(self, ctx: ChallengeContext) -> dict[str, Any]:
        if ctx.kind == "recaptcha_v2":
            task: dict[str, Any] = {
                "type": "ReCaptchaV2TaskProxyLess",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "isInvisible": ctx.is_invisible,
            }
            if ctx.action:
                task["pageAction"] = ctx.action
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            if ctx.enterprise_payload and ctx.enterprise_payload.get("s"):
                task["recaptchaDataSValue"] = str(ctx.enterprise_payload["s"])
            return task

        if ctx.kind == "recaptcha_v2_enterprise":
            task = {
                "type": "ReCaptchaV2EnterpriseTaskProxyLess",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "isInvisible": ctx.is_invisible,
            }
            if ctx.action:
                task["pageAction"] = ctx.action
            if ctx.enterprise_payload:
                task["enterprisePayload"] = ctx.enterprise_payload
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            return task

        if ctx.kind == "recaptcha_v3":
            task = {
                "type": "ReCaptchaV3TaskProxyLess",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
            }
            if ctx.action:
                task["pageAction"] = ctx.action
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            return task

        if ctx.kind == "recaptcha_v3_enterprise":
            task = {
                "type": "ReCaptchaV3EnterpriseTaskProxyLess",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
            }
            if ctx.action:
                task["pageAction"] = ctx.action
            if ctx.enterprise_payload:
                task["enterprisePayload"] = ctx.enterprise_payload
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            return task

        if ctx.kind == "turnstile":
            task = {
                "type": "AntiTurnstileTaskProxyLess",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
            }
            metadata: dict[str, str] = {}
            if ctx.action:
                metadata["action"] = ctx.action
            if ctx.cdata:
                metadata["cdata"] = ctx.cdata
            if metadata:
                task["metadata"] = metadata
            return task

        if ctx.kind == "hcaptcha":
            task = {
                "type": "HCaptchaTaskProxyLess",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "isInvisible": ctx.is_invisible,
            }
            if ctx.enterprise_payload:
                task["enterprisePayload"] = ctx.enterprise_payload
            return task

        if ctx.kind == "cloudflare_challenge":
            proxy_str = _format_capsolver_proxy(ctx.proxy_url)
            if not proxy_str:
                raise SolverError(
                    "capsolver AntiCloudflareTask requires a configured proxy",
                    code="missing_proxy",
                    unsupported=True,
                    provider=self.name,
                )
            task = {
                "type": "AntiCloudflareTask",
                "websiteURL": ctx.url,
                "proxy": proxy_str,
            }
            if ctx.html:
                task["html"] = ctx.html
            if ctx.user_agent:
                task["userAgent"] = ctx.user_agent
            return task

        raise SolverError(
            f"capsolver does not support challenge kind {ctx.kind!r}",
            code="ERROR_TASK_NOT_SUPPORTED",
            unsupported=True,
            provider=self.name,
        )

    async def solve(self, ctx: ChallengeContext, *, timeout: float) -> SolverSolution:
        task = self._build_task(ctx)
        sol = await self._client.create_and_poll(
            self.name,
            task,
            timeout=timeout,
            initial_delay=2.0,
            poll_interval=3.0,
        )
        if ctx.kind == "cloudflare_challenge":
            cookies = sol.get("cookies")
            if not cookies:
                raise SolverError(
                    "capsolver AntiCloudflareTask returned no cookies",
                    code="solver_empty_solution",
                    provider=self.name,
                )
            return SolverSolution(
                provider=self.name,
                cookies=cookies,
                user_agent=sol.get("userAgent"),
            )

        token = sol.get("gRecaptchaResponse") or sol.get("token")
        if not token or not isinstance(token, str):
            raise SolverError(
                f"capsolver returned empty token for {ctx.kind}",
                code="solver_empty_solution",
                provider=self.name,
            )
        return SolverSolution(provider=self.name, token=token)


class TwoCaptchaProvider:
    """2Captcha JSON API v2 provider."""

    name = "2captcha"

    def __init__(self, api_key: str, *, base_url: str = TWOCAPTCHA_API_URL) -> None:
        self._client = _JsonTaskClient(base_url, api_key)

    def supports(self, ctx: ChallengeContext) -> bool:
        if ctx.kind in {
            "recaptcha_v2",
            "recaptcha_v2_enterprise",
            "recaptcha_v3",
            "recaptcha_v3_enterprise",
            "turnstile",
            "hcaptcha",
        }:
            return bool(ctx.sitekey)
        if ctx.kind == "cloudflare_challenge":
            return bool(ctx.sitekey and (ctx.cdata or ctx.pagedata))
        return False

    def _build_task(self, ctx: ChallengeContext) -> dict[str, Any]:
        if ctx.kind == "recaptcha_v2":
            task: dict[str, Any] = {
                "type": "RecaptchaV2TaskProxyless",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "isInvisible": ctx.is_invisible,
            }
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            if ctx.enterprise_payload and ctx.enterprise_payload.get("s"):
                task["recaptchaDataSValue"] = str(ctx.enterprise_payload["s"])
            return task

        if ctx.kind == "recaptcha_v2_enterprise":
            task = {
                "type": "RecaptchaV2EnterpriseTaskProxyless",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "isInvisible": ctx.is_invisible,
            }
            if ctx.enterprise_payload:
                task["enterprisePayload"] = ctx.enterprise_payload
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            if ctx.user_agent:
                task["userAgent"] = ctx.user_agent
            return task

        if ctx.kind == "recaptcha_v3":
            task = {
                "type": "RecaptchaV3TaskProxyless",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "minScore": 0.7,
            }
            if ctx.action:
                task["pageAction"] = ctx.action
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            return task

        if ctx.kind == "recaptcha_v3_enterprise":
            task = {
                "type": "RecaptchaV3TaskProxyless",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "minScore": 0.7,
                "isEnterprise": True,
            }
            if ctx.action:
                task["pageAction"] = ctx.action
            if ctx.api_domain:
                task["apiDomain"] = ctx.api_domain
            if ctx.enterprise_payload:
                task["enterprisePayload"] = ctx.enterprise_payload
            return task

        if ctx.kind in {"turnstile", "cloudflare_challenge"}:
            if not ctx.sitekey:
                raise SolverError(
                    "2captcha TurnstileTaskProxyless requires sitekey",
                    code="ERROR_TASK_NOT_SUPPORTED",
                    unsupported=True,
                    provider=self.name,
                )
            task = {
                "type": "TurnstileTaskProxyless",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
            }
            if ctx.action:
                task["action"] = ctx.action
            if ctx.cdata:
                task["data"] = ctx.cdata
            if ctx.pagedata:
                task["pagedata"] = ctx.pagedata
            if ctx.user_agent:
                task["userAgent"] = ctx.user_agent
            return task

        if ctx.kind == "hcaptcha":
            task = {
                "type": "HCaptchaTaskProxyless",
                "websiteURL": ctx.url,
                "websiteKey": ctx.sitekey,
                "isInvisible": ctx.is_invisible,
            }
            if ctx.enterprise_payload and ctx.enterprise_payload.get("rqdata"):
                task["data"] = str(ctx.enterprise_payload["rqdata"])
            return task

        raise SolverError(
            f"2captcha does not support challenge kind {ctx.kind!r}",
            code="ERROR_TASK_NOT_SUPPORTED",
            unsupported=True,
            provider=self.name,
        )

    async def solve(self, ctx: ChallengeContext, *, timeout: float) -> SolverSolution:
        task = self._build_task(ctx)
        sol = await self._client.create_and_poll(
            self.name,
            task,
            timeout=timeout,
            initial_delay=3.0,
            poll_interval=5.0,
        )
        token = sol.get("gRecaptchaResponse") or sol.get("token")
        if not token or not isinstance(token, str):
            raise SolverError(
                f"2captcha returned empty token for {ctx.kind}",
                code="solver_empty_solution",
                provider=self.name,
            )
        return SolverSolution(
            provider=self.name,
            token=token,
            user_agent=sol.get("userAgent"),
        )


@dataclass(slots=True)
class SolverChain:
    """Ordered challenge solver orchestrator with fallback and budget control."""

    providers: tuple[SolverProvider, ...] = ()
    custom_solver: CustomSolverFn | None = None
    timeout: float = 120.0
    budget: SolverBudget = field(default_factory=lambda: SolverBudget(None))
    auto_prefer_2captcha_pagedata: bool = True

    @property
    def is_active(self) -> bool:
        return bool(self.providers or self.custom_solver is not None)

    def _ordered_providers(self, ctx: ChallengeContext) -> Iterable[SolverProvider]:
        if (
            self.auto_prefer_2captcha_pagedata
            and ctx.kind in {"turnstile", "cloudflare_challenge"}
            and ctx.pagedata
            and len(self.providers) > 1
        ):
            prioritized = [p for p in self.providers if p.name == "2captcha"]
            rest = [p for p in self.providers if p.name != "2captcha"]
            return (*prioritized, *rest)
        return self.providers

    async def solve(self, ctx: ChallengeContext) -> tuple[SolverSolution, str | None]:
        """Try custom hook then configured providers in order within one shared timeout.

        Returns ``(solution, first_failed_provider)`` or raises :class:`SolverError`.
        """
        deadline = time.monotonic() + self.timeout
        first_failed: str | None = None
        last_error: SolverError | None = None

        if self.custom_solver is not None:
            if not await self.budget.try_reserve():
                raise SolverError(
                    "max_solver_calls budget exhausted",
                    code="solver_budget_exhausted",
                    provider="none",
                )
            try:
                remaining = max(0.1, deadline - time.monotonic())
                raw_sol = await asyncio.wait_for(self.custom_solver(ctx), timeout=remaining)
                if raw_sol is not None:
                    if isinstance(raw_sol, str):
                        if raw_sol.strip():
                            return SolverSolution(provider="custom", token=raw_sol.strip()), None
                    elif isinstance(raw_sol, SolverSolution) and (raw_sol.token or raw_sol.cookies):
                        return raw_sol, None
                # Hook declined to solve (returned None/empty): release budget and continue chain.
                await self.budget.release()
            except TimeoutError:
                first_failed = "custom"
                last_error = SolverError(
                    f"custom_solver timed out after {self.timeout:.1f}s",
                    code="solver_timeout",
                    retryable=True,
                    provider="custom",
                )
                _LOGGER.warning("custom_solver timed out for %s; trying next provider", ctx.url)
            except Exception as exc:
                first_failed = "custom"
                last_error = SolverError(
                    f"custom_solver failed: {exc}",
                    code="custom_solver_error",
                    provider="custom",
                )
                _LOGGER.warning("custom_solver failed (%s); trying next provider", exc)

        for provider in self._ordered_providers(ctx):
            if not provider.supports(ctx):
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if not await self.budget.try_reserve():
                if last_error is not None:
                    _LOGGER.warning(
                        "Skipping fallback to %s for %s: max_solver_calls budget exhausted",
                        provider.name,
                        ctx.url,
                    )
                    break
                raise SolverError(
                    "max_solver_calls budget exhausted",
                    code="solver_budget_exhausted",
                    provider="none",
                )
            try:
                sol = await provider.solve(ctx, timeout=remaining)
                if first_failed is not None:
                    _LOGGER.info(
                        "Solver %s succeeded for %s (%s) after fallback from %s",
                        sol.provider,
                        ctx.url,
                        ctx.kind,
                        first_failed,
                    )
                else:
                    _LOGGER.info("Solver %s succeeded for %s (%s)", sol.provider, ctx.url, ctx.kind)
                return sol, first_failed
            except SolverError as exc:
                if exc.unsupported:
                    await self.budget.release()
                if first_failed is None:
                    first_failed = provider.name
                    fallback_src = None
                else:
                    fallback_src = first_failed if first_failed != provider.name else None
                last_error = SolverError(
                    str(exc),
                    code=exc.code,
                    retryable=exc.retryable,
                    unsupported=exc.unsupported,
                    provider=exc.provider or provider.name,
                    fallback_from=fallback_src,
                )
                _LOGGER.warning(
                    "Solver %s failed for %s (%s): %s",
                    provider.name,
                    ctx.url,
                    ctx.kind,
                    exc,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if first_failed is None:
                    first_failed = provider.name
                    fallback_src = None
                else:
                    fallback_src = first_failed if first_failed != provider.name else None
                last_error = SolverError(
                    f"{provider.name} unexpected error: {exc}",
                    provider=provider.name,
                    fallback_from=fallback_src,
                )
                _LOGGER.warning(
                    "Solver %s raised unexpected error for %s: %s",
                    provider.name,
                    ctx.url,
                    exc,
                )

        if last_error is not None:
            raise last_error
        raise SolverError(
            f"no configured solver supports challenge kind {ctx.kind!r}",
            code="solver_unsupported",
            unsupported=True,
            provider="none",
        )
