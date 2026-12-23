"""Challenge solver subpackage and configuration resolver."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

from ..exceptions import SolverConfigurationError
from .models import (
    ChallengeContext,
    ChallengeKind,
    CustomSolverFn,
    SolverBudget,
    SolverError,
    SolverProvider,
    SolverSolution,
)
from .providers import CapSolverProvider, SolverChain, TwoCaptchaProvider

if TYPE_CHECKING:
    from ..config import PageFetchConfig

_PROVIDER_ENV_VARS: dict[str, str] = {
    "capsolver": "CAPSOLVER_API_KEY",
    "2captcha": "TWOCAPTCHA_API_KEY",
}


def _build_provider(name: str, api_key: str) -> SolverProvider:
    if name == "capsolver":
        return CapSolverProvider(api_key)
    if name == "2captcha":
        return TwoCaptchaProvider(api_key)
    raise SolverConfigurationError(f"unknown solver provider: {name!r}")


def resolve_solver_chain(config: PageFetchConfig) -> SolverChain:
    """Resolve active :class:`SolverChain` from ``PageFetchConfig`` and env keys.

    - ``solver=None`` (the default) uses no paid provider; only a ``custom_solver`` runs.
    - ``solver="none"`` disables challenge solving unconditionally.
    - ``solver="auto"`` activates whichever of ``capsolver`` -> ``2captcha`` have
      non-empty env keys; silently inactive when neither is set.
    - Explicit provider names/lists fail fast with :class:`SolverConfigurationError`
      when any explicitly requested provider lacks its env key.
    """
    budget = SolverBudget(config.max_solver_calls)
    spec = config.solver
    if spec == "none":
        return SolverChain(providers=(), custom_solver=None, timeout=float(config.solver_timeout), budget=budget)

    providers: list[SolverProvider] = []
    if spec is None:
        return SolverChain(
            providers=(), custom_solver=config.custom_solver, timeout=float(config.solver_timeout), budget=budget
        )
    if spec == "auto":
        for name in ("capsolver", "2captcha"):
            key = os.getenv(_PROVIDER_ENV_VARS[name], "").strip()
            if key:
                providers.append(_build_provider(name, key))
        return SolverChain(
            providers=tuple(providers),
            custom_solver=config.custom_solver,
            timeout=float(config.solver_timeout),
            budget=budget,
            auto_prefer_2captcha_pagedata=True,
        )

    names = (spec,) if isinstance(spec, str) else tuple(spec)
    missing: list[str] = []
    for name in names:
        env_var = _PROVIDER_ENV_VARS.get(name)
        if not env_var:
            raise SolverConfigurationError(f"unknown solver provider: {name!r}")
        key = os.getenv(env_var, "").strip()
        if not key:
            missing.append(f"{name} ({env_var})")
        else:
            providers.append(_build_provider(name, key))
    if missing:
        raise SolverConfigurationError(
            f"solver provider(s) missing required API key env var(s): {', '.join(missing)}"
        )

    return SolverChain(
        providers=tuple(providers),
        custom_solver=config.custom_solver,
        timeout=float(config.solver_timeout),
        budget=budget,
        auto_prefer_2captcha_pagedata=False,
    )


__all__ = [
    "CapSolverProvider",
    "ChallengeContext",
    "ChallengeKind",
    "CustomSolverFn",
    "SolverBudget",
    "SolverChain",
    "SolverError",
    "SolverProvider",
    "SolverSolution",
    "TwoCaptchaProvider",
    "resolve_solver_chain",
]
