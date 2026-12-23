"""Camoufox browser process, Xvfb, SSRF PAC policy, and idle-reaper runtime."""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import sys
import time
from typing import Any

from ..config import PageFetchConfig
from ..exceptions import TransportFailure
from ..models import FetchErrorInfo
from ..proxy.providers import ProxySettings
from ..solver.providers import SolverChain
from .virtual_display import XvfbDisplay, XvfbLaunchError, XvfbNotFound

logger = logging.getLogger("pagefetch.fetching.browser")

_BROWSER_START_TIMEOUT = 60.0
# How long new pages wait for the running ones before an old browser is used once more.
_RECYCLE_WAIT = 15.0

GEOIP_MISSING_WARNING = (
    "Proxy active but camoufox[geoip] is missing; browser timezone/locale do not match the proxy exit. "
    "Install: pip install 'camoufox[geoip]'"
)


def geoip_available() -> bool:
    """Return True when Camoufox can apply GeoIP: it enables GeoIP only if ``maxminddb`` imports.

    The camoufox 0.5.11 alias cannot resolve ``camoufox.geolocation``, so this mirrors the
    gate Camoufox itself uses rather than calling its ``geoip_allowed`` helper.
    """
    try:
        import maxminddb  # noqa: F401
    except Exception:
        return False
    return True


# Pre-connection Gecko PAC policy blocking loopback, RFC1918, link-local/metadata,
# CGNAT, multicast/reserved literals, and DNS-rebinding targets on all requests
# and internal 3xx redirect hops when running without an external proxy.
_SSRF_PAC_JS = """function FindProxyForURL(url, host) {
    var h = (host || "").toLowerCase().replace(/\\.$/, "");
    if (!h) return "DIRECT";
    if (h === "localhost" || h === "localhost.localdomain" || /\\.local$/.test(h)) {
        return "PROXY 0.0.0.0:1";
    }
    function badIp(ip) {
        var s = (ip || "").toLowerCase().replace(/^\\[|\\]$/g, "");
        if (!s) return false;
        if (s.indexOf("::ffff:") === 0) {
            var tail = s.substring(7);
            var hm = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
            if (hm) {
                var hi = parseInt(hm[1], 16), lo = parseInt(hm[2], 16);
                s = ((hi >> 8) & 255) + "." + (hi & 255) + "." + ((lo >> 8) & 255) + "." + (lo & 255);
            } else {
                s = tail;
            }
        }
        if (s.indexOf(":") !== -1) {
            return (
                s === "::" || s === "::1" ||
                /^f[cd][0-9a-f]{2}:/.test(s) ||
                /^fe[89ab][0-9a-f]:/.test(s) ||
                /^ff[0-9a-f]{2}:/.test(s)
            );
        }
        var m = /^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$/.exec(s);
        if (!m) return false;
        var a = +m[1], b = +m[2], c = +m[3], d = +m[4];
        if (a > 255 || b > 255 || c > 255 || d > 255) return false;
        return (
            a === 0 || a === 10 || a === 127 ||
            (a === 100 && b >= 64 && b <= 127) ||
            (a === 169 && b === 254) ||
            (a === 172 && b >= 16 && b <= 31) ||
            (a === 192 && b === 168) ||
            (a === 192 && b === 0 && (c === 0 || c === 2)) ||
            (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
            (a === 203 && b === 0 && c === 113) ||
            a >= 224
        );
    }
    if (badIp(h)) return "PROXY 0.0.0.0:1";
    try {
        var raw = (typeof dnsResolveEx === "function") ? dnsResolveEx(h) : dnsResolve(h);
        if (raw) {
            var parts = String(raw).split(";");
            for (var i = 0; i < parts.length; i++) {
                var cand = parts[i].replace(/^\\s+|\\s+$/g, "");
                if (cand && badIp(cand)) return "PROXY 0.0.0.0:1";
            }
        }
    } catch (_e) {}
    return "DIRECT";
}"""
_SSRF_PAC_B64 = base64.b64encode(_SSRF_PAC_JS.encode("ascii")).decode("ascii")


def _detect_os() -> str | None:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    return None


class BrowserRuntime:
    """Own one Camoufox process, its optional Xvfb display, idle reaper, and request rotation."""

    def __init__(
        self,
        config: PageFetchConfig,
        *,
        proxy: ProxySettings | None = None,
        solver_chain: SolverChain | None = None,
    ) -> None:
        self.config = config
        self.proxy = proxy
        self.solver_chain = solver_chain
        idle_ttl = config.idle_ttl
        self.idle_ttl = float(idle_ttl) if idle_ttl is not None and float(idle_ttl) > 0 else None
        self._request_count = 0
        self._manager: Any = None
        self._browser: Any = None
        self._start_lock = asyncio.Lock()
        self._active_count = 0
        self._needs_reset = False
        self._closed = False
        self._idle = asyncio.Event()
        self._idle.set()
        self._last_used = time.monotonic()
        self._idle_task: asyncio.Task[None] | None = None
        self._xvfb: XvfbDisplay | None = None

    @property
    def browser(self) -> Any:
        return self._browser

    @property
    def is_connected(self) -> bool:
        return self._browser is not None and bool(
            getattr(self._browser, "is_connected", lambda: True)()
        )

    def mark_needs_reset(self) -> None:
        self._needs_reset = True

    @property
    def _due_for_recycle(self) -> bool:
        return self._needs_reset or self._request_count >= self.config.max_requests

    def begin_request(self) -> None:
        """Track an active fetch synchronously on the single-threaded event loop."""
        self._cancel_idle_task()
        self._idle.clear()
        self._active_count += 1
        self._request_count += 1

    async def end_request(self) -> None:
        """Release an active fetch and reset or schedule idle reaping when idle."""
        self._active_count = max(0, self._active_count - 1)
        self._last_used = time.monotonic()
        if self._active_count == 0:
            self._idle.set()
            if self._due_for_recycle:
                await self.close_if_unused()
            else:
                self._schedule_idle_close()

    async def wait_for_recycle(self) -> None:
        """Before a new page: let the running ones finish when the browser is due for replacement."""
        deadline = time.monotonic() + _RECYCLE_WAIT
        while self._due_for_recycle:
            try:
                await asyncio.wait_for(self._idle.wait(), timeout=deadline - time.monotonic())
            except TimeoutError:
                return
            await self.close_if_unused()

    def _cancel_idle_task(self) -> None:
        task = self._idle_task
        self._idle_task = None
        if task is not None and not task.done():
            try:
                current = asyncio.current_task()
            except RuntimeError:
                current = None
            if task is not current:
                task.cancel()

    def _schedule_idle_close(self) -> None:
        self._cancel_idle_task()
        if self.idle_ttl is None or self.idle_ttl <= 0 or self._browser is None:
            return
        ttl = self.idle_ttl

        async def _reap_when_idle() -> None:
            try:
                await asyncio.sleep(ttl)
                if self._active_count > 0 or (time.monotonic() - self._last_used) < ttl * 0.95:
                    return
                logger.info("Closing idle Camoufox browser after %.1fs of inactivity", ttl)
                await self.close_if_unused()
            except asyncio.CancelledError:
                return
            except Exception as exc:
                logger.debug("Idle browser reaper error: %s", exc)

        try:
            self._idle_task = asyncio.get_running_loop().create_task(_reap_when_idle())
        except RuntimeError:
            pass

    def build_camoufox_options(self, host_os: str | None, use_xvfb: bool) -> dict[str, Any]:
        effective_proxy = self.proxy
        has_proxy = bool(effective_proxy and effective_proxy.url)
        custom_lang = self.config.accept_language != "en-US,en;q=0.5"
        primary_locale = self.config.accept_language.split(",")[0].split(";")[0].strip() or "en-US"
        firefox_prefs: dict[str, Any] = {
            "network.proxy.allow_hijacking_localhost": True,
            "network.proxy.failover_direct": False,
            # Engine-level prefetch and speculative connections (page JS cannot see these).
            "network.prefetch-next": False,
            "network.predictor.enabled": False,
            "network.http.speculative-parallel-limit": 0,
            # The video plugin download at start-up (0.6 MB) would be paid from the proxy quota.
            "media.gmp-manager.updateEnabled": False,
        }
        options: dict[str, Any] = {
            "headless": not use_xvfb,
            "humanize": self.config.humanize,
            "enable_cache": True,
            # The engine would report launch and block statistics to api.camoufox.com, outside the proxy.
            "telemetry": False,
            "block_webrtc": not has_proxy,
            "locale": primary_locale,
        }
        has_geoip = geoip_available()
        if has_proxy and effective_proxy is not None:
            if not has_geoip:
                logger.warning(GEOIP_MISSING_WARNING)
            options["geoip"] = has_geoip and not custom_lang
            browser_proxy = effective_proxy.browser_config()
            if browser_proxy:
                options["proxy"] = browser_proxy
        else:
            options["geoip"] = False
            if not self.config.allow_private_network:
                firefox_prefs["network.proxy.type"] = 2
                firefox_prefs["network.proxy.autoconfig_url"] = (
                    f"data:text/javascript;base64,{_SSRF_PAC_B64}"
                )
        options["firefox_user_prefs"] = firefox_prefs
        if self.config.block_images:
            options["block_images"] = True
            options["i_know_what_im_doing"] = True
        if self.solver_chain is not None and self.solver_chain.is_active:
            # Camoufox isolates Playwright scripts into a sandbox world by default;
            # enable opt-in "mw:" main-world evaluation so the challenge spy and
            # callback injector can observe/invoke page-world widget APIs.
            options["main_world_eval"] = True
        if host_os is not None:
            options["os"] = host_os
        # camoufox 0.5.11+ (camoucat engine) turns canvas noise on when the claimed GPU differs
        # from the host's; keep the stock canvas that pagefetch was measured with.
        options["canvas_noise"] = False
        browser_env = dict(os.environ)
        if use_xvfb and self._xvfb is not None:
            browser_env["DISPLAY"] = self._xvfb.display
            browser_env.pop("WAYLAND_DISPLAY", None)
            browser_env.pop("X_PRIVILEGED_WAYLAND_SOCKET", None)
            browser_env["GDK_BACKEND"] = "x11"
            browser_env["MOZ_ENABLE_WAYLAND"] = "0"
            options["virtual_display"] = self._xvfb.display
        options["env"] = browser_env
        return options

    async def start(self) -> None:
        """Start the browser if it is not running; installation and launch have separate limits."""
        async with self._start_lock:
            self._ensure_open()
            if self.is_connected:
                return

            from ..bootstrap import RuntimeBootstrapError, bootstrap_browser

            # An opted-in installation can take minutes and has its own limits.
            try:
                await bootstrap_browser()
            except RuntimeBootstrapError as exc:
                raise TransportFailure(
                    FetchErrorInfo("browser_bootstrap_error", str(exc), True, type(exc).__name__)
                ) from exc
            try:
                await asyncio.wait_for(self._launch(), timeout=_BROWSER_START_TIMEOUT)
            except TimeoutError as exc:
                raise TransportFailure(
                    FetchErrorInfo(
                        "browser_launch_error",
                        f"the browser did not start within {_BROWSER_START_TIMEOUT:g} seconds",
                        True,
                        type(exc).__name__,
                    )
                ) from exc
            # close() may have given up waiting during the launch: nobody else would stop it.
            if self._closed:
                await self._teardown_locked()
                self._ensure_open()

    def _ensure_open(self) -> None:
        if self._closed:
            raise TransportFailure(
                FetchErrorInfo("client_closed", "PageFetch client has been closed", False)
            )

    async def _launch(self) -> None:
        if self._manager is not None:
            try:
                await self._manager.__aexit__(None, None, None)
            except Exception:
                pass
            self._manager = None
        self._browser = None

        try:
            from camoufox.async_api import AsyncCamoufox

            host_os = _detect_os()
            use_xvfb = host_os == "linux"
            if use_xvfb and (self._xvfb is None or not self._xvfb.is_running):
                xvfb = XvfbDisplay()
                start_task = asyncio.create_task(asyncio.to_thread(xvfb.start))
                try:
                    await asyncio.shield(start_task)
                except asyncio.CancelledError:
                    try:
                        await asyncio.shield(start_task)
                    except Exception:  # noqa: BLE001 — teardown supersedes
                        pass
                    finally:
                        await asyncio.shield(asyncio.to_thread(xvfb.stop))
                    raise
                except XvfbNotFound as exc:
                    raise TransportFailure(
                        FetchErrorInfo("xvfb_missing", str(exc), False, "XvfbNotFound")
                    ) from exc
                except XvfbLaunchError as exc:
                    raise TransportFailure(
                        FetchErrorInfo("xvfb_launch_error", str(exc), True, "XvfbLaunchError")
                    ) from exc
                self._xvfb = xvfb

            options = self.build_camoufox_options(host_os, use_xvfb)
            self._manager = AsyncCamoufox(**options)
            self._browser = await self._manager.__aenter__()
        except TransportFailure:
            raise
        except BaseException as exc:
            if self._manager is not None:
                manager = self._manager
                self._manager = None
                try:
                    await asyncio.shield(manager.__aexit__(None, None, None))
                except BaseException:
                    pass
            self._browser = None
            if self._xvfb is not None:
                xvfb = self._xvfb
                self._xvfb = None
                try:
                    await asyncio.shield(asyncio.to_thread(xvfb.stop))
                except BaseException:
                    pass
            if not isinstance(exc, Exception):
                raise
            if type(exc).__name__ == "InvalidIP":
                # Camoufox's geoip lookup of the exit IP runs through the proxy: a 407 or a dead
                # proxy fails here, so report a non-retryable proxy error instead of a launch error.
                raise TransportFailure(
                    FetchErrorInfo(
                        "proxy_error",
                        "browser proxy did not return an exit IP (check proxy credentials and reachability)",
                        False,
                        type(exc).__name__,
                    )
                ) from exc
            raise TransportFailure(
                FetchErrorInfo(
                    "browser_launch_error",
                    "Camoufox could not be launched; ensure 'camoufox[geoip]' is installed "
                    "and run 'python -m camoufox fetch'",
                    True,
                    type(exc).__name__,
                )
            ) from exc
        self._needs_reset = False
        self._request_count = self._active_count

    async def _teardown_locked(self) -> None:
        """Shut down Camoufox and Xvfb while already holding ``_start_lock``."""
        self._needs_reset = False
        self._request_count = 0
        try:
            if self._manager is not None:
                manager = self._manager
                self._manager = None
                self._browser = None
                try:
                    await manager.__aexit__(None, None, None)
                except Exception:
                    pass
            elif self._browser is not None:
                browser = self._browser
                self._browser = None
                try:
                    await browser.close()
                except Exception:
                    pass
        finally:
            xvfb = self._xvfb
            self._xvfb = None
            if xvfb is not None:
                try:
                    await asyncio.shield(asyncio.to_thread(xvfb.stop))
                except BaseException:
                    pass

    async def close_if_unused(self) -> bool:
        """Close the browser unless a page is using it."""
        async with self._start_lock:
            if self._active_count > 0:
                return False
            self._cancel_idle_task()
            await self._teardown_locked()
            return True

    async def close(self) -> None:
        """Unconditionally stop the browser process and its Xvfb display; no later start."""
        self._closed = True
        async with self._start_lock:
            self._cancel_idle_task()
            await self._teardown_locked()
