"""Live Camoufox page bridge for challenge extraction, token/cookie injection, and verification."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ..cookies import cookies_to_playwright
from ..fetching.readiness import PageMetrics, in_page_metrics, wait_for_stability
from ..processing.challenges import detect_challenge_provider
from ..processing.detector import analyze_html
from .models import ChallengeContext, ChallengeKind, SolverSolution

_LOGGER = logging.getLogger("pagefetch.solver.bridge")

_JS_RESOLVE_GLOBAL_FN = r"""    const resolveGlobalFn = (name) => {
        if (typeof name !== "string" || !name) return null;
        let cur = window;
        for (const part of name.split(".")) {
            if (cur == null) return null;
            cur = cur[part];
        }
        return typeof cur === "function" ? cur : null;
    };"""

_JS_FORM_HELPERS = r"""    const findEnclosingForm = (spy) => {
        const fieldEl = document.querySelector(
            'input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], ' +
            'textarea[name="g-recaptcha-response"], [name="h-captcha-response"]'
        );
        return (
            (spy && spy.container && spy.container.closest ? spy.container.closest("form") : null) ||
            (fieldEl && fieldEl.closest ? fieldEl.closest("form") : null) ||
            document.querySelector("form#challenge-form, form[action*='validateCaptcha' i]")
        );
    };

    const submitForm = (form) => {
        if (!form) return false;
        try {
            if (typeof form.requestSubmit === "function") {
                try {
                    form.requestSubmit();
                    return true;
                } catch (_err) {
                    form.submit();
                    return true;
                }
            }
            form.submit();
            return true;
        } catch (_e) {
            return false;
        }
    };"""

# Injected before navigation only when a solver chain is active.
# Uses non-enumerable Symbol storage and lazy method traps so two-stage library
# loaders (e.g. Google reCAPTCHA attaching .render/.execute after stubbing
# window.grecaptcha = {}) are captured without polluting Object.keys(window).
PASSIVE_CHALLENGE_SPY_JS = r"""
(() => {
    const SPY_SYM = Symbol.for("__pf_chl_spy_v1");
    const WRAPPED_SYM = Symbol.for("__pf_wrapped_v1");
    if (window[SPY_SYM]) return;

__RESOLVE_GLOBAL_FN__

    const state = {
        captured: null,
        callback: null,
        callbackName: null,
        container: null,
        snapshot() {
            if (!state.captured) return null;
            return {
                kind: state.captured.kind || null,
                sitekey: state.captured.sitekey || null,
                action: state.captured.action || null,
                isInvisible: Boolean(state.captured.isInvisible),
                isEnterprise: Boolean(state.captured.isEnterprise),
                cdata: state.captured.cdata || null,
                pagedata: state.captured.pagedata || null,
                enterprisePayload: state.captured.enterprisePayload || null,
                callbackName: state.callbackName || null,
            };
        },
        invoke(token) {
            const fn = typeof state.callback === "function"
                ? state.callback
                : resolveGlobalFn(state.callbackName);
            if (typeof fn !== "function") return false;
            try {
                fn(token);
                return true;
            } catch (_err) {
                return false;
            }
        },
    };

    try {
        Object.defineProperty(window, SPY_SYM, {
            value: state,
            enumerable: false,
            configurable: false,
            writable: false,
        });
    } catch (_e) {
        return;
    }

    const resolveContainer = (c) => {
        if (!c) return null;
        if (typeof c === "string") {
            try { return document.querySelector(c); } catch (_e) { return null; }
        }
        return c;
    };

    const recordCallback = (cb) => {
        state.callback = typeof cb === "function" ? cb : null;
        state.callbackName = typeof cb === "string" && cb ? cb : null;
    };

    const wrapMethod = (obj, methodName, makeWrapper) => {
        const desc = Object.getOwnPropertyDescriptor(obj, methodName);
        if (desc && !desc.configurable) {
            if (typeof obj[methodName] === "function" && desc.writable) {
                obj[methodName] = makeWrapper(obj[methodName]);
            }
            return;
        }
        let fn = typeof obj[methodName] === "function"
            ? makeWrapper(obj[methodName])
            : obj[methodName];
        try {
            Object.defineProperty(obj, methodName, {
                configurable: true,
                enumerable: fn !== undefined,
                get() { return fn; },
                set(v) { fn = typeof v === "function" ? makeWrapper(v) : v; },
            });
        } catch (_e) {}
    };

    const markWrapped = (obj) => {
        try {
            Object.defineProperty(obj, WRAPPED_SYM, {
                value: true,
                enumerable: false,
                configurable: false,
                writable: false,
            });
        } catch (_e) {}
    };

    const wrapTurnstile = (ts) => {
        if (!ts || typeof ts !== "object" || ts[WRAPPED_SYM]) return ts;
        wrapMethod(ts, "render", (origRender) => function (container, opts) {
            try {
                if (opts && typeof opts === "object") {
                    state.captured = {
                        kind: "turnstile",
                        sitekey: opts.sitekey || null,
                        action: opts.action || null,
                        isInvisible: opts.execution === "execute" || opts.size === "invisible",
                        isEnterprise: false,
                        cdata: opts.cData || null,
                        pagedata: opts.chlPageData || null,
                        enterprisePayload: null,
                    };
                    recordCallback(opts.callback);
                    state.container = resolveContainer(container);
                }
            } catch (_e) {}
            return origRender.apply(this, arguments);
        });
        markWrapped(ts);
        return ts;
    };

    const wrapGrecaptchaObj = (obj, isEnterprise) => {
        if (!obj || typeof obj !== "object" || obj[WRAPPED_SYM]) return obj;
        wrapMethod(obj, "render", (origRender) => function (container, opts) {
            try {
                if (opts && typeof opts === "object") {
                    state.captured = {
                        kind: isEnterprise ? "recaptcha_v2_enterprise" : "recaptcha_v2",
                        sitekey: opts.sitekey || null,
                        action: opts.action || null,
                        isInvisible: opts.size === "invisible",
                        isEnterprise: Boolean(isEnterprise),
                        cdata: null,
                        pagedata: null,
                        enterprisePayload: opts.s ? { s: String(opts.s) } : null,
                    };
                    recordCallback(opts.callback);
                    state.container = resolveContainer(container);
                }
            } catch (_e) {}
            return origRender.apply(this, arguments);
        });
        wrapMethod(obj, "execute", (origExecute) => function (arg1, arg2) {
            try {
                if (typeof arg1 === "string" && arg1.length > 10) {
                    state.captured = {
                        kind: isEnterprise ? "recaptcha_v3_enterprise" : "recaptcha_v3",
                        sitekey: arg1,
                        action: (arg2 && typeof arg2 === "object" && arg2.action) ? String(arg2.action) : null,
                        isInvisible: true,
                        isEnterprise: Boolean(isEnterprise),
                        cdata: null,
                        pagedata: null,
                        enterprisePayload: (arg2 && typeof arg2 === "object" && arg2.s) ? { s: String(arg2.s) } : null,
                    };
                    recordCallback(null);
                    state.container = null;
                }
            } catch (_e) {}
            return origExecute.apply(this, arguments);
        });
        markWrapped(obj);
        return obj;
    };

    const wrapGrecaptchaRoot = (gr) => {
        if (!gr || typeof gr !== "object" || gr[WRAPPED_SYM]) return gr;
        wrapGrecaptchaObj(gr, false);
        const desc = Object.getOwnPropertyDescriptor(gr, "enterprise");
        if (!desc || desc.configurable) {
            let entVal = gr.enterprise ? wrapGrecaptchaObj(gr.enterprise, true) : undefined;
            try {
                Object.defineProperty(gr, "enterprise", {
                    configurable: true,
                    enumerable: entVal !== undefined,
                    get() { return entVal; },
                    set(v) { entVal = wrapGrecaptchaObj(v, true); },
                });
            } catch (_e) {}
        } else if (gr.enterprise) {
            wrapGrecaptchaObj(gr.enterprise, true);
        }
        return gr;
    };

    const wrapHcaptcha = (hc) => {
        if (!hc || typeof hc !== "object" || hc[WRAPPED_SYM]) return hc;
        wrapMethod(hc, "render", (origRender) => function (container, opts) {
            try {
                if (opts && typeof opts === "object") {
                    state.captured = {
                        kind: "hcaptcha",
                        sitekey: opts.sitekey || null,
                        action: null,
                        isInvisible: opts.size === "invisible",
                        isEnterprise: false,
                        cdata: null,
                        pagedata: null,
                        enterprisePayload: opts.rqdata ? { rqdata: String(opts.rqdata) } : null,
                    };
                    recordCallback(opts.callback);
                    state.container = resolveContainer(container);
                }
            } catch (_e) {}
            return origRender.apply(this, arguments);
        });
        markWrapped(hc);
        return hc;
    };

    const installTrap = (propName, wrapperFn) => {
        const desc = Object.getOwnPropertyDescriptor(window, propName);
        if (desc && !desc.configurable) {
            if (window[propName]) wrapperFn(window[propName]);
            return;
        }
        let current = window[propName];
        if (current) current = wrapperFn(current);
        try {
            Object.defineProperty(window, propName, {
                configurable: true,
                enumerable: false,
                get() { return current; },
                set(val) { current = wrapperFn(val); },
            });
        } catch (_e) {}
    };

    installTrap("turnstile", wrapTurnstile);
    installTrap("grecaptcha", wrapGrecaptchaRoot);
    installTrap("hcaptcha", wrapHcaptcha);
})();
""".replace("__RESOLVE_GLOBAL_FN__", _JS_RESOLVE_GLOBAL_FN)

_JS_DOM_PROBE = """
() => {
    const spy = window[Symbol.for("__pf_chl_spy_v1")];
    const readAttr = (el, name) => (el ? (el.getAttribute(name) || null) : null);

    const tsEl = document.querySelector(".cf-turnstile[data-sitekey], [data-sitekey][class*='turnstile']");
    const rcEl = document.querySelector(".g-recaptcha[data-sitekey], [data-sitekey][class*='recaptcha']");
    const hcEl = document.querySelector(".h-captcha[data-sitekey], [data-sitekey][class*='hcaptcha']");

    const iframes = Array.from(document.querySelectorAll("iframe[src]"))
        .map((el) => el.getAttribute("src") || "")
        .filter((s) => /recaptcha|turnstile|challenges\\.cloudflare\\.com|hcaptcha\\.com/i.test(s))
        .slice(0, 12);

    const scripts = Array.from(document.querySelectorAll("script[src]"))
        .map((el) => el.getAttribute("src") || "")
        .filter((s) => /recaptcha|challenges\\.cloudflare\\.com|hcaptcha\\.com/i.test(s))
        .slice(0, 12);

    return {
        spy: spy && typeof spy.snapshot === "function" ? spy.snapshot() : null,
        url: window.location.href,
        ua: navigator.userAgent || null,
        turnstile: tsEl ? {
            sitekey: readAttr(tsEl, "data-sitekey"),
            action: readAttr(tsEl, "data-action"),
            cdata: readAttr(tsEl, "data-cdata"),
            callback: readAttr(tsEl, "data-callback"),
        } : null,
        recaptcha: rcEl ? {
            sitekey: readAttr(rcEl, "data-sitekey"),
            action: readAttr(rcEl, "data-action"),
            s: readAttr(rcEl, "data-s"),
            size: readAttr(rcEl, "data-size"),
            callback: readAttr(rcEl, "data-callback"),
        } : null,
        hcaptcha: hcEl ? {
            sitekey: readAttr(hcEl, "data-sitekey"),
            size: readAttr(hcEl, "data-size"),
            callback: readAttr(hcEl, "data-callback"),
        } : null,
        iframes,
        scripts,
    };
}
"""

_JS_INJECT_TOKEN = r"""
({ token, callbackName }) => {
__RESOLVE_GLOBAL_FN__

__FORM_HELPERS__

    let injected = 0;
    const setField = (el) => {
        if (!el) return;
        try {
            el.value = token;
            if (el.tagName === "TEXTAREA") el.textContent = token;
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
            injected += 1;
        } catch (_e) {}
    };

    document
        .querySelectorAll(
            'textarea[name="g-recaptcha-response"], textarea[id^="g-recaptcha-response"], ' +
            'input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], ' +
            '[name="h-captcha-response"], textarea[id^="h-captcha-response"]'
        )
        .forEach(setField);

    let callbackInvoked = false;

    const spy = window[Symbol.for("__pf_chl_spy_v1")];
    if (spy && typeof spy.invoke === "function") {
        callbackInvoked = Boolean(spy.invoke(token));
    }

    if (!callbackInvoked && callbackName) {
        const cbFn = resolveGlobalFn(callbackName);
        if (cbFn) {
            try {
                cbFn(token);
                callbackInvoked = true;
            } catch (_e) {}
        }
    }

    if (!callbackInvoked && window.___grecaptcha_cfg && window.___grecaptcha_cfg.clients) {
        const visited = new Set();
        const invokeFromClients = (node, depth) => {
            if (!node || typeof node !== "object" || depth > 5 || visited.has(node)) return false;
            if ((typeof Node === "function" && node instanceof Node) || node === window) return false;
            visited.add(node);
            if (typeof node.callback === "function") {
                try {
                    node.callback(token);
                    return true;
                } catch (_e) {}
            } else if (typeof node.callback === "string") {
                const cbFn = resolveGlobalFn(node.callback);
                if (cbFn) {
                    try {
                        cbFn(token);
                        return true;
                    } catch (_e) {}
                }
            }
            for (const key of Object.keys(node)) {
                if (invokeFromClients(node[key], depth + 1)) return true;
            }
            return false;
        };
        const clients = window.___grecaptcha_cfg.clients;
        for (const cid of Object.keys(clients)) {
            if (invokeFromClients(clients[cid], 0)) {
                callbackInvoked = true;
                break;
            }
        }
    }

    const enclosingForm = findEnclosingForm(spy);

    // If no callback ran, submit immediately instead of waiting for a second evaluation.
    let formSubmitted = false;
    if (!callbackInvoked && enclosingForm) {
        formSubmitted = submitForm(enclosingForm);
    }

    return {
        injected,
        callbackInvoked,
        formSubmitted,
        hasForm: Boolean(enclosingForm),
    };
}
""".replace("__RESOLVE_GLOBAL_FN__", _JS_RESOLVE_GLOBAL_FN).replace("__FORM_HELPERS__", _JS_FORM_HELPERS)

_JS_SUBMIT_CHALLENGE_FORM = r"""
() => {
__FORM_HELPERS__
    const spy = window[Symbol.for("__pf_chl_spy_v1")];
    return submitForm(findEnclosingForm(spy));
}
""".replace("__FORM_HELPERS__", _JS_FORM_HELPERS)

_RECAPTCHA_EXEC_RE = re.compile(
    r"grecaptcha(?:\.(enterprise))?\.execute\(\s*['\"]([A-Za-z0-9_-]{20,})['\"]"
    r"(?:\s*,\s*\{([^}]*)\})?",
    re.IGNORECASE,
)
_RECAPTCHA_ACTION_RE = re.compile(r"action\s*:\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
_RECAPTCHA_S_RE = re.compile(r"(?:^|[,\s{])s\s*:\s*['\"]([^'\"]+)['\"]")
_CF_OPT_DATA_RE = re.compile(r"cData\s*:\s*['\"]([^'\"]+)['\"]")
_CF_OPT_PAGEDATA_RE = re.compile(r"chlPageData\s*:\s*['\"]([^'\"]+)['\"]")
_CF_SITEKEY_PATH_RE = re.compile(r"/turnstile/v\d+/[^/]+/(0x[A-Za-z0-9_-]{10,})")


def _detect_api_domain(urls: Sequence[str]) -> str | None:
    for raw in urls:
        host = (urlsplit(raw).hostname or "").lower()
        if host.endswith("recaptcha.net"):
            return "recaptcha.net"
    return None


def _extract_param_from_url(raw_url: str, key: str) -> str | None:
    """Read *key* from either query string or URL fragment (hCaptcha embeds params in fragment)."""
    parts = urlsplit(raw_url)
    for blob in (parts.query, parts.fragment):
        if blob:
            qs = parse_qs(blob)
            vals = qs.get(key)
            if vals and vals[0]:
                return vals[0]
    return None


async def _eval_main_world(page: Any, script: str, *args: Any) -> Any:
    """Evaluate *script* in the page's main JS world (Camoufox uses the ``mw:`` prefix)."""
    mw_script = f"mw:{script.lstrip()}"
    try:
        return await page.evaluate(mw_script, *args)
    except Exception as exc:
        msg = str(exc).lower()
        if "syntaxerror" in msg or "unexpected token" in msg or "main world" in msg:
            return await page.evaluate(script, *args)
        raise


def _build_turnstile_context(
    sitekey: str,
    *,
    url: str,
    html: str,
    dom_ts: Mapping[str, Any],
    spy: Mapping[str, Any] | None,
    user_agent: str | None,
    proxy_url: str | None,
) -> ChallengeContext:
    cdata_m = _CF_OPT_DATA_RE.search(html or "")
    pagedata_m = _CF_OPT_PAGEDATA_RE.search(html or "")
    src = spy or {}
    return ChallengeContext(
        kind="turnstile",
        url=url,
        sitekey=str(sitekey),
        action=src.get("action") or dom_ts.get("action"),
        is_invisible=bool(src.get("isInvisible")),
        is_enterprise=False,
        cdata=src.get("cdata") or dom_ts.get("cdata") or (cdata_m.group(1) if cdata_m else None),
        pagedata=src.get("pagedata") or (pagedata_m.group(1) if pagedata_m else None),
        user_agent=user_agent,
        proxy_url=proxy_url,
        callback_name=src.get("callbackName") or dom_ts.get("callback"),
    )


def _build_hcaptcha_context(
    sitekey: str,
    *,
    url: str,
    dom_hc: Mapping[str, Any],
    spy: Mapping[str, Any] | None,
    user_agent: str | None,
    proxy_url: str | None,
) -> ChallengeContext:
    src = spy or {}
    return ChallengeContext(
        kind="hcaptcha",
        url=url,
        sitekey=str(sitekey),
        is_invisible=bool(src.get("isInvisible"))
        or str(dom_hc.get("size") or "").lower() == "invisible",
        enterprise_payload=src.get("enterprisePayload"),
        user_agent=user_agent,
        proxy_url=proxy_url,
        callback_name=src.get("callbackName") or dom_hc.get("callback"),
    )


def _build_recaptcha_context(
    kind: ChallengeKind,
    sitekey: str,
    *,
    url: str,
    dom_rc: Mapping[str, Any],
    spy: Mapping[str, Any] | None,
    api_domain: str | None,
    user_agent: str | None,
    proxy_url: str | None,
    action: str | None = None,
    is_invisible: bool = False,
    is_enterprise: bool = False,
    enterprise_payload: dict[str, Any] | None = None,
) -> ChallengeContext:
    src = spy or {}
    payload = (
        enterprise_payload
        if enterprise_payload is not None
        else (
            src.get("enterprisePayload")
            or ({"s": dom_rc["s"]} if dom_rc.get("s") else None)
        )
    )
    return ChallengeContext(
        kind=kind,
        url=url,
        sitekey=str(sitekey),
        action=action if action is not None else (src.get("action") or dom_rc.get("action")),
        is_invisible=bool(src.get("isInvisible")) or is_invisible,
        is_enterprise=bool(src.get("isEnterprise")) or is_enterprise,
        api_domain=api_domain,
        enterprise_payload=payload,
        user_agent=user_agent,
        proxy_url=proxy_url,
        callback_name=src.get("callbackName") or dom_rc.get("callback"),
    )


def _find_turnstile_sitekey(dom_ts: Mapping[str, Any], iframes: Sequence[str]) -> str | None:
    if dom_ts.get("sitekey"):
        return str(dom_ts["sitekey"])
    for src in iframes:
        if "challenges.cloudflare.com" not in src:
            continue
        sitekey = _extract_param_from_url(src, "sitekey")
        if sitekey:
            return sitekey
        match = _CF_SITEKEY_PATH_RE.search(src)
        if match:
            return match.group(1)
    return None


def _find_hcaptcha_sitekey(dom_hc: Mapping[str, Any], iframes: Sequence[str]) -> str | None:
    if dom_hc.get("sitekey"):
        return str(dom_hc["sitekey"])
    for src in iframes:
        if "hcaptcha.com" in src:
            sitekey = _extract_param_from_url(src, "sitekey")
            if sitekey:
                return sitekey
    return None


def _extract_recaptcha_fallback(
    html: str,
    dom_rc: Mapping[str, Any],
    iframes: Sequence[str],
    scripts: Sequence[str],
    *,
    url: str,
    api_domain: str | None,
    user_agent: str | None,
    proxy_url: str | None,
) -> ChallengeContext | None:
    sitekey: str | None = dom_rc.get("sitekey")
    enterprise = False
    invisible = str(dom_rc.get("size") or "").lower() == "invisible"
    is_v3 = False
    action: str | None = dom_rc.get("action")
    s_token: str | None = dom_rc.get("s")
    has_v2_widget = bool(sitekey)

    for src in iframes:
        low_src = src.lower()
        if "recaptcha" not in low_src:
            continue
        if "/enterprise/" in low_src:
            enterprise = True
        qs = parse_qs(urlsplit(src).query)
        size_val = qs.get("size", [""])[0].lower()
        if not sitekey and qs.get("k"):
            sitekey = qs["k"][0]
            if size_val != "invisible":
                has_v2_widget = True
        if not s_token and qs.get("s"):
            s_token = qs["s"][0]
        if not action and qs.get("sa"):
            action = qs["sa"][0]
        if size_val == "invisible":
            invisible = True

    for src in scripts:
        low_src = src.lower()
        if "recaptcha" not in low_src:
            continue
        if "enterprise.js" in low_src:
            enterprise = True
        render_val = (parse_qs(urlsplit(src).query).get("render") or [""])[0]
        if render_val and render_val.lower() != "explicit" and not sitekey:
            sitekey = render_val
            is_v3 = True
            invisible = True

    exec_match = _RECAPTCHA_EXEC_RE.search(html or "")
    if exec_match:
        exec_key = exec_match.group(2)
        if exec_match.group(1):
            enterprise = True
        if not sitekey:
            sitekey = exec_key
        if not has_v2_widget and sitekey == exec_key:
            is_v3 = True
            invisible = True
        opts_blob = exec_match.group(3) or ""
        if not action and (act_m := _RECAPTCHA_ACTION_RE.search(opts_blob)):
            action = act_m.group(1)
        if not s_token and (s_m := _RECAPTCHA_S_RE.search(opts_blob)):
            s_token = s_m.group(1)

    if not sitekey:
        return None
    if is_v3:
        rc_kind: ChallengeKind = "recaptcha_v3_enterprise" if enterprise else "recaptcha_v3"
    else:
        rc_kind = "recaptcha_v2_enterprise" if enterprise else "recaptcha_v2"
    return _build_recaptcha_context(
        rc_kind,
        sitekey,
        url=url,
        dom_rc=dom_rc,
        spy=None,
        api_domain=api_domain,
        user_agent=user_agent,
        proxy_url=proxy_url,
        action=action,
        is_invisible=invisible,
        is_enterprise=enterprise,
        enterprise_payload={"s": s_token} if s_token else None,
    )


async def extract_challenge_context(
    page: Any,
    html: str,
    headers: Mapping[str, str] | None = None,
    *,
    status_code: int | None = None,
    proxy_url: str | None = None,
    allow_unknown: bool = False,
) -> ChallengeContext | None:
    """Inspect live Camoufox DOM, init-script spy, and HTML to build a :class:`ChallengeContext`."""
    try:
        probe: dict[str, Any] = await _eval_main_world(page, _JS_DOM_PROBE)
    except Exception:
        probe = {}
    if not isinstance(probe, dict):
        probe = {}

    page_url = str(probe.get("url") or getattr(page, "url", "") or "")
    user_agent = probe.get("ua")
    iframes: list[str] = probe.get("iframes") or []
    scripts: list[str] = probe.get("scripts") or []
    api_domain = _detect_api_domain([*iframes, *scripts])

    dom_ts = probe.get("turnstile") or {}
    dom_rc = probe.get("recaptcha") or {}
    dom_hc = probe.get("hcaptcha") or {}

    spy = probe.get("spy")
    if isinstance(spy, dict) and spy.get("kind") and spy.get("sitekey"):
        kind: ChallengeKind = spy["kind"]
        sitekey = str(spy["sitekey"])
        if kind == "turnstile":
            return _build_turnstile_context(
                sitekey,
                url=page_url,
                html=html,
                dom_ts=dom_ts,
                spy=spy,
                user_agent=user_agent,
                proxy_url=proxy_url,
            )
        if kind == "hcaptcha":
            return _build_hcaptcha_context(
                sitekey,
                url=page_url,
                dom_hc=dom_hc,
                spy=spy,
                user_agent=user_agent,
                proxy_url=proxy_url,
            )
        return _build_recaptcha_context(
            kind,
            sitekey,
            url=page_url,
            dom_rc=dom_rc,
            spy=spy,
            api_domain=api_domain,
            user_agent=user_agent,
            proxy_url=proxy_url,
        )

    if ts_sitekey := _find_turnstile_sitekey(dom_ts, iframes):
        return _build_turnstile_context(
            ts_sitekey,
            url=page_url,
            html=html,
            dom_ts=dom_ts,
            spy=None,
            user_agent=user_agent,
            proxy_url=proxy_url,
        )
    if hc_sitekey := _find_hcaptcha_sitekey(dom_hc, iframes):
        return _build_hcaptcha_context(
            hc_sitekey,
            url=page_url,
            dom_hc=dom_hc,
            spy=None,
            user_agent=user_agent,
            proxy_url=proxy_url,
        )
    rc_ctx = _extract_recaptcha_fallback(
        html,
        dom_rc,
        iframes,
        scripts,
        url=page_url,
        api_domain=api_domain,
        user_agent=user_agent,
        proxy_url=proxy_url,
    )
    if rc_ctx is not None:
        return rc_ctx

    provider = detect_challenge_provider(html, headers, status_code=status_code)
    if provider == "cloudflare":
        return ChallengeContext(
            kind="cloudflare_challenge",
            url=page_url,
            user_agent=user_agent,
            proxy_url=proxy_url,
            html=(html or "")[:65536],
        )

    if allow_unknown:
        return ChallengeContext(
            kind="unknown",
            url=page_url,
            user_agent=user_agent,
            proxy_url=proxy_url,
            html=(html or "")[:65536],
        )
    return None


async def _is_page_cleared(
    page: Any,
    probe: PageMetrics,
    *,
    on_content_error: bool = False,
) -> bool:
    """Return True when the page has cleared its challenge gate."""
    if probe["challenge"]:
        return False
    if probe["text"] >= 600 or probe["main_text"] >= 600:
        return True
    if probe["text"] <= 0 and probe["main_text"] <= 0:
        return False
    # Low-text pages may still hold passive CAPTCHA widgets (.g-recaptcha /
    # .h-captcha) excluded from ACTIVE_CHALLENGE_SELECTORS; verify via HTML.
    try:
        return not analyze_html(await page.content()).challenge
    except Exception:
        return on_content_error


async def _wait_for_clearance(
    page: Any,
    tracker: Any,
    *,
    timeout: float,
) -> bool:
    """Wait reload-safely until challenge clears and rendered content settles."""
    deadline = time.monotonic() + max(timeout, 2.0)
    active_fn = getattr(tracker, "activity", None)
    probe: PageMetrics = await in_page_metrics(page)

    while time.monotonic() < deadline:
        if not probe["challenge"]:
            if probe["text"] >= 600 or probe["main_text"] >= 600:
                break
            active_reqs = active_fn()[0] if callable(active_fn) else 0
            if active_reqs == 0 and await _is_page_cleared(page, probe):
                break
        await asyncio.sleep(0.35)
        probe = await in_page_metrics(page)

    if not probe["challenge"] and time.monotonic() < deadline:
        await wait_for_stability(
            page,
            timeout=min(3.0, max(0.5, deadline - time.monotonic())),
            stable_rounds=2,
            network_activity=active_fn if callable(active_fn) else None,
        )
    return await _is_page_cleared(page, await in_page_metrics(page))


async def inject_solution_and_verify(
    page: Any,
    context: Any,
    challenge: ChallengeContext,
    solution: SolverSolution,
    tracker: Any,
    *,
    timeout: float = 15.0,
) -> bool:
    """Apply a solver token or cookies to the live page and verify challenge clearance."""
    if solution.cookies:
        pw_cookies = cookies_to_playwright(solution.cookies, challenge.url)
        if not pw_cookies:
            return False
        try:
            await context.add_cookies(pw_cookies)
        except Exception as exc:
            _LOGGER.debug("Failed to add solver cookies: %s", exc)
            return False
        try:
            await page.goto(
                challenge.url,
                wait_until="domcontentloaded",
                timeout=int(max(timeout, 5.0) * 1000),
            )
        except Exception as exc:
            _LOGGER.debug("Cookie reload after solve hit %s", exc)
        return await _wait_for_clearance(page, tracker, timeout=timeout)

    if not solution.token:
        return False

    try:
        res = await _eval_main_world(
            page,
            _JS_INJECT_TOKEN,
            {
                "token": solution.token,
                "callbackName": challenge.callback_name,
            },
        )
    except Exception as exc:
        _LOGGER.debug("Token injection evaluate failed: %s", exc)
        return False

    callback_invoked = isinstance(res, dict) and bool(res.get("callbackInvoked"))
    form_submitted = isinstance(res, dict) and bool(res.get("formSubmitted"))
    has_form = isinstance(res, dict) and bool(res.get("hasForm"))

    # When a callback ran without submitting, allow its AJAX/navigation to settle before
    # falling back to a form-only submit (never re-invoking the single-use callback).
    if callback_invoked and not form_submitted and has_form:
        active_fn = getattr(tracker, "activity", None)
        settle_deadline = time.monotonic() + min(3.0, max(1.0, timeout / 4))
        await asyncio.sleep(0.5)
        while time.monotonic() < settle_deadline:
            mid_probe = await in_page_metrics(page)
            if not mid_probe["challenge"] and (mid_probe["text"] >= 600 or mid_probe["main_text"] >= 600):
                return await _wait_for_clearance(page, tracker, timeout=timeout)
            active_reqs = active_fn()[0] if callable(active_fn) else 0
            if active_reqs == 0:
                break
            await asyncio.sleep(0.25)

        if not await _is_page_cleared(page, await in_page_metrics(page), on_content_error=True):
            try:
                await _eval_main_world(page, _JS_SUBMIT_CHALLENGE_FORM)
            except Exception:
                # Expected if page began navigating right before form submit.
                pass

    return await _wait_for_clearance(page, tracker, timeout=timeout)
