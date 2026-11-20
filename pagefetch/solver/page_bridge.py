"""Live Camoufox page bridge for challenge extraction, token/cookie injection, and verification."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ..fetching.readiness import PageMetrics, in_page_metrics, wait_for_stability
from ..processing.challenges import detect_challenge_provider
from ..processing.detector import analyze_html
from ..utils.urls import registrable_host
from .models import ChallengeContext, ChallengeKind, SolverSolution

_LOGGER = logging.getLogger("pagefetch.solver.bridge")

# Injected before navigation only when a solver chain is active.
# Uses non-enumerable Symbol storage and lazy method traps so two-stage library
# loaders (e.g. Google reCAPTCHA attaching .render/.execute after stubbing
# window.grecaptcha = {}) are captured without polluting Object.keys(window).
PASSIVE_CHALLENGE_SPY_JS = r"""
(() => {
    const SPY_SYM = Symbol.for("__pf_chl_spy_v1");
    const WRAPPED_SYM = Symbol.for("__pf_wrapped_v1");
    if (window[SPY_SYM]) return;

    const resolveGlobalFn = (name) => {
        if (typeof name !== "string" || !name) return null;
        let cur = window;
        for (const part of name.split(".")) {
            if (cur == null) return null;
            cur = cur[part];
        }
        return typeof cur === "function" ? cur : null;
    };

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
"""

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
    const resolveGlobalFn = (name) => {
        if (typeof name !== "string" || !name) return null;
        let cur = window;
        for (const part of name.split(".")) {
            if (cur == null) return null;
            cur = cur[part];
        }
        return typeof cur === "function" ? cur : null;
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
    };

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

    const fieldEl = document.querySelector(
        'input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], ' +
        'textarea[name="g-recaptcha-response"], [name="h-captcha-response"]'
    );
    const enclosingForm =
        (spy && spy.container && spy.container.closest ? spy.container.closest("form") : null) ||
        (fieldEl && fieldEl.closest ? fieldEl.closest("form") : null) ||
        document.querySelector("form#challenge-form, form[action*='validateCaptcha' i]");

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
"""

_JS_SUBMIT_CHALLENGE_FORM = r"""
() => {
    const spy = window[Symbol.for("__pf_chl_spy_v1")];
    const fieldEl = document.querySelector(
        'input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], ' +
        'textarea[name="g-recaptcha-response"], [name="h-captcha-response"]'
    );
    const enclosingForm =
        (spy && spy.container && spy.container.closest ? spy.container.closest("form") : null) ||
        (fieldEl && fieldEl.closest ? fieldEl.closest("form") : null) ||
        document.querySelector("form#challenge-form, form[action*='validateCaptcha' i]");
    if (!enclosingForm) return false;
    try {
        if (typeof enclosingForm.requestSubmit === "function") {
            try {
                enclosingForm.requestSubmit();
                return true;
            } catch (_err) {
                enclosingForm.submit();
                return true;
            }
        }
        enclosingForm.submit();
        return true;
    } catch (_e) {
        return false;
    }
}
"""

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
        if kind == "turnstile":
            cdata_m = _CF_OPT_DATA_RE.search(html or "")
            pagedata_m = _CF_OPT_PAGEDATA_RE.search(html or "")
            return ChallengeContext(
                kind=kind,
                url=page_url,
                sitekey=str(spy["sitekey"]),
                action=spy.get("action") or dom_ts.get("action"),
                is_invisible=bool(spy.get("isInvisible")),
                is_enterprise=False,
                cdata=spy.get("cdata") or dom_ts.get("cdata") or (cdata_m.group(1) if cdata_m else None),
                pagedata=spy.get("pagedata") or (pagedata_m.group(1) if pagedata_m else None),
                user_agent=user_agent,
                proxy_url=proxy_url,
                callback_name=spy.get("callbackName") or dom_ts.get("callback"),
            )
        if kind == "hcaptcha":
            return ChallengeContext(
                kind=kind,
                url=page_url,
                sitekey=str(spy["sitekey"]),
                is_invisible=bool(spy.get("isInvisible"))
                or str(dom_hc.get("size") or "").lower() == "invisible",
                enterprise_payload=spy.get("enterprisePayload"),
                user_agent=user_agent,
                proxy_url=proxy_url,
                callback_name=spy.get("callbackName") or dom_hc.get("callback"),
            )
        return ChallengeContext(
            kind=kind,
            url=page_url,
            sitekey=str(spy["sitekey"]),
            action=spy.get("action") or dom_rc.get("action"),
            is_invisible=bool(spy.get("isInvisible")),
            is_enterprise=bool(spy.get("isEnterprise")),
            api_domain=api_domain,
            enterprise_payload=spy.get("enterprisePayload")
            or ({"s": dom_rc["s"]} if dom_rc.get("s") else None),
            user_agent=user_agent,
            proxy_url=proxy_url,
            callback_name=spy.get("callbackName") or dom_rc.get("callback"),
        )

    # Fallback 1: Turnstile DOM / iframe / _cf_chl_opt markers
    ts_sitekey = dom_ts.get("sitekey")
    if not ts_sitekey:
        for src in iframes:
            if "challenges.cloudflare.com" in src:
                ts_sitekey = _extract_param_from_url(src, "sitekey")
                if ts_sitekey:
                    break
                m = _CF_SITEKEY_PATH_RE.search(src)
                if m:
                    ts_sitekey = m.group(1)
                    break
    if ts_sitekey:
        cdata_m = _CF_OPT_DATA_RE.search(html or "")
        pagedata_m = _CF_OPT_PAGEDATA_RE.search(html or "")
        return ChallengeContext(
            kind="turnstile",
            url=page_url,
            sitekey=str(ts_sitekey),
            action=dom_ts.get("action"),
            cdata=dom_ts.get("cdata") or (cdata_m.group(1) if cdata_m else None),
            pagedata=pagedata_m.group(1) if pagedata_m else None,
            user_agent=user_agent,
            proxy_url=proxy_url,
            callback_name=dom_ts.get("callback"),
        )

    # Fallback 2: hCaptcha DOM / iframe (sitekey typically lives in URL fragment)
    hc_sitekey = dom_hc.get("sitekey")
    if not hc_sitekey:
        for src in iframes:
            if "hcaptcha.com" in src:
                hc_sitekey = _extract_param_from_url(src, "sitekey")
                if hc_sitekey:
                    break
    if hc_sitekey:
        return ChallengeContext(
            kind="hcaptcha",
            url=page_url,
            sitekey=str(hc_sitekey),
            is_invisible=str(dom_hc.get("size") or "").lower() == "invisible",
            user_agent=user_agent,
            proxy_url=proxy_url,
            callback_name=dom_hc.get("callback"),
        )

    # Fallback 3: reCAPTCHA DOM / iframe / script tags / inline execute()
    rc_sitekey: str | None = dom_rc.get("sitekey")
    rc_enterprise = False
    rc_invisible = str(dom_rc.get("size") or "").lower() == "invisible"
    rc_v3 = False
    rc_action: str | None = dom_rc.get("action")
    rc_s: str | None = dom_rc.get("s")
    has_v2_widget = bool(rc_sitekey)

    for src in iframes:
        low_src = src.lower()
        if "recaptcha" in low_src:
            if "/enterprise/" in low_src:
                rc_enterprise = True
            qs = parse_qs(urlsplit(src).query)
            if not rc_sitekey and qs.get("k"):
                rc_sitekey = qs["k"][0]
                if qs.get("size", [""])[0].lower() != "invisible":
                    has_v2_widget = True
            if not rc_s and qs.get("s"):
                rc_s = qs["s"][0]
            if not rc_action and qs.get("sa"):
                rc_action = qs["sa"][0]
            if qs.get("size", [""])[0].lower() == "invisible":
                rc_invisible = True

    for src in scripts:
        low_src = src.lower()
        if "recaptcha" in low_src:
            if "enterprise.js" in low_src:
                rc_enterprise = True
            qs = parse_qs(urlsplit(src).query)
            render_val = (qs.get("render") or [""])[0]
            if render_val and render_val.lower() != "explicit" and not rc_sitekey:
                rc_sitekey = render_val
                rc_v3 = True
                rc_invisible = True

    exec_match = _RECAPTCHA_EXEC_RE.search(html or "")
    if exec_match:
        exec_key = exec_match.group(2)
        if exec_match.group(1):
            rc_enterprise = True
        if not rc_sitekey:
            rc_sitekey = exec_key
        if not has_v2_widget and (rc_sitekey == exec_key):
            rc_v3 = True
            rc_invisible = True
        opts_blob = exec_match.group(3) or ""
        if not rc_action:
            act_m = _RECAPTCHA_ACTION_RE.search(opts_blob)
            if act_m:
                rc_action = act_m.group(1)
        if not rc_s:
            s_m = _RECAPTCHA_S_RE.search(opts_blob)
            if s_m:
                rc_s = s_m.group(1)

    if rc_sitekey:
        if rc_v3:
            rc_kind: ChallengeKind = "recaptcha_v3_enterprise" if rc_enterprise else "recaptcha_v3"
        else:
            rc_kind = "recaptcha_v2_enterprise" if rc_enterprise else "recaptcha_v2"
        return ChallengeContext(
            kind=rc_kind,
            url=page_url,
            sitekey=rc_sitekey,
            action=rc_action,
            is_invisible=rc_invisible,
            is_enterprise=rc_enterprise,
            api_domain=api_domain,
            enterprise_payload={"s": rc_s} if rc_s else None,
            user_agent=user_agent,
            proxy_url=proxy_url,
            callback_name=dom_rc.get("callback"),
        )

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


def _normalize_cookies_for_playwright(
    cookies: dict[str, str] | Sequence[Mapping[str, Any]],
    target_url: str,
) -> list[dict[str, Any]]:
    """Convert provider cookie dict/list into Playwright ``context.add_cookies`` dicts."""
    parsed = urlsplit(target_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return []
    is_https = parsed.scheme.lower() == "https"
    site = registrable_host(target_url) or host
    is_local_or_ip = (
        host in {"localhost", "localhost.localdomain"}
        or "." not in site
        or host.replace(".", "").isdigit()
        or ":" in host
    )
    out: list[dict[str, Any]] = []

    if isinstance(cookies, Mapping):
        for name, val in cookies.items():
            clean_name = str(name).strip()
            if not clean_name:
                continue
            item: dict[str, Any] = {"name": clean_name, "value": str(val)}
            if is_local_or_ip:
                item["url"] = f"{parsed.scheme}://{parsed.netloc}/"
            else:
                item["domain"] = f".{site}"
                item["path"] = "/"
                if is_https:
                    item["secure"] = True
            out.append(item)
        return out

    for entry in cookies:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        pw_cookie: dict[str, Any] = {
            "name": name,
            "value": str(entry.get("value", "")),
            "path": str(entry.get("path") or "/"),
            "domain": str(entry.get("domain") or host),
        }
        if "httpOnly" in entry:
            pw_cookie["httpOnly"] = bool(entry["httpOnly"])
        elif "http_only" in entry:
            pw_cookie["httpOnly"] = bool(entry["http_only"])
        if "secure" in entry:
            pw_cookie["secure"] = bool(entry["secure"])
        elif is_https:
            pw_cookie["secure"] = True
        expires = entry.get("expires")
        if isinstance(expires, int | float) and expires > 0:
            pw_cookie["expires"] = float(expires)
        out.append(pw_cookie)
    return out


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
            if (probe["text"] > 0 or probe["main_text"] > 0) and active_reqs == 0:
                # Low-text pages may still hold passive CAPTCHA widgets (.g-recaptcha /
                # .h-captcha) excluded from ACTIVE_CHALLENGE_SELECTORS; verify via HTML.
                try:
                    content = await page.content()
                    if not analyze_html(content).challenge:
                        break
                except Exception:
                    pass
        await asyncio.sleep(0.35)
        probe = await in_page_metrics(page)

    if not probe["challenge"] and time.monotonic() < deadline:
        await wait_for_stability(
            page,
            timeout=min(3.0, max(0.5, deadline - time.monotonic())),
            stable_rounds=2,
            network_activity=active_fn if callable(active_fn) else None,
        )
    final_probe = await in_page_metrics(page)
    if final_probe["challenge"]:
        return False
    if final_probe["text"] >= 600 or final_probe["main_text"] >= 600:
        return True
    if final_probe["text"] <= 0 and final_probe["main_text"] <= 0:
        return False
    try:
        content = await page.content()
        return not analyze_html(content).challenge
    except Exception:
        return False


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
        pw_cookies = _normalize_cookies_for_playwright(solution.cookies, challenge.url)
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

        still_gated = True
        mid_probe = await in_page_metrics(page)
        if not mid_probe["challenge"] and (mid_probe["text"] > 0 or mid_probe["main_text"] > 0):
            if mid_probe["text"] >= 600 or mid_probe["main_text"] >= 600:
                still_gated = False
            else:
                try:
                    still_gated = analyze_html(await page.content()).challenge
                except Exception:
                    still_gated = False
        if still_gated:
            try:
                await _eval_main_world(page, _JS_SUBMIT_CHALLENGE_FORM)
            except Exception:
                # Expected if page began navigating right before form submit.
                pass

    return await _wait_for_clearance(page, tracker, timeout=timeout)
