"""ChatGPT 浏览器注册/登录流程 —— DrissionPage + 系统 Chrome 后端。

browser_register.py（camoufox/playwright）的同机移植：状态机、选择器、
阶段判定全部沿用，只把页面操作换成 DrissionPage 的 CDP API。本机 DSH
沙箱下 camoufox 启动链各种 fast-fail，而 Chrome(CDP) 这条路 grok-register
同机验证过、真 Chrome 过 Cloudflare 也稳。

流程（与 camoufox 版一致）：

    1. chatgpt.com 登录/注册页填邮箱提交
    2. auth.openai.com 授权链状态机：
       entry → otp（Cloud Mail 收码）/ password → about_you（姓名生日）
       →（老账号带 TOTP 时）totp → complete
    3. complete 后浏览器内同源 fetch /api/auth/session 提取会话
    4. bind_totp_2fa 时复用浏览器会话绑定 TOTP

``DrissionBrowserRegister.run()`` 同时服务注册执行器（新号）与 401 任务的
浏览器恢复登录（老号）——状态机对两种账号通用。
"""
from __future__ import annotations

import json
import re
import random
import shutil
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlencode, urlparse

from .browser_register import (
    ABOUT_YOU_SUBMIT_SELECTORS,
    AGE_INPUT_SELECTORS,
    BIRTHDAY_INPUT_SELECTORS,
    EMAIL_INPUT_SELECTORS,
    EMAIL_SUBMIT_SELECTORS,
    NAME_INPUT_SELECTORS,
    OTP_INPUT_SELECTORS,
    PASSWORD_INPUT_SELECTORS,
    PASSWORD_REGISTRATION_FALLBACK_SELECTORS,
    PASSWORD_SUBMIT_SELECTORS,
    _SESSION_COOKIE_NAME,
    _extract_account_id,
    _generate_age,
    _generate_birthdate,
    _generate_name,
)
from .browser_chrome import _TURNSTILE_PATCH_DIR, _browser_headless
from .constants import CHATGPT_APP
from .mfa import MFA_ACTIVATE_URL, MFA_ENROLL_URL, prepare_totp_activation, totp_code

# DrissionPage 的 timeout 单位是秒（set_timeouts(base=1) = 1s）。
_DP_JS_TIMEOUT_S = 35

# playwright 的 :has-text("...") 文本选择器（DrissionPage CSS 不支持）。
_TEXT_SELECTOR_RE = re.compile(r'^(?P<tag>[\w-]+):has-text\(["\'](?P<text>[^"\']+)["\']\)$')


def _dp_locator(selector: str) -> str:
    """DrissionPage 的属性选择器要显式 css: 前缀，否则走它自己的定位语法。"""
    if selector.startswith(("css:", "tag:")):
        return selector
    return f"css:{selector}"


def _dp_plain_css(selector: str) -> str:
    """给 document.querySelector 用的裸 CSS（去掉 css: 前缀）。"""
    return selector[4:] if selector.startswith("css:") else selector


def _dp_match_text(page, tag: str, text: str):
    try:
        elements = page.eles(f"tag:{tag}", timeout=0.4) or []
    except Exception:
        return None
    for ele in elements:
        try:
            if ele.states.is_displayed and text in (ele.text or ""):
                return ele
        except Exception:
            continue
    return None


# ---------------------------------------------------------------------------
# DrissionPage 页面操作原语（对齐 browser_register 的 playwright 版语义）
# ---------------------------------------------------------------------------


def _dp_visible_ele(page, selectors: list[str], timeout: float = 0.4):
    """返回第一个可见元素 + 其选择器；都没有返回 (None, None)。"""
    for selector in selectors:
        match = _TEXT_SELECTOR_RE.match(selector)
        if match:
            ele = _dp_match_text(page, match.group("tag"), match.group("text"))
            if ele is not None:
                return selector, ele
            continue
        try:
            elements = page.eles(_dp_locator(selector), timeout=timeout) or []
        except Exception:
            continue
        for ele in elements:
            try:
                if ele.states.is_displayed:
                    return selector, ele
            except Exception:
                continue
    return None, None


def _dp_wait_any(page, selectors: list[str], *, timeout: float = 30.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        selector, ele = _dp_visible_ele(page, selectors)
        if ele is not None:
            return selector, ele
        time.sleep(0.4)
    return None, None


def _dp_fill(page, selector: str, value: str) -> bool:
    """仿人工输入：点击聚焦、清空、键入。"""
    try:
        ele = page.ele(_dp_locator(selector), timeout=3)
        if not ele:
            return False
        ele.click()
        ele.clear()
        time.sleep(random.uniform(0.2, 0.5))
        ele.input(str(value))
        return True
    except Exception:
        try:
            ele = page.ele(_dp_locator(selector), timeout=2)
            if not ele:
                return False
            ele.input(str(value), clear=True)
            return True
        except Exception:
            return False


def _dp_fill_email(page, email: str) -> str:
    """逐个候选填邮箱并回读校验值真的进去了（React 受控输入会吃掉
    没触发 onChange 的赋值；填错/填不进去就换下一个候选）。"""
    for selector in EMAIL_INPUT_SELECTORS:
        try:
            ele = page.ele(_dp_locator(selector), timeout=2)
        except Exception:
            continue
        if not ele:
            continue
        try:
            if not ele.states.is_displayed:
                continue
        except Exception:
            continue
        try:
            ele.click()
            ele.clear()
            ele.input(str(email))
            time.sleep(0.4)
            if str(getattr(ele, "value", "") or "").strip() == str(email):
                return selector
            # React 受控输入把 insertText 重置了：用原生 setter + input 事件补一次。
            ok = _dp_fill_react_native(page, selector, str(email))
            if ok:
                return selector
        except Exception:
            continue
    return ""


def _dp_fill_react_native(page, selector: str, value: str) -> bool:
    """原生 value setter + input/change 事件：让 React 受控输入认到账。"""
    try:
        ok = page.run_js(
            """async (args) => {
                const el = document.querySelector(args.sel);
                if (!el) return false;
                const setter = Object.getOwnPropertyDescriptor(
                    window.HTMLInputElement.prototype, "value"
                ).set;
                setter.call(el, args.value);
                el.dispatchEvent(new Event("input", {bubbles: true}));
                el.dispatchEvent(new Event("change", {bubbles: true}));
                el.focus();
                return el.value === args.value;
            }""",
            {"sel": _dp_plain_css(selector), "value": value},
            timeout=10,
        )
        time.sleep(0.4)
        return bool(ok)
    except Exception:
        return False


def _dp_js_click(page, input_selector: str, button_selectors: list[str]) -> str:
    """JS 点提交按钮：绕开 React disabled 门禁与 CDP 点击落空。"""
    try:
        clicked = page.run_js(
            """async (args) => {
                const el = document.querySelector(args.input);
                if (!el) return false;
                const form = el.closest("form");
                const scope = form || document;
                for (const sel of args.buttons) {
                    let btn = null;
                    try { btn = scope.querySelector(sel); } catch (e) {}
                    if (btn) { btn.click(); return sel; }
                }
                const anyBtn = scope.querySelector('button[type="submit"]');
                if (anyBtn) { anyBtn.click(); return "button[type=submit]"; }
                return false;
            }""",
            {
                "input": _dp_plain_css(input_selector),
                "buttons": [
                    _dp_plain_css(s) for s in button_selectors if ":has-text" not in s
                ],
            },
            timeout=10,
        )
        return str(clicked) if clicked else ""
    except Exception:
        return ""


def _dp_click_first(page, selectors: list[str], *, timeout: float = 8.0):
    selector, ele = _dp_wait_any(page, selectors, timeout=timeout)
    if ele is None:
        return None
    try:
        ele.click()
        return selector
    except Exception:
        return None


def _dp_press_enter(page, selector: str) -> bool:
    try:
        return bool(
            page.run_js(
                """async (sel) => {
                    const el = document.querySelector(sel);
                    if (!el) return false;
                    el.focus();
                    const form = el.closest('form');
                    if (form && form.requestSubmit) { form.requestSubmit(); return true; }
                    if (form) { form.submit(); return true; }
                    el.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', keyCode: 13, bubbles: true}));
                    return true;
                }""",
                selector,
            )
        )
    except Exception:
        return False


def _dp_cookies(page) -> dict[str, str]:
    try:
        cookies = page.cookies() or []
    except Exception:
        return {}
    return {str(c.get("name") or ""): str(c.get("value") or "") for c in cookies}


def _dp_page_text(page) -> str:
    try:
        return str(page.ele("tag:body", timeout=2).text or "")
    except Exception:
        return ""


def _dp_js_fetch(page, url: str, *, method: str = "GET", headers: dict | None = None,
                 body: str | None = None, redirect: str = "follow") -> dict[str, Any]:
    script = """
      async (args) => {
        try {
          const resp = await fetch(args.url, {
            method: args.method,
            headers: args.headers || {},
            body: args.body || undefined,
            credentials: "include",
            redirect: args.redirect || "follow",
          });
          const text = await resp.text();
          return { ok: resp.ok, status: resp.status, url: resp.url, text };
        } catch (err) {
          return { ok: false, status: 0, url: "", text: String((err && err.message) || err) };
        }
      }
    """
    try:
        payload = page.run_js(
            script,
            {
                "url": url,
                "method": method,
                "headers": headers or {},
                "body": body,
                "redirect": redirect,
            },
            timeout=_DP_JS_TIMEOUT_S,
        )
    except Exception:
        return {"ok": False, "status": 0, "url": "", "text": ""}
    return payload if isinstance(payload, dict) else {"ok": False, "status": 0, "url": "", "text": ""}


def _dp_dump_debug(page, prefix: str, log) -> None:
    base = Path(__file__).resolve().parents[2] / "data" / "captures" / "debug"
    try:
        base.mkdir(parents=True, exist_ok=True)
    except Exception:
        return
    stamp = time.strftime("%Y%m%d_%H%M%S")
    try:
        page.get_screenshot(path=str(base / f"{prefix}_{stamp}.png"))
    except Exception:
        pass
    try:
        info = page.run_js(
            """async () => {
                return {
                    url: location.href,
                    body: ((document.body && document.body.innerText) || '').slice(0, 1200),
                    inputs: Array.from(document.querySelectorAll('input')).map((i) => ({
                        type: i.type, name: i.name, id: i.id, placeholder: i.placeholder,
                        visible: !!(i.offsetWidth || i.offsetHeight || i.getClientRects().length),
                    })),
                };
            }"""
        )
        if isinstance(info, dict):
            (base / f"{prefix}_{stamp}.json").write_text(
                json.dumps(info, ensure_ascii=False, indent=1), encoding="utf-8"
            )
            log(f"调试 dump 已保存: {prefix}_{stamp} url={str(info.get('url'))[:120]}")
    except Exception as exc:
        log(f"调试 dump 失败: {exc}", level="warning")


# ---------------------------------------------------------------------------
# 阶段判定（沿用 browser_register 的 URL + 输入框优先级）
# ---------------------------------------------------------------------------

_TOTP_INPUT_SELECTORS = [
    "input[autocomplete='one-time-code'][name*='totp' i]",
    "input[name*='totp' i]",
    "input[id*='totp' i]",
    "input[placeholder*='totp' i]",
]


def _extract_session_token_from_cookies(cookies: dict[str, str]) -> str:
    """提取 NextAuth session token，兼容单 cookie 及 .0/.1 分片 cookie。"""
    direct = str(cookies.get(_SESSION_COOKIE_NAME) or "").strip()
    if direct:
        return direct
    prefix = f"{_SESSION_COOKIE_NAME}."
    chunks: list[tuple[int, str]] = []
    for name, value in cookies.items():
        if not name.startswith(prefix) or not value:
            continue
        suffix = name[len(prefix):]
        if suffix.isdigit():
            chunks.append((int(suffix), str(value)))
    if chunks:
        chunks.sort(key=lambda item: item[0])
        return "".join(val for _, val in chunks).strip()
    return ""


def _derive_stage(page, cookies: dict[str, str]) -> str:
    try:
        current_url = str(page.url or "")
    except Exception:
        current_url = ""
    parsed = urlparse(current_url)
    host = parsed.netloc
    path = parsed.path

    if "chatgpt.com" in host and _extract_session_token_from_cookies(cookies):
        return "complete"
    if "chatgpt.com" in host:
        if "login" in path or "signup" in path:
            return "entry"
        if path.startswith("/api/auth/callback"):
            # 验证码/登录回调落点：302 回首页前 cookie 已写；按 complete 走，
            # 会话提取会轮询 /api/auth/session 等 accessToken 落地。
            return "complete"
        # 落回 chatgpt.com 首页但尚无 session-token cookie：不要误判为已登录 complete
        return "entry"
    if "auth.openai.com" in host:
        if "add-phone" in path or "add_phone" in path or "phone-verification" in path:
            return "add_phone"
        if "about-you" in path:
            return "about_you"
        if "mfa" in path or "totp" in path:
            return "totp"
        if "email-verification" in path or "signup" in path or "verify" in path:
            if _dp_visible_ele(page, PASSWORD_INPUT_SELECTORS)[0]:
                return "password"
            if _dp_visible_ele(page, OTP_INPUT_SELECTORS)[0]:
                return "otp"
            return "email_verification"
    if _dp_visible_ele(page, PASSWORD_INPUT_SELECTORS)[0]:
        return "password"
    if _dp_visible_ele(page, _TOTP_INPUT_SELECTORS)[0]:
        return "totp"
    if _dp_visible_ele(page, OTP_INPUT_SELECTORS)[0]:
        return "otp"
    if _dp_visible_ele(page, NAME_INPUT_SELECTORS)[0] or _dp_visible_ele(page, BIRTHDAY_INPUT_SELECTORS)[0]:
        return "about_you"
    if _dp_visible_ele(page, EMAIL_INPUT_SELECTORS)[0]:
        return "entry"
    return "unknown"


_AUTH_ERROR_TOKENS = (
    "Incorrect",
    "invalid",
    "Invalid",
    "account_deactivated",
    "account_suspended",
    "account_banned",
    "Authentication Error",
    "already registered",
    "already signed up",
    "已有账号",
)

# OTP 页的"使用密码继续"入口：当前页面是中文/英文 React 按钮，href 选择器
# 匹配不到，补一批文本选择器（_dp_match_text 支持 :has-text）。
_PASSWORD_FALLBACK_TEXT_SELECTORS = [
    'button:has-text("使用密码继续")',
    'a:has-text("使用密码继续")',
    'button:has-text("使用密码")',
    'a:has-text("使用密码")',
    'button:has-text("密码")',
    'a:has-text("密码")',
    'button:has-text("Continue with password")',
    'a:has-text("Continue with password")',
    'button:has-text("password")',
    'a:has-text("password")',
]

_PASSWORD_FALLBACK_SELECTORS_ALL = list(PASSWORD_REGISTRATION_FALLBACK_SELECTORS) + _PASSWORD_FALLBACK_TEXT_SELECTORS

# 密码页切换到一次性验证码登录的入口（优先用于仅验证码注册的账号重登，或密码不匹配回退）。
_OTP_LOGIN_FALLBACK_SELECTORS = [
    'button:has-text("使用一次性验证码登录")',
    'a:has-text("使用一次性验证码登录")',
    'button:has-text("一次性验证码")',
    'a:has-text("一次性验证码")',
    'button:has-text("使用验证码登录")',
    'a:has-text("使用验证码登录")',
    'button:has-text("验证码登录")',
    'a:has-text("验证码登录")',
    'button:has-text("Log in with a one-time code")',
    'a:has-text("Log in with a one-time code")',
    'button:has-text("one-time code")',
    'a:has-text("one-time code")',
    'button:has-text("one-time")',
    'a:has-text("one-time")',
]

_PASSWORD_ERROR_MARKERS = (
    "incorrect",
    "wrong password",
    "invalid",
    "不正确",
    "密码错误",
    "无效",
)

# OTP 页的"重新发送电子邮件"：收码超时后点一次再等一轮。
_OTP_RESEND_SELECTORS = [
    'button:has-text("重新发送电子邮件")',
    'button:has-text("重新发送")',
    'a:has-text("重新发送")',
    'button:has-text("resend")',
    'a:has-text("resend")',
    'button:has-text("Resend")',
]


def _auth_error_text(page) -> str:
    text = _dp_page_text(page)
    for token in _AUTH_ERROR_TOKENS:
        if token in text:
            return token
    return ""


def _fetch_session_via_page(page, log) -> dict:
    session_url = f"{CHATGPT_APP}/api/auth/session"
    deadline = time.time() + 45
    while time.time() < deadline:
        payload = _dp_js_fetch(page, session_url, headers={"accept": "application/json"})
        if int(payload.get("status") or 0) == 200:
            try:
                data = json.loads(str(payload.get("text") or ""))
            except Exception:
                data = None
            if isinstance(data, dict) and data.get("accessToken"):
                return data
        time.sleep(2)
    raise RuntimeError("提取 ChatGPT session 失败：/api/auth/session 未返回 accessToken")


def _build_session_result(page, session_data: dict, log) -> dict:
    cookies = _dp_cookies(page)
    access_token = str(session_data.get("accessToken") or session_data.get("access_token") or "").strip()
    session_token = _extract_session_token_from_cookies(cookies)
    id_token = str(session_data.get("idToken") or "").strip()
    user = session_data.get("user") or {}
    if not isinstance(user, dict):
        user = {}
    account_id = _extract_account_id(access_token) or str(user.get("id") or "")
    cookies_header = "; ".join(f"{k}={v}" for k, v in cookies.items() if v)
    result: dict[str, Any] = {
        "account_id": account_id,
        "access_token": access_token,
        "refresh_token": "",
        "id_token": id_token,
        "session_token": session_token,
        "cookies": cookies_header,
        "profile": {
            "email": str(user.get("email") or ""),
            "name": str(user.get("name") or ""),
        },
    }
    for key, value in cookies.items():
        if "refresh" in key.lower() and value:
            result["refresh_token"] = value
            break
    log(
        f"会话提取: account_id={'yes' if account_id else 'no'} "
        f"access_token={'yes' if access_token else 'no'} "
        f"session_token={'yes' if session_token else 'no'}"
    )
    return result


def _bind_totp_via_page(page, access_token: str) -> str:
    enrollment = _dp_mfa_json(page, MFA_ENROLL_URL, access_token, body={"factor_type": "totp"})
    secret, _session_id, activation_body = prepare_totp_activation(enrollment)
    activation = _dp_mfa_json(page, MFA_ACTIVATE_URL, access_token, body=activation_body)
    if not activation.get("success"):
        raise RuntimeError(f"浏览器内 TOTP 激活未确认: {str(activation)[:160]}")
    return secret


def _dp_mfa_json(page, url: str, access_token: str, *, body: dict[str, Any]) -> dict[str, Any]:
    response = _dp_js_fetch(
        page,
        url,
        method="POST",
        headers={
            "accept": "application/json",
            "authorization": f"Bearer {access_token}",
            "content-type": "application/json",
        },
        body=json.dumps(body, separators=(",", ":")),
        redirect="follow",
    )
    status = int(response.get("status") or 0)
    text = str(response.get("text") or "")
    if status < 200 or status >= 300:
        raise RuntimeError(f"浏览器内 TOTP API 返回 HTTP {status}: {text[:160]}")
    try:
        payload = json.loads(text)
    except Exception as exc:
        raise RuntimeError(f"浏览器内 TOTP API 返回非 JSON: {text[:160]}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError("浏览器内 TOTP API 返回格式无效")
    return payload


_CF_SHIELD_MARKERS = (
    "just a moment",
    "请稍候",
    "verify you are human",
    "正在进行安全验证",
    "安全验证",
    "ray id",
    "由 cloudflare 提供",
)


def _page_is_cf_shield(page) -> bool:
    try:
        title = str(page.title or "").lower()
    except Exception:
        title = ""
    try:
        text = _dp_page_text(page)[:300].lower()
    except Exception:
        text = ""
    return any(marker in title or marker in text for marker in _CF_SHIELD_MARKERS)


def _wait_cloudflare_pass(page, log, timeout: float = 30.0) -> bool:
    """CF managed challenge interstitial（Just a moment / 请稍候 /
    "正在进行安全验证" + Ray ID）：等它自己过；到点还没过就 reload 一次再等。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _page_is_cf_shield(page):
            return True
        time.sleep(2)
    if not _page_is_cf_shield(page):
        return True
    log("CF 盾没自己过，reload 一次再等")
    try:
        page.get(str(page.url or ""), timeout=45)
    except Exception:
        pass
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _page_is_cf_shield(page):
            return True
        time.sleep(2)
    return not _page_is_cf_shield(page)


_CODEX_CONSENT_SELECTORS = [
    'form[action*="/consent"] button[type="submit"]',
    'button[data-dd-action-name*="continue" i]',
    'button[data-dd-action-name*="allow" i]',
    'button:has-text("Continue")',
    'button:has-text("Allow")',
    'button:has-text("Authorize")',
    'button:has-text("继续")',
    'button:has-text("授权")',
    'button:has-text("同意")',
    'button[type="submit"]',
]


def _extract_callback_from_candidates(urls: list[str]) -> tuple[str, str, str]:
    """从捕获到的 URL 列表中提取 (callback_url, code, error)。"""
    from .oauth import _parse_callback_url

    last_err = ""
    for candidate in urls:
        text = str(candidate or "").strip()
        if not text:
            continue
        if "localhost:1455" not in text and "127.0.0.1:1455" not in text and "code=" not in text:
            continue
        parsed = _parse_callback_url(text)
        if parsed.get("code"):
            return text, parsed["code"], ""
        if parsed.get("error"):
            last_err = f"{parsed['error']}: {parsed.get('error_description') or ''}".strip(": ")
    return "", "", last_err


def _exchange_codex_code_in_page(
    page,
    *,
    code: str,
    oauth_start,
    proxy: str | None,
    log,
) -> dict[str, str]:
    from .constants import OAUTH_TOKEN_URL
    from .oauth import submit_callback_url

    # 优先在 auth.openai.com 同源下用浏览器 fetch POST /oauth/token（无 302 重定向限制）
    try:
        cur = str(page.url or "")
        if "auth.openai.com" not in urlparse(cur).netloc:
            page.get("https://auth.openai.com/", timeout=25)
        body = urlencode(
            {
                "grant_type": "authorization_code",
                "client_id": oauth_start.client_id,
                "code": code,
                "redirect_uri": oauth_start.redirect_uri,
                "code_verifier": oauth_start.code_verifier,
            }
        )
        resp = _dp_js_fetch(
            page,
            OAUTH_TOKEN_URL,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            body=body,
            redirect="follow",
        )
        if 200 <= int(resp.get("status") or 0) < 300:
            data = json.loads(str(resp.get("text") or "") or "{}")
            if isinstance(data, dict) and str(data.get("refresh_token") or "").strip():
                return {
                    "access_token": str(data.get("access_token") or "").strip(),
                    "refresh_token": str(data.get("refresh_token") or "").strip(),
                    "id_token": str(data.get("id_token") or "").strip(),
                }
            log(f"浏览器 /oauth/token 返回 HTTP {resp.get('status')}: {str(resp.get('text') or '')[:120]}")
    except Exception as exc:  # noqa: BLE001
        log(f"浏览器内 /oauth/token 换票异常（转协议换票）: {str(exc)[:100]}")

    # 兜底：使用已拿到的 code + verifier 走 submit_callback_url 直接换取三件套
    try:
        callback_url = f"{oauth_start.redirect_uri}?{urlencode({'code': code, 'state': oauth_start.state})}"
        raw = submit_callback_url(
            callback_url=callback_url,
            expected_state=oauth_start.state,
            code_verifier=oauth_start.code_verifier,
            redirect_uri=oauth_start.redirect_uri,
            client_id=oauth_start.client_id,
            token_url=OAUTH_TOKEN_URL,
            proxy_url=proxy,
        )
        data = json.loads(raw or "{}")
        if isinstance(data, dict) and str(data.get("refresh_token") or "").strip():
            return {
                "access_token": str(data.get("access_token") or "").strip(),
                "refresh_token": str(data.get("refresh_token") or "").strip(),
                "id_token": str(data.get("id_token") or "").strip(),
            }
    except Exception as exc:  # noqa: BLE001
        log(f"Codex code 换票失败: {str(exc)[:120]}")
    return {}


def _mint_codex_tokens_in_page(
    page,
    log,
    *,
    proxy: str | None = None,
    email: str = "",
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, str]:
    """在已登录的浏览器会话内执行真正的 Codex OAuth PKCE 导航授权，获取 AT + RT + ID Token。

    修复：原先用 JS ``fetch(redirect:"manual")`` 会因 W3C Fetch 规范返回
    ``opaqueredirect``（``status=0``, ``location=""``），导致 100% 拿不到 code。
    现在改为真实导航 ``page.get(auth_url)`` + CDP ``Network.requestWillBeSent`` 截获
    ``http://localhost:1455/auth/callback?code=...``（并支持自动点击授权/工作区确认页）。
    """
    from .constants import CODEX_CLIENT_ID, CODEX_REDIRECT_URI, CODEX_SCOPE
    from .oauth import generate_oauth_url

    for prompt in ("none", ""):
        if cancel_check and cancel_check():
            return {}
        oauth_start = generate_oauth_url(
            redirect_uri=CODEX_REDIRECT_URI,
            scope=CODEX_SCOPE,
            client_id=CODEX_CLIENT_ID,
            prompt=prompt or "login",
        )
        auth_url = oauth_start.auth_url
        if not prompt:
            # 去掉 prompt=login，允许复用当前浏览器已登录的 auth.openai.com 会话进入授权确认页
            parsed_auth = urlparse(auth_url)
            from urllib.parse import parse_qsl
            q = [(k, v) for k, v in parse_qsl(parsed_auth.query, keep_blank_values=True) if k != "prompt"]
            auth_url = f"{parsed_auth.scheme}://{parsed_auth.netloc}{parsed_auth.path}?{urlencode(q)}"
        captured: list[str] = []

        def _on_request(**params: Any) -> None:
            try:
                req = params.get("request") or {}
                url = str(req.get("url") or "")
                if url and ("localhost:1455" in url or "127.0.0.1:1455" in url or "code=" in url):
                    captured.append(url)
                redir = params.get("redirectResponse") or {}
                headers = redir.get("headers") or {}
                for k, v in headers.items():
                    if str(k).lower() == "location" and v:
                        loc = str(v)
                        if "localhost:1455" in loc or "127.0.0.1:1455" in loc or "code=" in loc:
                            captured.append(loc)
            except Exception:
                pass

        listener_attached = False
        try:
            try:
                page.run_cdp("Network.enable")
                page.driver.set_callback("Network.requestWillBeSent", _on_request, immediate=True)
                listener_attached = True
            except Exception:
                listener_attached = False

            try:
                page.get(auth_url, timeout=25)
            except Exception:
                # 跳转到 http://localhost:1455/auth/callback 时因本地未监听会触发连接拒绝，属正常现象
                pass

            deadline = time.time() + (8.0 if prompt == "none" else 16.0)
            clicked_consent = 0
            found_code = ""
            found_err = ""
            while time.time() < deadline:
                if cancel_check and cancel_check():
                    return {}
                try:
                    cur_url = str(page.url or "")
                except Exception:
                    cur_url = ""
                candidates = list(captured) + ([cur_url] if cur_url else [])
                _cb, code, err = _extract_callback_from_candidates(candidates)
                if code:
                    found_code = code
                    break
                if err:
                    found_err = err
                    break

                # 若停留在 auth.openai.com 的 Codex 授权确认页 / 工作区选择页，自动点一次继续/授权
                if prompt != "none" and "auth.openai.com" in urlparse(cur_url).netloc:
                    has_login_input = bool(
                        _dp_visible_ele(page, EMAIL_INPUT_SELECTORS)[0]
                        or _dp_visible_ele(page, PASSWORD_INPUT_SELECTORS)[0]
                        or _dp_visible_ele(page, OTP_INPUT_SELECTORS)[0]
                    )
                    if not has_login_input and clicked_consent < 2:
                        clicked = _dp_click_first(page, _CODEX_CONSENT_SELECTORS, timeout=1.2)
                        if clicked:
                            clicked_consent += 1
                            log(f"Codex 授权页已点击确认: {clicked}")
                            time.sleep(1.5)
                            continue
                time.sleep(0.5)

            if found_code:
                tokens = _exchange_codex_code_in_page(
                    page,
                    code=found_code,
                    oauth_start=oauth_start,
                    proxy=proxy,
                    log=log,
                )
                if tokens.get("refresh_token"):
                    return tokens
            elif found_err:
                log(f"Codex OAuth (prompt={prompt}) 返回: {found_err[:100]}")
        except Exception as exc:  # noqa: BLE001
            log(f"浏览器 Codex OAuth (prompt={prompt}) 异常: {str(exc)[:120]}")
        finally:
            if listener_attached:
                try:
                    page.driver.set_callback("Network.requestWillBeSent", None, immediate=True)
                except Exception:
                    pass

    # 二级兜底：提取含 auth.openai.com 在内的全域名 Cookie 尝试会话换票
    try:
        from .credential_checks import mint_chatgpt_refresh_token_from_session

        raw_cookies = page.cookies(all_domains=True) or []
        all_cookies = {
            str(c.get("name") or ""): str(c.get("value") or "")
            for c in raw_cookies
            if c.get("name") and c.get("value")
        }
        if all_cookies:
            minted = mint_chatgpt_refresh_token_from_session(
                all_cookies,
                proxy=proxy,
                email=email,
                cancel_check=cancel_check,
                authorization_attempts=2,
                retry_delay_seconds=1.0,
            )
            if str(minted.get("state") or "") == "valid":
                tokens = minted.get("tokens") or {}
                if tokens.get("refresh_token"):
                    return {
                        "access_token": str(tokens.get("access_token") or "").strip(),
                        "refresh_token": str(tokens.get("refresh_token") or "").strip(),
                        "id_token": str(tokens.get("id_token") or "").strip(),
                    }
    except Exception as exc:  # noqa: BLE001
        log(f"全域名 Cookie 换取 Codex RT 兜底未成功: {str(exc)[:100]}")

    log("浏览器 Codex RT 换票未获取到 refresh_token")
    return {}


def _mint_rt_in_page(page, log) -> str:
    tokens = _mint_codex_tokens_in_page(page, log)
    return str(tokens.get("refresh_token") or "")


# ---------------------------------------------------------------------------
# 主流程状态机
# ---------------------------------------------------------------------------


def _browser_registration_flow(
    page,
    email: str,
    password: str,
    otp_callback: Callable[[], str],
    log,
    *,
    bind_totp_2fa: bool = False,
    totp_secret: str = "",
    require_password: bool = True,
    proxy: str | None = None,
    cancel_check: Callable[[], bool] | None = None,
    oauth_mode: str = "web",
) -> dict:
    def _check_cancelled() -> None:
        if cancel_check and cancel_check():
            raise RuntimeError("任务已取消")

    _check_cancelled()
    mode = str(oauth_mode or "web").strip().lower()
    is_codex = mode == "codex"
    device_id = str(uuid.uuid4())
    log(f"开始 ChatGPT 浏览器{'Codex OAuth 登录' if is_codex else '注册/登录'}(Chrome): {email}")

    codex_oauth_start = None
    codex_captured: list[str] = []
    codex_listener_attached = False

    def _on_codex_request(**params: Any) -> None:
        try:
            req = params.get("request") or {}
            url = str(req.get("url") or "")
            if url and ("localhost:1455" in url or "127.0.0.1:1455" in url):
                codex_captured.append(url)
            redir = params.get("redirectResponse") or {}
            headers = redir.get("headers") or {}
            for k, v in headers.items():
                if str(k).lower() == "location" and v:
                    loc = str(v)
                    if "localhost:1455" in loc or "127.0.0.1:1455" in loc:
                        codex_captured.append(loc)
        except Exception:
            pass

    if is_codex:
        from .constants import CODEX_CLIENT_ID, CODEX_REDIRECT_URI, CODEX_SCOPE
        from .oauth import generate_oauth_url

        codex_oauth_start = generate_oauth_url(
            redirect_uri=CODEX_REDIRECT_URI,
            scope=CODEX_SCOPE,
            client_id=CODEX_CLIENT_ID,
            prompt="login",
        )
        try:
            page.run_cdp("Network.enable")
            page.driver.set_callback("Network.requestWillBeSent", _on_codex_request, immediate=True)
            codex_listener_attached = True
        except Exception:
            codex_listener_attached = False
        try:
            page.get(codex_oauth_start.auth_url, timeout=60)
        except Exception:
            pass
    else:
        page.get(f"{CHATGPT_APP}/auth/login", timeout=60)

    try:
        if not _wait_cloudflare_pass(page, log):
            raise RuntimeError("CF 盾未过（正在进行安全验证）: " + str(page.url or "")[:90])
        time.sleep(1.5)

        entry_submitted = False
        email_selector = _dp_fill_email(page, email)
        if email_selector:
            log(f"登录页已填邮箱: {email_selector}")
            submit = _dp_click_first(page, EMAIL_SUBMIT_SELECTORS, timeout=5)
            if not submit:
                submit = _dp_js_click(page, email_selector, EMAIL_SUBMIT_SELECTORS)
            if not submit:
                _dp_press_enter(page, email_selector)
                log("登录页已用 Enter 提交邮箱")
            else:
                log(f"登录页已点击: {submit}")
            entry_submitted = True
        elif not is_codex:
            log("登录页未找到邮箱输入框，改用浏览器内 signin")
            authorize_url = _start_browser_signin_via_fetch(page, email, device_id, log)
            if not authorize_url:
                raise RuntimeError("邮箱页无输入框且浏览器内 signin 失败")
            page.get(authorize_url, timeout=60)

        time.sleep(1.5)
        seen: dict[str, int] = {}
        password_submitted = False
        password_stage_started_at: float | None = None
        password_submitted_at: float | None = None
        password_submit_retried = False
        password_fallback_requested_at: float | None = None
        password_fallback_attempts = 0
        otp_fallback_tried = False
        otp_submitted = False
        totp_submitted = False
        about_you_submitted = False

        for step in range(24):
            _check_cancelled()
            # Codex 直连 OAuth 模式：每步优先检查是否已截获 localhost:1455/auth/callback?code=...
            if is_codex and codex_oauth_start is not None:
                try:
                    cur_codex_url = str(page.url or "")
                except Exception:
                    cur_codex_url = ""
                _cb, codex_code, codex_err = _extract_callback_from_candidates(
                    list(codex_captured) + ([cur_codex_url] if cur_codex_url else [])
                )
                if codex_code:
                    log("Codex OAuth 已截获授权 code，正在换取 AT + RT...")
                    tokens = _exchange_codex_code_in_page(
                        page,
                        code=codex_code,
                        oauth_start=codex_oauth_start,
                        proxy=proxy,
                        log=log,
                    )
                    if not tokens.get("access_token") and not tokens.get("refresh_token"):
                        raise RuntimeError("Codex OAuth code 换取 token 失败")
                    codex_at = str(tokens.get("access_token") or "").strip()
                    codex_rt = str(tokens.get("refresh_token") or "").strip()
                    codex_id = str(tokens.get("id_token") or "").strip()
                    from .oauth import _jwt_claims_no_verify
                    account_id = ""
                    for _tok in (codex_id, codex_at):
                        _auth = _jwt_claims_no_verify(_tok).get("https://api.openai.com/auth")
                        if isinstance(_auth, dict) and _auth.get("chatgpt_account_id"):
                            account_id = str(_auth["chatgpt_account_id"]).strip()
                            break
                    account_id = account_id or _extract_account_id(codex_id) or _extract_account_id(codex_at)
                    log(
                        f"Codex OAuth 换票完成: account_id={'yes' if account_id else 'no'} "
                        f"access_token={'yes' if codex_at else 'no'} "
                        f"refresh_token={'yes' if codex_rt else 'no'} "
                        f"id_token={'yes' if codex_id else 'no'}"
                    )
                    return {
                        "account_id": account_id,
                        "access_token": codex_at,
                        "codex_access_token": codex_at,
                        "refresh_token": codex_rt,
                        "id_token": codex_id,
                        "session_token": "",
                        "cookies": "",
                        "password_registered": bool(password_submitted),
                    }
                if codex_err:
                    raise RuntimeError(f"Codex OAuth 授权失败: {codex_err[:140]}")

            if not _wait_cloudflare_pass(page, log, timeout=8):
                raise RuntimeError(
                    "CF 盾未过（正在进行安全验证）: " + str(page.url or "")[:90]
                )
            _check_cancelled()
            cookies = _dp_cookies(page)
            stage = _derive_stage(page, cookies)
            current_url = str(page.url or "")[:120]
            seen[stage] = seen.get(stage, 0) + 1
            log(f"注册推进 step={step + 1} stage={stage} url={current_url} seen={seen[stage]}")
            stuck_limit = 12 if stage in {"otp", "email_verification", "entry"} else 5
            if stage != "password" and stage != "totp" and seen[stage] > stuck_limit:
                _dp_dump_debug(page, "stuck", log)
                raise RuntimeError(f"注册状态卡住: stage={stage} url={current_url}")

            if stage == "add_phone":
                raise RuntimeError(f"codex_unregistered: 跳转 add-phone（未注册 Codex）: {current_url}")

            # Codex 授权确认页 / 工作区选择页（auth.openai.com 上无登录输入框时点继续/授权）
            if is_codex and stage == "unknown" and "auth.openai.com" in urlparse(current_url).netloc:
                has_login_input = bool(
                    _dp_visible_ele(page, EMAIL_INPUT_SELECTORS)[0]
                    or _dp_visible_ele(page, PASSWORD_INPUT_SELECTORS)[0]
                    or _dp_visible_ele(page, OTP_INPUT_SELECTORS)[0]
                    or _dp_visible_ele(page, _TOTP_INPUT_SELECTORS)[0]
                )
                if not has_login_input:
                    clicked = _dp_click_first(page, _CODEX_CONSENT_SELECTORS, timeout=2)
                    if clicked:
                        log(f"Codex 授权/工作区页已点击: {clicked}")
                        time.sleep(2)
                        continue

            if stage == "complete":
                if not password_submitted and not totp_secret and require_password:
                    raise RuntimeError(
                        "注册会话已建立，但 OpenAI 端未完成密码设置；拒绝保存无密码账号"
                    )
                log("注册完成：会话已建立")
                result = _build_session_result(page, _fetch_session_via_page(page, log), log)
                result["password_registered"] = bool(password_submitted)
                if bind_totp_2fa:
                    log("正在复用注册浏览器会话绑定 TOTP 2FA...")
                    try:
                        secret = _bind_totp_via_page(page, str(result.get("access_token") or ""))
                    except Exception as exc:
                        result["totp_2fa"] = {
                            "requested": True,
                            "bound": False,
                            "secret": "",
                            "error": str(exc)[:200],
                        }
                        log(f"浏览器会话内 TOTP 2FA 绑定失败: {exc}", level="warning")
                    else:
                        result["totp_2fa"] = {
                            "requested": True,
                            "bound": True,
                            "secret": secret,
                            "error": "",
                        }
                        log("浏览器会话内 TOTP 2FA 绑定并激活成功")
                if is_codex or bind_totp_2fa:
                    codex_tokens = _mint_codex_tokens_in_page(
                        page,
                        log,
                        proxy=proxy,
                        email=email,
                        cancel_check=cancel_check,
                    )
                    if codex_tokens.get("refresh_token"):
                        result["refresh_token"] = codex_tokens["refresh_token"]
                        if codex_tokens.get("access_token"):
                            result["codex_access_token"] = codex_tokens["access_token"]
                        if codex_tokens.get("id_token"):
                            result["id_token"] = codex_tokens["id_token"]
                        log("浏览器会话内 Codex OAuth 换票成功（已获 RT）")
                return result

            if stage == "password":
                now = time.monotonic()
                if password_stage_started_at is None:
                    password_stage_started_at = now
                if now - password_stage_started_at >= 60:
                    raise RuntimeError(f"密码设置页 60 秒未完成: url={current_url}")
                # 重登场景（require_password=False）且具备收码能力：优先直接切到一次性验证码登录，
                # 避免仅用验证码注册的账号误走填密码导致登录失败。
                if not require_password and otp_callback and not otp_fallback_tried and not password_submitted:
                    clicked = _dp_click_first(page, _OTP_LOGIN_FALLBACK_SELECTORS, timeout=3)
                    otp_fallback_tried = True
                    if clicked:
                        log(f"密码页已直接切换到验证码登录: {clicked}")
                        time.sleep(2)
                        continue
                if password_submitted:
                    submitted_at = password_submitted_at or now
                    elapsed = now - submitted_at
                    if elapsed >= 45:
                        raise RuntimeError(f"密码提交后 45 秒未跳转: url={current_url}")
                    if not require_password and otp_callback:
                        page_txt_lower = _dp_page_text(page).lower()
                        has_pw_err = any(m in page_txt_lower for m in _PASSWORD_ERROR_MARKERS)
                        if has_pw_err or elapsed >= 6:
                            clicked = _dp_click_first(page, _OTP_LOGIN_FALLBACK_SELECTORS, timeout=2.5)
                            if clicked:
                                log(f"密码登录未通过，已切换到验证码登录: {clicked}")
                                password_submitted = False
                                time.sleep(2)
                                continue
                    if elapsed >= 12 and not password_submit_retried:
                        clicked = _dp_click_first(page, PASSWORD_SUBMIT_SELECTORS, timeout=3)
                        if not clicked:
                            selector = _dp_visible_ele(page, PASSWORD_INPUT_SELECTORS)[0]
                            if selector:
                                _dp_press_enter(page, selector)
                        password_submit_retried = True
                        log("密码页未跳转，已重试提交一次", level="warning")
                    time.sleep(2)
                    continue
                selector, _ = _dp_wait_any(page, PASSWORD_INPUT_SELECTORS, timeout=15)
                if not selector:
                    continue
                if not str(password or "").strip():
                    if otp_callback:
                        clicked = _dp_click_first(page, _OTP_LOGIN_FALLBACK_SELECTORS, timeout=3)
                        if clicked:
                            log(f"账号无密码，已切换到验证码登录: {clicked}")
                            time.sleep(2)
                            continue
                    raise RuntimeError(f"登录到密码页但账号无密码且未找到验证码登录入口: url={current_url}")
                _dp_fill(page, selector, password)
                log("已填登录密码")
                clicked = _dp_click_first(page, PASSWORD_SUBMIT_SELECTORS, timeout=6)
                if not clicked:
                    _dp_press_enter(page, selector)
                    log("密码页已用 Enter 提交")
                password_submitted = True
                password_submitted_at = time.monotonic()
                time.sleep(2)
                continue

            if stage == "totp":
                if not str(totp_secret or "").strip():
                    raise RuntimeError(f"登录到 TOTP 步骤但无保存的 TOTP 密钥: url={current_url}")
                if totp_submitted:
                    time.sleep(2)
                    continue
                selector, _ = _dp_wait_any(page, _TOTP_INPUT_SELECTORS, timeout=10)
                if not selector:
                    selector, _ = _dp_wait_any(page, OTP_INPUT_SELECTORS, timeout=5)
                if not selector:
                    continue
                _dp_fill(page, selector, totp_code(str(totp_secret)))
                log("已填 TOTP 验证码")
                clicked = _dp_click_first(page, PASSWORD_SUBMIT_SELECTORS, timeout=6)
                if not clicked:
                    _dp_press_enter(page, selector)
                totp_submitted = True
                time.sleep(3)
                continue

            if stage == "otp":
                if otp_submitted:
                    time.sleep(2)
                    continue
                if not otp_callback:
                    raise RuntimeError("注册需要邮箱验证码但未提供 otp_callback")
                if (
                    require_password
                    and password_fallback_attempts < 1
                    and password_fallback_requested_at is None
                ):
                    # 老登录页可能还挂着"使用密码继续"入口（有界探一次）；
                    # 新号注册页已经没有了——密码步骤改在验证码之后出现。
                    clicked = _dp_click_first(
                        page, _PASSWORD_FALLBACK_SELECTORS_ALL, timeout=6
                    )
                    password_fallback_attempts += 1
                    if clicked:
                        password_fallback_requested_at = time.monotonic()
                        log(f"已从无密码 OTP 注册切换到密码注册: {clicked}")
                        time.sleep(2)
                        continue
                if (
                    require_password
                    and password_fallback_requested_at is not None
                    and time.monotonic() - password_fallback_requested_at >= 30
                ):
                    raise RuntimeError("已选择密码注册，但 30 秒内未进入密码设置页")
                log("等待邮箱验证码...")
                _check_cancelled()
                try:
                    code = str(otp_callback() or "").strip()
                except Exception as exc:  # noqa: BLE001
                    _check_cancelled()
                    # D1/边缘偶发不发信：点"重新发送"再等一轮。
                    log(f"验证码等待失败（{str(exc)[:80]}），点重发再等一轮")
                    _dp_click_first(page, _OTP_RESEND_SELECTORS, timeout=5)
                    time.sleep(3)
                    _check_cancelled()
                    try:
                        code = str(otp_callback() or "").strip()
                    except Exception:
                        _check_cancelled()
                        code = ""
                _check_cancelled()
                if not code:
                    raise RuntimeError("未获取到邮箱验证码")
                selector, _ = _dp_wait_any(page, OTP_INPUT_SELECTORS, timeout=15)
                if not selector:
                    continue
                _dp_fill(page, selector, code)
                log("已填验证码")
                clicked = _dp_click_first(page, PASSWORD_SUBMIT_SELECTORS, timeout=6)
                if not clicked:
                    _dp_press_enter(page, selector)
                    log("验证码页已用 Enter 提交")
                otp_submitted = True
                time.sleep(3)
                continue

            if stage == "about_you":
                if not about_you_submitted:
                    age = _generate_age()
                    name = _generate_name()
                    birthdate = _generate_birthdate(age)
                    name_selector = _dp_visible_ele(page, NAME_INPUT_SELECTORS)[0]
                    if name_selector:
                        _dp_fill(page, name_selector, name)
                        log(f"已填姓名: {name}")
                    age_selector = _dp_visible_ele(page, AGE_INPUT_SELECTORS)[0]
                    if age_selector:
                        _dp_fill(page, age_selector, str(age))
                        log(f"已填年龄: {age}")
                    time.sleep(1.0)
                    birthday_filled = False
                    for sel in BIRTHDAY_INPUT_SELECTORS:
                        try:
                            ele = page.ele(_dp_locator(sel), timeout=0.3)
                            if ele and ele.states.is_displayed:
                                birthday_filled = bool(str(ele.value or "").strip())
                                break
                        except Exception:
                            continue
                    if not birthday_filled:
                        _sync_hidden_birthday_input(page, birthdate, log)
                        log(f"前端未自动计算生日，已 JS 兜底: {birthdate}")
                    submit_selector = _dp_wait_submit_enabled(page, ABOUT_YOU_SUBMIT_SELECTORS, timeout=25)
                    if not submit_selector:
                        _dp_dump_debug(page, "about_you_stuck", log)
                        raise RuntimeError("about_you 提交按钮长时间不可用（表单未通过校验）")
                    _dp_click_first(page, [submit_selector], timeout=8)
                    log("about_you 已提交")
                    about_you_submitted = True
                wait_deadline = time.time() + 60
                while time.time() < wait_deadline:
                    _check_cancelled()
                    if _derive_stage(page, _dp_cookies(page)) != "about_you":
                        break
                    time.sleep(2)
                if _derive_stage(page, _dp_cookies(page)) == "about_you":
                    about_you_submitted = False
                    _dp_dump_debug(page, "about_you_stuck", log)
                    log("about_you 提交后 60s 未跳转，允许重试", level="warning")
                time.sleep(1)
                continue

            if stage == "email_verification":
                error_text = _dp_page_text(page)
                for token in (
                    "身份验证错误",
                    "Authentication Error",
                    "已被删除或停用",
                    "deleted or deactivated",
                    "已被停用",
                ):
                    if token in error_text:
                        raise RuntimeError(f"注册流程报错: {error_text[:160]}")
                clicked = _dp_click_first(page, EMAIL_SUBMIT_SELECTORS, timeout=3)
                if clicked:
                    log(f"邮箱验证页已点击: {clicked}")
                time.sleep(1.5)
                continue

            if stage == "entry":
                if not entry_submitted:
                    email_selector = _dp_fill_email(page, email)
                    if email_selector:
                        _dp_click_first(page, EMAIL_SUBMIT_SELECTORS, timeout=5)
                        _dp_js_click(page, email_selector, EMAIL_SUBMIT_SELECTORS)
                        entry_submitted = True
                        log("已重新提交邮箱")
                else:
                    # signin 跳转在 CF/D1 慢的时候能拖十几秒：在一步里等够，
                    # 别把"正在跳转"误判成卡住。
                    wait_deadline = time.time() + 20
                    while time.time() < wait_deadline:
                        _check_cancelled()
                        if _derive_stage(page, _dp_cookies(page)) != "entry":
                            break
                        time.sleep(2)
                continue

            error_text = _auth_error_text(page)
            if error_text:
                raise RuntimeError(f"注册流程报错: {error_text}")
            time.sleep(1.5)

        raise RuntimeError("注册状态机超出最大步数")
    finally:
        if codex_listener_attached:
            try:
                page.driver.set_callback("Network.requestWillBeSent", None, immediate=True)
            except Exception:
                pass


def _sync_hidden_birthday_input(page, birthdate: str, log) -> bool:
    for selector in BIRTHDAY_INPUT_SELECTORS:
        try:
            ele = page.ele(_dp_locator(selector), timeout=0.4)
            if ele and ele.states.is_displayed:
                ele.click()
                ele.clear()
                ele.input(birthdate)
                return True
        except Exception:
            continue
    for selector in BIRTHDAY_INPUT_SELECTORS:
        try:
            set_ok = page.run_js(
                """async (args) => {
                    const el = document.querySelector(args.sel);
                    if (!el) return false;
                    el.value = args.value;
                    el.dispatchEvent(new Event('input', {bubbles: true}));
                    el.dispatchEvent(new Event('change', {bubbles: true}));
                    return true;
                }""",
                {"sel": _dp_plain_css(selector), "value": birthdate},
            )
            if set_ok:
                return True
        except Exception:
            continue
    return False


def _dp_wait_submit_enabled(page, selectors: list[str], *, timeout: float = 25.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for selector in selectors:
            try:
                ele = page.ele(_dp_locator(selector), timeout=0.3)
                if not ele or not ele.states.is_displayed:
                    continue
                if not ele.attr("disabled"):
                    return selector
            except Exception:
                continue
        time.sleep(0.5)
    return None


def _start_browser_signin_via_fetch(page, email: str, device_id: str, log) -> str:
    try:
        csrf_resp = _dp_js_fetch(page, f"{CHATGPT_APP}/api/auth/csrf")
        csrf_token = ""
        if csrf_resp.get("status") == 200:
            csrf_token = str((json.loads(csrf_resp["text"]) or {}).get("csrfToken") or "")
    except Exception as exc:
        log(f"获取 CSRF token 失败: {exc}", level="warning")
        csrf_token = ""
    if not csrf_token:
        return ""
    query = urlencode({
        "prompt": "login",
        "ext-oai-did": device_id,
        "auth_session_logging_id": str(uuid.uuid4()),
        "screen_hint": "login_or_signup",
        "login_hint": email,
    })
    body = urlencode({
        "callbackUrl": f"{CHATGPT_APP}/",
        "csrfToken": csrf_token,
        "json": "true",
    })
    result = _dp_js_fetch(
        page,
        f"{CHATGPT_APP}/api/auth/signin/openai?{query}",
        method="POST",
        headers={
            "accept": "application/json",
            "referer": f"{CHATGPT_APP}/",
            "origin": CHATGPT_APP,
            "content-type": "application/x-www-form-urlencoded",
        },
        body=body,
        redirect="follow",
    )
    if result.get("ok"):
        try:
            data = json.loads(str(result.get("text") or ""))
            return str((data or {}).get("url") or "").strip()
        except Exception:
            return ""
    return ""


# ---------------------------------------------------------------------------
# 执行器
# ---------------------------------------------------------------------------


class DrissionBrowserRegister:
    """Chrome(DrissionPage) 注册/登录执行器 —— ChatGPTBrowserRegister 的同机替代。

    每个账号一个独立 Chrome 实例（独立 user-data-dir，cookie 隔离）；
    形态默认有头（本机验证过），``CHATGPT_BROWSER_HEADLESS=1`` 切无头。
    """

    def __init__(
        self,
        *,
        headless: bool = False,
        proxy: str | None = None,
        otp_callback: Callable[[], str] | None = None,
        bind_totp_2fa: bool = False,
        totp_secret: str = "",
        require_password: bool = True,
        log_fn: Callable[..., Any] = print,
        cancel_check: Callable[[], bool] | None = None,
        on_browser_created: Callable[[Any], None] | None = None,
        oauth_mode: str = "web",
    ):
        self.headless = _browser_headless() or bool(headless)
        self.proxy = proxy
        self.otp_callback = otp_callback
        self.bind_totp_2fa = bool(bind_totp_2fa)
        self.totp_secret = str(totp_secret or "")
        self.require_password = bool(require_password)
        self.log = log_fn
        self.cancel_check = cancel_check
        self.on_browser_created = on_browser_created
        self.oauth_mode = str(oauth_mode or "web").strip().lower()

    def _build_options(self):
        from DrissionPage import ChromiumOptions
        from .browser_chrome import allocate_debug_port

        port = allocate_debug_port()
        co = ChromiumOptions(read_file=False)
        co.set_local_port(port)
        co.set_argument("--no-sandbox")
        co.set_argument("--disable-gpu")
        co.set_argument("--disable-dev-shm-usage")
        co.set_argument("--disable-software-rasterizer")
        co.set_timeouts(base=1)
        if self.proxy:
            co.set_proxy(str(self.proxy))
        if self.headless:
            co.headless()
        if _TURNSTILE_PATCH_DIR.is_dir():
            co.add_extension(str(_TURNSTILE_PATCH_DIR))
        self._user_data_dir = tempfile.mkdtemp(prefix="abai_register_")
        co.set_user_data_path(self._user_data_dir)
        # 确保端口不被 set_user_data_path 影响
        co.set_local_port(port)
        self._debug_port = port
        return co

    def run(self, email: str, password: str) -> dict:
        from DrissionPage import Chromium

        if self.cancel_check and self.cancel_check():
            raise RuntimeError("任务已取消")
        co = self._build_options()
        self.log(f"启动 Chrome 浏览器注册 (headless={self.headless}, port={getattr(self, '_debug_port', '?')})")
        browser = Chromium(co)
        if self.on_browser_created is not None:
            try:
                self.on_browser_created(browser)
            except Exception:
                pass
        try:
            tabs = browser.get_tabs()
            page = tabs[-1] if tabs else browser.new_tab()
            final = _browser_registration_flow(
                page,
                email,
                password,
                self.otp_callback or (lambda: ""),
                self.log,
                bind_totp_2fa=self.bind_totp_2fa,
                totp_secret=self.totp_secret,
                require_password=self.require_password,
                proxy=self.proxy,
                cancel_check=self.cancel_check,
                oauth_mode=self.oauth_mode,
            )
        finally:
            try:
                browser.quit()
            except Exception:
                pass
            if getattr(self, "_user_data_dir", "") and Path(self._user_data_dir).is_dir():
                shutil.rmtree(self._user_data_dir, ignore_errors=True)
                self._user_data_dir = ""
        result = dict(final)
        result.update({
            "email": email,
            "password": password,
            "platform": "chatgpt",
            "_registration_proxy": self.proxy or "",
        })
        return result


__all__ = ["DrissionBrowserRegister", "_browser_registration_flow"]
