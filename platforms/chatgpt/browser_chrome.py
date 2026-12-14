"""DrissionPage/Chrome 浏览器验活池 —— 这台机器上跑得通的浏览器后端。

camoufox/playwright 的启动链在 Windows DSH 沙箱下各种 fast-fail（空 env 弹
"Could not find profile folder"、stdin EOF、fd 3/4、exit 1，见 coreBundle 的
补丁注释）；DrissionPage 直接 CDP 连系统 Chrome，grok-register 项目在同机
验证过这条路，而且真 Chrome 过 Cloudflare 首页 challenge 是一次过的
（协议客户端在坏窗口几千次重试都过不去）。

``DrissionFetchPool`` 与 ``BrowserFetchPool`` 接口对齐：
``browser_fetch(url, method=, headers=, body=) -> {status, text, headers}``、
上下文管理器、``close()``。``open_fetch_pool``（browser_verify.py）按
``CHATGPT_BROWSER_BACKEND`` 选后端（默认 drissionpage，camoufox 回旧路）。

浏览器形态默认**有头**（grok-register 同款、本机验证过）；
``CHATGPT_BROWSER_HEADLESS=1`` 切无头。
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import time
import tempfile
import threading
from urllib.parse import urlparse
from pathlib import Path
from typing import Any, Callable

_PORT_ALLOC_LOCK = threading.Lock()
_RESERVED_PORTS: dict[int, float] = {}
_PORT_RESERVE_TTL_SECONDS = 60.0


def allocate_debug_port() -> int:
    """线程安全分配独立的本地 Chrome CDP 调试端口。

    注意：DrissionPage 的 ``co.set_user_data_path()`` 会把 ``_auto_port`` 重置为
    ``False``，导致多个并发线程退回默认端口 9222 并互相争抢同一个 Chrome 实例。
    显式分配唯一端口并调用 ``co.set_local_port(port)`` 可确保每个实例真正独立。
    """
    now = time.monotonic()
    with _PORT_ALLOC_LOCK:
        expired = [p for p, ts in _RESERVED_PORTS.items() if now - ts > _PORT_RESERVE_TTL_SECONDS]
        for p in expired:
            _RESERVED_PORTS.pop(p, None)
        for _ in range(64):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = int(sock.getsockname()[1])
            if port in _RESERVED_PORTS or port == 9222:
                continue
            _RESERVED_PORTS[port] = now
            return port
    raise RuntimeError("未能分配可用的 Chrome 调试端口")

# grok-register 同款 Chrome 扩展：patch MouseEvent.screenX/screenY，
# Cloudflare Turnstile 要求真实屏幕坐标时才认。
_TURNSTILE_PATCH_DIR = Path(__file__).resolve().parent / "turnstile_patch"

# 预热 tab 的候选落点：不同 origin 的文档 CSP 不一样（api.openai.com 的
# robots.txt 文档会把 fetch 挡成 "Failed to fetch"），逐个候选试到
# 同源 probe fetch 能通为止。
_WARM_CANDIDATES = ("/robots.txt", "/v1/me", "/favicon.ico", "/")
_WARM_PROBE_JS = """
  async (u) => {
    try {
      const resp = await fetch(u, { redirect: "manual" });
      return { ok: true, status: resp.status };
    } catch (e) {
      return { ok: false, error: String((e && e.message) || e) };
    }
  }
"""


def _browser_headless() -> bool:
    return os.getenv("CHATGPT_BROWSER_HEADLESS", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _otp_callback_for(email: str, proxy: str | None) -> Callable[[], str] | None:
    """按账号邮箱取 Cloud Mail 验证码回调（浏览器登录的 OTP 分支用）。"""
    try:
        from sqlmodel import Session, select

        from core.db import AccountModel, engine
        from core.platform_accounts import build_platform_account
        from platforms.chatgpt.credential_checks import _build_protocol_login_otp_callback

        with Session(engine) as session:
            model = session.exec(
                select(AccountModel).where(AccountModel.email == email)
            ).first()
            if model is None:
                return None
            account = build_platform_account(session, model)
        extra = dict(account.extra or {})
        return _build_protocol_login_otp_callback(
            str(email or ""),
            list(extra.get("provider_accounts") or []),
            proxy=proxy,
            deadline=time.monotonic() + 240.0,
            cancel_check=None,
        )
    except Exception:
        return None


class DrissionFetchPool:
    """一个 Chrome 实例 + 锁串行化的 CDP fetch（走浏览器网络栈）。

    AT 校验单请求很快，串行化足够；``concurrency`` 保留给调用方语义对齐，
    实际在锁上排队。
    """

    def __init__(
        self,
        *,
        headless: bool = False,
        proxy: str | None = None,
        concurrency: int = 1,
        timeout_ms: int = 30000,
    ):
        from DrissionPage import Chromium, ChromiumOptions

        # 调用方（401 任务）沿用 camoufox 时代传的 headless=True；但 DrissionPage
        # 路径在本机只验证过**有头** Chrome（grok-register 同款）。这里忽略调用方
        # 的 headless 旗标，统一由 CHATGPT_BROWSER_HEADLESS 环境开关决定形态。
        self._headless = _browser_headless()
        self._timeout_ms = max(int(timeout_ms or 30000), 1000)
        self._concurrency = max(int(concurrency or 1), 1)

        port = allocate_debug_port()
        co = ChromiumOptions(read_file=False)
        co.set_local_port(port)
        co.set_argument("--no-sandbox")
        co.set_argument("--disable-gpu")
        co.set_argument("--disable-dev-shm-usage")
        co.set_argument("--disable-software-rasterizer")
        co.set_timeouts(base=1)
        if proxy:
            co.set_proxy(str(proxy))
        if self._headless:
            co.headless()
        if _TURNSTILE_PATCH_DIR.is_dir():
            co.add_extension(str(_TURNSTILE_PATCH_DIR))
        self._user_data_dir = tempfile.mkdtemp(prefix="abai_chrome_")
        co.set_user_data_path(self._user_data_dir)
        # 再次确认端口未被 set_user_data_path 重置
        co.set_local_port(port)
        self._debug_port = port

        self._browser = Chromium(co)
        tabs = self._browser.get_tabs()
        self._page = tabs[-1] if tabs else self._browser.new_tab()
        self._lock = threading.Lock()
        self._closed = False
        self._proxy = proxy
        self._browser_login: Callable[..., dict[str, Any]] | None = None
        # 每个目标 origin 一个预热 tab：fetch 必须同源才能带上该域的
        # cookie / CF clearance（about:blank 跨域 fetch 会被 CORS 挡）。
        self._origin_tabs: dict[str, Any] = {}
        self._warmed_origins: set[str] = set()

    @property
    def browser_fetch(self) -> Callable[..., dict[str, Any]]:
        return self._browser_fetch

    @property
    def browser_login(self) -> Callable[..., dict[str, Any]] | None:
        """401 恢复登录兜底：Chrome 驱动密码+TOTP / 邮箱验证码登录。

        签名与 BrowserFetchPool.browser_login 对齐：
        ``(email, password, totp_secret, *, proxy=None, log=None)`` →
        ``{"state", "message", "tokens"}``。
        """
        if self._browser_login is None:
            self._browser_login = self._make_browser_login()
        return self._browser_login

    def _make_browser_login(self) -> Callable[..., dict[str, Any]]:
        from platforms.chatgpt.browser_drission import DrissionBrowserRegister

        def _login(
            email: str,
            password: str,
            totp_secret: str = "",
            *,
            proxy: str | None = None,
            log: Callable[..., Any] | None = None,
            **_kwargs: Any,
        ) -> dict[str, Any]:
            emit = log or (lambda *_args, **_kwargs: None)
            worker = DrissionBrowserRegister(
                headless=False,
                proxy=proxy or self._proxy,
                otp_callback=_otp_callback_for(email, proxy or self._proxy),
                totp_secret=totp_secret,
                # 401 恢复登录：老账号免密直登优先，密码不匹配回退验证码。
                require_password=False,
                log_fn=emit,
            )
            try:
                result = worker.run(str(email or ""), str(password or ""))
            except Exception as exc:
                return {"state": "invalid", "message": str(exc)[:300], "tokens": {}}
            access_token = str(result.get("access_token") or "").strip()
            tokens: dict[str, Any] = {}
            for key in ("access_token", "refresh_token", "id_token", "session_token", "cookies"):
                value = result.get(key)
                if value not in (None, ""):
                    tokens[key] = value
            message = (
                "Chrome 浏览器登录已签发新凭据"
                if access_token
                else "Chrome 浏览器登录未返回 access token"
            )
            return {
                "state": "valid" if access_token else "invalid",
                "message": message,
                "tokens": tokens,
            }

        return _login

    def _browser_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self._closed:
                return {"status": 0, "text": "chrome fetch pool is closed", "headers": {}}
            parsed = urlparse(str(url or ""))
            origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else ""
            tab = self._page
            if origin:
                tab = self._warm_tab(origin)
            # DrissionPage 4.1 的 run_js 只收标量参数（list 会报"不支持参数"），
            # 所以把整包参数序列化成单个 JSON 字符串传进去。
            script = """
              async (payloadJson) => {
                const payload = JSON.parse(payloadJson);
                const resp = await fetch(payload.url, {
                  method: payload.method,
                  headers: payload.headers || {},
                  body: payload.body === "" ? null : payload.body,
                  redirect: "manual",
                });
                let text = "";
                try { text = await resp.text(); } catch (e) { text = ""; }
                const hs = {};
                resp.headers.forEach((v, k) => { hs[k] = v; });
                return { status: resp.status, headers: hs, text: text };
              }
            """
            payload = json.dumps(
                {
                    "url": str(url),
                    "method": str(method or "GET").upper(),
                    "headers": headers or {},
                    "body": "" if body is None else str(body),
                },
                ensure_ascii=False,
            )
            timeout = (self._timeout_ms / 1000.0) + 5.0
            result = None
            for attempt in range(2):
                try:
                    result = tab.run_js(script, payload, timeout=timeout)
                    break
                except Exception as exc:
                    # "页面已被刷新/请等待加载完成" 是预热导航后的瞬态错误。
                    if attempt == 0 and ("刷新" in str(exc) or "refresh" in str(exc).lower()):
                        time.sleep(0.8)
                        continue
                    # 预热落点被 CSP 挡掉 fetch 时换下一个候选重预热再试一次。
                    if attempt == 0 and origin and "Failed to fetch" in str(exc):
                        self._warmed_origins.discard(origin)
                        tab = self._warm_tab(origin)
                        continue
                    return {
                        "status": 0,
                        "text": f"chrome fetch failed: {str(exc)[:180]}",
                        "headers": {},
                    }
            if not isinstance(result, dict):
                return {"status": 0, "text": f"chrome fetch bad result: {str(result)[:120]}", "headers": {}}
            raw_headers = result.get("headers") or {}
            try:
                raw_headers = {str(k): str(v) for k, v in dict(raw_headers).items()}
            except Exception:
                raw_headers = {}
            return {
                "status": int(result.get("status") or 0),
                "text": str(result.get("text") or ""),
                "headers": raw_headers,
            }

    def _warm_tab(self, origin: str) -> Any:
        tab = self._origin_tabs.get(origin)
        if tab is None:
            tab = self._browser.new_tab()
            self._origin_tabs[origin] = tab
        if origin in self._warmed_origins:
            return tab
        timeout = (self._timeout_ms / 1000.0) + 10.0
        netloc = urlparse(origin).netloc
        for suffix in _WARM_CANDIDATES:
            url = origin + suffix
            try:
                tab.get(url, timeout=timeout)
                try:
                    tab.wait.doc_loaded(5)
                except Exception:
                    pass
            except Exception:
                continue
            if urlparse(str(tab.url or "")).netloc != netloc:
                continue
            try:
                probe = tab.run_js(_WARM_PROBE_JS, url, timeout=timeout)
            except Exception:
                continue
            if isinstance(probe, dict) and probe.get("ok"):
                self._warmed_origins.add(origin)
                break
        return tab

    def inject_session_cookie(self, token: str) -> bool:
        """把网页 session_token 注进浏览器 profile（fetch 的 forbidden header
        丢不掉 cookie 商店里的值）：让后续 browser_fetch 带上网页会话。"""
        token = str(token or "").strip()
        if not token:
            return False
        with self._lock:
            try:
                self._page.set.cookies = [
                    {
                        "name": "__Secure-next-auth.session-token",
                        "value": token,
                        "domain": ".chatgpt.com",
                        "path": "/",
                        "secure": True,
                        "sameSite": "Lax",
                    }
                ]
                return True
            except Exception:
                return False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._origin_tabs.clear()
        self._warmed_origins.clear()
        try:
            self._browser.quit()
        except Exception:
            pass
        if self._user_data_dir and os.path.isdir(self._user_data_dir):
            shutil.rmtree(self._user_data_dir, ignore_errors=True)
            self._user_data_dir = ""

    def __enter__(self) -> "DrissionFetchPool":
        return self

    def __exit__(self, *_args) -> None:
        self.close()
