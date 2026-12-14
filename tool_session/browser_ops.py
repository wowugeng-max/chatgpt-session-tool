"""session-tool 底层浏览器 / OAuth 换票 / Cloud Mail OTP 辅助模块（支持实时取消与浏览器强制关闭）。"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BROWSER_BACKEND = os.getenv("TOOL_BROWSER_BACKEND", "browser").strip().lower()
OTP_WAIT_TIMEOUT_SECONDS = max(20, int(os.getenv("TOOL_OTP_TIMEOUT", "60") or 60))

_TRANSIENT_BROWSER_MARKERS = (
    "断开",
    "disconnect",
    "crash",
    "lost",
    "Target closed",
    "目标",
    "无输入框",
    "卡住: stage=entry",
    "OAuthCallback",
    "signin",
    "安全验证",
    "cf 盾",
    "cloudflare",
    "ray id",
)


class TaskCancelledError(RuntimeError):
    """任务已被用户取消时抛出，避免触发重试或误标为失败。"""


_CHROME_LAUNCH_LOCK = threading.Lock()
_LAST_CHROME_LAUNCH_AT = 0.0
_CHROME_LAUNCH_INTERVAL_SECONDS = 0.8


def _throttle_chrome_launch(cancel_check: Callable[[], bool] | None = None) -> None:
    """错峰启动多个 Chrome，避免 DrissionPage auto_port() 并发撞端口/断连。"""
    global _LAST_CHROME_LAUNCH_AT
    with _CHROME_LAUNCH_LOCK:
        now = time.monotonic()
        wait = _CHROME_LAUNCH_INTERVAL_SECONDS - (now - _LAST_CHROME_LAUNCH_AT)
        if wait > 0:
            deadline = now + wait
            while time.monotonic() < deadline:
                check_cancelled(cancel_check)
                time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        check_cancelled(cancel_check)
        _LAST_CHROME_LAUNCH_AT = time.monotonic()


def check_cancelled(cancel_check: Callable[[], bool] | None) -> None:
    if cancel_check and cancel_check():
        raise TaskCancelledError("任务已取消")


def create_fetch_pool(proxy: str | None):
    from platforms.chatgpt.browser_chrome import DrissionFetchPool

    return DrissionFetchPool(headless=False, proxy=proxy, concurrency=1)


class LazyFetchPool:
    """按需启动的 Chrome 验活池：真正首次发起 browser_fetch 时才启动 Chrome。

    若批次内所有账号都是无 AT/已过期/直接重登，则全程不额外拉起常驻 Chrome。
    """

    def __init__(
        self,
        proxy: str | None,
        *,
        log: Callable[[str], None] = lambda _m: None,
        cancel_check: Callable[[], bool] | None = None,
        register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None = None,
    ) -> None:
        self._proxy = proxy
        self._log = log
        self._cancel_check = cancel_check
        self._register_closer = register_closer
        self._lock = threading.Lock()
        self._pool: Any = None
        self._failed = False
        self._closed = False
        self._unreg: Callable[[], None] | None = None

    @property
    def started(self) -> bool:
        return self._pool is not None

    def _ensure_pool(self) -> Any:
        check_cancelled(self._cancel_check)
        with self._lock:
            if self._closed:
                return None
            if self._pool is not None:
                return self._pool
            if self._failed:
                return None
            try:
                _throttle_chrome_launch(self._cancel_check)
                self._log("按需启动 Chrome 验活池...")
                pool = create_fetch_pool(self._proxy)
                self._pool = pool
                if self._register_closer is not None:
                    self._unreg = self._register_closer(self.close)
                return pool
            except TaskCancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                self._failed = True
                self._log(f"Chrome 验活池启动失败（退回协议验活）: {exc}")
                return None

    def browser_fetch(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        pool = self._ensure_pool()
        if pool is None:
            return {"status": 0, "text": "", "error": "fetch_pool_unavailable"}
        return pool.browser_fetch(*args, **kwargs)

    def inject_session_cookie(self, token: str) -> bool:
        pool = self._ensure_pool()
        if pool is None:
            return False
        try:
            return bool(pool.inject_session_cookie(token))
        except Exception:
            return False

    def close(self) -> None:
        with self._lock:
            self._closed = True
            pool = self._pool
            self._pool = None
            unreg = self._unreg
            self._unreg = None
        if unreg is not None:
            try:
                unreg()
            except Exception:
                pass
        if pool is not None:
            try:
                pool.close()
            except Exception:
                pass


def browser_refresh_tokens(fetch_pool, refresh_token: str, proxy: str | None = None) -> dict[str, Any]:
    """RT→AT 换票走 Chrome 网络栈（auth.openai.com/oauth/token，表单 POST）。"""
    from platforms.chatgpt.constants import CODEX_CLIENT_ID, OAUTH_TOKEN_URL

    body = (
        "grant_type=refresh_token"
        f"&refresh_token={refresh_token}"
        f"&client_id={CODEX_CLIENT_ID}"
    )
    result = fetch_pool.browser_fetch(
        OAUTH_TOKEN_URL,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        body=body,
    )
    status = int(result.get("status") or 0)
    try:
        payload = json.loads(str(result.get("text") or ""))
    except Exception:
        payload = {}
    access_token = str((payload or {}).get("access_token") or "").strip()
    if 200 <= status < 300 and access_token:
        tokens = {
            key: str(payload[key]).strip()
            for key in ("access_token", "refresh_token", "id_token")
            if payload.get(key)
        }
        return {"state": "valid", "message": "RT 有效（浏览器换票）", "tokens": tokens}
    text = str(result.get("text") or "")[:160]
    if (status in (400, 401, 403) and "refresh" in text.lower()) or status in (400, 401):
        return {"state": "invalid", "message": f"RT 已失效（HTTP {status}）", "tokens": {}}
    return {"state": "unknown", "message": f"RT 换票未确认（HTTP {status or '-'}）", "tokens": {}}


def refresh_via_session_token(
    session_token: str,
    proxy: str | None = None,
    *,
    fetch_pool: Any = None,
) -> dict[str, Any]:
    """使用网页 __Secure-next-auth.session-token 刷新网页 AT。

    优先走 Chrome 网络栈（cpa 那边对付 CF 盾的同款方法：浏览器 fetch 带
    cookie 商店里的网页会话）；没有池时回退 curl_cffi 协议客户端。
    """
    token = str(session_token or "").strip()
    if not token:
        return {"state": "missing", "message": "无 session_token"}
    if fetch_pool is not None:
        browser_outcome = _refresh_via_browser(fetch_pool, token)
        if str(browser_outcome.get("state") or "") != "unknown":
            return browser_outcome
    try:
        from curl_cffi import requests as cffi_requests

        session = cffi_requests.Session(impersonate="chrome120")
        session.cookies.set(
            "__Secure-next-auth.session-token",
            token,
            domain=".chatgpt.com",
            path="/",
        )
        proxies = {"http": proxy, "https": proxy} if proxy else None
        resp = session.get(
            "https://chatgpt.com/api/auth/session",
            headers={"accept": "application/json"},
            proxies=proxies,
            timeout=20,
        )
        if resp.status_code == 200:
            data = resp.json() if resp.text else {}
            access_token = str((data or {}).get("accessToken") or (data or {}).get("access_token") or "").strip()
            if access_token:
                cookies_dict = dict(session.cookies.items())
                cookies_header = "; ".join(f"{k}={v}" for k, v in cookies_dict.items() if v)
                new_st = str(cookies_dict.get("__Secure-next-auth.session-token") or token).strip()
                user = (data or {}).get("user") if isinstance((data or {}).get("user"), dict) else {}
                return {
                    "state": "valid",
                    "access_token": access_token,
                    "session_token": new_st,
                    "cookies": cookies_header,
                    "account_id": str(user.get("id") or ""),
                    "message": "session_token 刷新网页会话成功",
                }
            return {"state": "invalid", "message": "session_token 已失效（未返回 accessToken）"}
        if resp.status_code in (401, 403):
            return {"state": "invalid", "message": f"session_token 已失效（HTTP {resp.status_code}）"}
        return {"state": "unknown", "message": f"session_token 校验未确认（HTTP {resp.status_code}）"}
    except Exception as exc:  # noqa: BLE001
        return {"state": "unknown", "message": f"session_token 校验异常: {str(exc)[:120]}"}


def _refresh_via_browser(fetch_pool: Any, token: str) -> dict[str, Any]:
    """Chrome 网络栈版 /api/auth/session：注 cookie → fetch → 解析 AT。"""
    try:
        if not fetch_pool.inject_session_cookie(token):
            return {"state": "unknown", "message": "cookie 注入失败"}
        result = fetch_pool.browser_fetch(
            "https://chatgpt.com/api/auth/session",
            headers={"accept": "application/json"},
        )
    except Exception as exc:  # noqa: BLE001
        return {"state": "unknown", "message": f"浏览器刷新异常: {str(exc)[:120]}"}
    status = int(result.get("status") or 0)
    if 200 <= status < 300:
        try:
            data = json.loads(str(result.get("text") or ""))
        except Exception:
            data = {}
        access_token = str(
            (data or {}).get("accessToken") or (data or {}).get("access_token") or ""
        ).strip()
        if access_token:
            user = (data or {}).get("user") if isinstance((data or {}).get("user"), dict) else {}
            return {
                "state": "valid",
                "access_token": access_token,
                "session_token": token,
                "cookies": "",
                "account_id": str(user.get("id") or ""),
                "message": "session_token 刷新网页会话成功（浏览器网络栈）",
            }
        return {"state": "invalid", "message": "session_token 已失效（未返回 accessToken）"}
    if status in (401, 403):
        return {"state": "invalid", "message": f"session_token 已失效（HTTP {status}）"}
    return {"state": "unknown", "message": f"session_token 校验未确认（HTTP {status or '-'}）"}


def wrap_cancellable_otp(
    inner: Callable[[], str] | None,
    cancel_check: Callable[[], bool] | None,
) -> Callable[[], str] | None:
    """包装阻塞的 OTP 读码回调，使其在用户取消任务后 0.2s 内立刻中断返回。"""
    if inner is None:
        return None
    if cancel_check is None:
        return inner

    def _wrapped() -> str:
        check_cancelled(cancel_check)
        done = threading.Event()
        box: dict[str, Any] = {}

        def _worker() -> None:
            try:
                box["value"] = inner()
            except Exception as exc:  # noqa: BLE001
                box["error"] = exc
            finally:
                done.set()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        while not done.wait(0.2):
            if cancel_check():
                raise TaskCancelledError("任务已取消")
        if cancel_check():
            raise TaskCancelledError("任务已取消")
        if "error" in box:
            raise box["error"]
        return str(box.get("value") or "")

    return _wrapped


def new_mailbox_otp_callback(
    email: str,
    proxy: str | None = None,
    *,
    cancel_check: Callable[[], bool] | None = None,
):
    """按邮箱域名路由到对应的 Cloud Mail 管理员组读取 OTP 验证码。"""
    from core.base_mailbox import MailboxAccount
    from tool_session import cloudmail_groups

    pool = cloudmail_groups.pool_for_email(email)
    api_base = str(getattr(pool, "api_base", "") or "")
    if not api_base:
        return None
    account = MailboxAccount(
        email=email,
        extra={
            "provider_account": {
                "provider_type": "mailbox",
                "provider_name": "cloud_mail_pool",
                "credentials": {"email": email, "api_base": api_base},
            }
        },
    )

    # 在提交邮箱触发发信前拍下已有邮件 ID 快照，避免误读历史旧邮件或营销邮件
    try:
        seen_ids: set[str] = set(pool.get_current_ids(account) or set())
    except Exception:
        seen_ids = set()

    def _callback() -> str:
        code = pool.wait_for_code(
            account,
            keyword="",
            timeout=OTP_WAIT_TIMEOUT_SECONDS,
            before_ids=seen_ids,
        )
        try:
            seen_ids.update(pool.get_current_ids(account) or set())
        except Exception:
            pass
        return code

    return wrap_cancellable_otp(_callback, cancel_check)


def relogin_otp_callback(
    email: str,
    proxy: str | None = None,
    *,
    cancel_check: Callable[[], bool] | None = None,
):
    """重登读码：先走账号自带邮箱源；没有就按邮箱域直连 Cloud Mail 读码。"""
    from platforms.chatgpt.credential_checks import _build_protocol_login_otp_callback

    callback = _build_protocol_login_otp_callback(email, None, proxy=proxy)
    if callback is not None:
        return wrap_cancellable_otp(callback, cancel_check)
    return new_mailbox_otp_callback(email, proxy, cancel_check=cancel_check)


def run_with_browser_retry(
    build_worker: Callable[[], Any],
    email: str,
    password: str,
    log: Callable[[str], None],
    *,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Chrome 瞬断（page disconnected / 进程丢失）时重建浏览器重试一次；任务取消时不重试。"""
    last_exc: Exception | None = None
    for attempt in range(2):
        check_cancelled(cancel_check)
        try:
            return build_worker().run(email, password)
        except TaskCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            if cancel_check and cancel_check():
                raise TaskCancelledError("任务已取消") from exc
            last_exc = exc
            message = str(exc)
            transient = any(marker.lower() in message.lower() for marker in _TRANSIENT_BROWSER_MARKERS)
            if attempt == 0 and transient:
                log(f"浏览器瞬断，重建重试一次: {message[:90]}")
                for _ in range(15):
                    check_cancelled(cancel_check)
                    time.sleep(0.2)
                continue
            raise
    raise last_exc or RuntimeError("浏览器重试耗尽")


def _make_browser_tracker(
    register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None,
) -> tuple[Callable[[Any], None], Callable[[], None]]:
    unregisters: list[Callable[[], None]] = []

    def _on_created(browser: Any) -> None:
        if register_closer is None:
            return

        def _close() -> None:
            try:
                browser.quit()
            except Exception:
                pass

        unreg = register_closer(_close)
        if callable(unreg):
            unregisters.append(unreg)

    def _cleanup() -> None:
        while unregisters:
            fn = unregisters.pop()
            try:
                fn()
            except Exception:
                pass

    return _on_created, _cleanup


def run_browser_register(
    email: str,
    password: str,
    *,
    proxy: str | None,
    log: Callable[[str], None],
    bind_totp_2fa: bool = True,
    cancel_check: Callable[[], bool] | None = None,
    register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None = None,
) -> dict[str, Any]:
    from platforms.chatgpt.browser_drission import DrissionBrowserRegister

    on_created, cleanup = _make_browser_tracker(register_closer)

    def _build():
        _throttle_chrome_launch(cancel_check)
        return DrissionBrowserRegister(
            headless=False,
            proxy=proxy,
            otp_callback=new_mailbox_otp_callback(email, proxy, cancel_check=cancel_check),
            bind_totp_2fa=bind_totp_2fa,
            require_password=True,
            log_fn=log,
            cancel_check=cancel_check,
            on_browser_created=on_created,
        )

    try:
        return run_with_browser_retry(_build, email, password, log, cancel_check=cancel_check)
    finally:
        cleanup()


def run_browser_relogin(
    email: str,
    password: str,
    *,
    totp_secret: str = "",
    proxy: str | None,
    log: Callable[[str], None],
    cancel_check: Callable[[], bool] | None = None,
    register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None = None,
    oauth_mode: str = "web",
) -> dict[str, Any]:
    from platforms.chatgpt.browser_drission import DrissionBrowserRegister

    on_created, cleanup = _make_browser_tracker(register_closer)

    def _build():
        _throttle_chrome_launch(cancel_check)
        return DrissionBrowserRegister(
            headless=False,
            proxy=proxy,
            otp_callback=relogin_otp_callback(email, proxy, cancel_check=cancel_check),
            totp_secret=totp_secret,
            require_password=False,
            log_fn=log,
            cancel_check=cancel_check,
            on_browser_created=on_created,
            oauth_mode=oauth_mode,
        )

    try:
        return run_with_browser_retry(_build, email, password, log, cancel_check=cancel_check)
    finally:
        cleanup()
