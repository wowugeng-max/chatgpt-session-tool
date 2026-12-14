"""ChatGPT Session 专属服务：网页端会话（Cookies / session_token / Web AT）获取、验活、重登、预览与导出。"""
from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from platforms.chatgpt.credential_checks import check_chatgpt_access_token
from tool_session import browser_ops, storage

EXPIRING_SKEW_SECONDS = 24 * 60 * 60


def session_access_token_of(row: dict[str, Any]) -> str:
    raw = str(row.get("session_access_token") or row.get("access_token") or "").strip()
    return raw if storage.is_usable_access_token(raw) else ""


def session_status_of(row: dict[str, Any]) -> str:
    return str(row.get("session_status") or row.get("status") or "pending").strip()


def has_web_session(row: dict[str, Any]) -> bool:
    return bool(
        str(row.get("cookies") or "").strip()
        or str(row.get("session_token") or "").strip()
    )


def session_view(row: dict[str, Any]) -> dict[str, Any]:
    """面向前端 ChatGPT Session 标签页的账号视图。"""
    at = session_access_token_of(row)
    st = str(row.get("session_token") or "").strip()
    cookies = str(row.get("cookies") or "").strip()
    account_id = str(row.get("account_id") or "").strip() or storage.extract_account_id_from_token(at)
    status = session_status_of(row)
    token_kind = storage.classify_access_token(at)
    is_web_at = bool(at and token_kind != storage.TOKEN_KIND_CODEX)
    is_codex_at = bool(at and token_kind == storage.TOKEN_KIND_CODEX)
    exp_in = storage.token_exp_seconds(at) if at else None
    expires_at = storage.token_expires_at_iso(at) if at else ""
    is_expired = exp_in is not None and exp_in <= 0
    is_expiring = exp_in is not None and 0 < exp_in <= EXPIRING_SKEW_SECONDS
    web_ok = bool(cookies or st)
    session_ready = bool(at and status in storage.OK_STATUSES)
    web_session_ready = bool(session_ready and web_ok)

    return {
        "email": row.get("email") or "",
        "status": status,
        "message": str(row.get("session_message") or row.get("message") or ""),
        "updated_at": str(row.get("session_updated_at") or row.get("updated_at") or ""),
        "source": str(row.get("source") or ""),
        "account_id": account_id,
        "has_web_at": bool(at),
        "token_kind": token_kind,
        "is_web_at": is_web_at,
        "is_codex_at": is_codex_at,
        "has_session_token": bool(st),
        "has_cookies": bool(cookies),
        "has_web_session": web_ok,
        "has_password": bool(str(row.get("password") or "").strip()),
        "has_totp": bool(str(row.get("totp_secret") or "").strip()),
        "expires_in": exp_in,
        "expires_at": expires_at,
        "is_expired": is_expired,
        "is_expiring": is_expiring,
        "session_ready": session_ready,
        "web_session_ready": web_session_ready,
    }


def list_session_accounts(emails: list[str] | None = None) -> dict[str, Any]:
    rows = [session_view(row) for row in storage.list_accounts(emails, pool=storage.POOL_SESSION)]
    summary = {
        "total": len(rows),
        "web_ready": sum(1 for r in rows if r["web_session_ready"]),
        "ready": sum(1 for r in rows if r["session_ready"]),
        "with_cookies": sum(1 for r in rows if r["has_web_session"]),
        "at_only": sum(1 for r in rows if r["has_web_at"] and not r["has_web_session"] and r["status"] not in {"banned", "failed"}),
        "pending": sum(1 for r in rows if r["status"] == "pending"),
        "expiring_or_expired": sum(1 for r in rows if r["is_expired"] or r["is_expiring"]),
        "failed_or_banned": sum(1 for r in rows if r["status"] in {"failed", "banned"}),
    }
    return {"accounts": rows, "summary": summary}


def session_json_for(row: dict[str, Any]) -> dict[str, Any]:
    """生成 ChatGPT Web Session JSON（面向 chatgpt2api Session 导入）。"""
    at = session_access_token_of(row)
    account_id = str(row.get("account_id") or "").strip() or storage.extract_account_id_from_token(at)
    return {
        "type": "chatgpt_session",
        "email": row.get("email") or "",
        "account_id": account_id,
        "access_token": at,
        "session_token": str(row.get("session_token") or "").strip(),
        "cookies": str(row.get("cookies") or "").strip(),
        "status": session_status_of(row),
        "expires_at": storage.token_expires_at_iso(at) if at else "",
        "obtained_at": str(row.get("session_updated_at") or row.get("updated_at") or ""),
        "source": "session-tool",
    }


def _select_export_rows(
    *,
    only_with_cookies: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
    only_web_at: bool = False,
) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for row in storage.list_accounts(emails, pool=storage.POOL_SESSION):
        at = session_access_token_of(row)
        if only_web_at:
            if not at or storage.classify_access_token(at) == storage.TOKEN_KIND_CODEX:
                continue
        elif not at and not has_web_session(row):
            continue
        status = session_status_of(row)
        if not include_unverified and status not in storage.OK_STATUSES:
            continue
        if include_unverified and status in {"banned", "failed"}:
            continue
        if only_with_cookies and not has_web_session(row):
            continue
        selected.append(row)
    return selected


def export_session_list(
    *,
    only_with_cookies: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
) -> list[dict[str, Any]]:
    rows = _select_export_rows(
        only_with_cookies=only_with_cookies,
        include_unverified=include_unverified,
        emails=emails,
    )
    return [session_json_for(row) for row in rows]


def export_session_zip_bytes(
    *,
    only_with_cookies: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
) -> tuple[bytes, int]:
    rows = _select_export_rows(
        only_with_cookies=only_with_cookies,
        include_unverified=include_unverified,
        emails=emails,
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for row in rows:
            payload = session_json_for(row)
            archive.writestr(
                f"{row['email']}.session.json",
                json.dumps(payload, ensure_ascii=False, indent=2),
            )
    return buffer.getvalue(), len(rows)


def export_session_access_tokens_text(
    *,
    only_with_cookies: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
    only_web_at: bool = True,
) -> tuple[str, int]:
    """合并导出为纯文本，一行一个 ChatGPT 网页端 access_token（默认排除 CPA/Codex AT，自动去空、去重）。"""
    rows = _select_export_rows(
        only_with_cookies=only_with_cookies,
        include_unverified=include_unverified,
        emails=emails,
        only_web_at=only_web_at,
    )
    seen: set[str] = set()
    tokens: list[str] = []
    for row in rows:
        at = session_access_token_of(row)
        if at and at not in seen:
            seen.add(at)
            tokens.append(at)
    text = ("\n".join(tokens) + "\n") if tokens else ""
    return text, len(tokens)


def _save_browser_session_result(
    email: str,
    result: dict[str, Any],
    *,
    status: str,
    base_message: str,
) -> dict[str, Any]:
    at = str(result.get("access_token") or "").strip()
    cookies = str(result.get("cookies") or "").strip()
    session_token = str(result.get("session_token") or "").strip()
    if not session_token and cookies:
        # 浏览器只回 cookies 头时从中捞 session_token（含 NextAuth chunk 变体），
        # 供后续刷新路径复用。
        session_token = storage.session_token_from_cookies(cookies)
    account_id = str(result.get("account_id") or "").strip()
    rt = str(result.get("refresh_token") or "").strip()
    id_token = str(result.get("id_token") or "").strip()
    totp_2fa = result.get("totp_2fa") or {}
    bound_secret = (
        str(totp_2fa.get("secret") or "").strip()
        if isinstance(totp_2fa, dict) and totp_2fa.get("bound")
        else ""
    )

    parts = [base_message]
    if cookies or session_token:
        parts.append("已提取网页 Cookies/Session")
    if bound_secret:
        parts.append("已绑定 TOTP")
    msg = "；".join(parts)

    storage.update_session_fields(
        email,
        status=status,
        message=msg,
        access_token=at,
        session_token=session_token,
        cookies=cookies,
        account_id=account_id,
        totp_secret=bound_secret or None,
        refresh_token=rt or None,
        id_token=id_token or None,
    )
    return {"status": status, "message": msg, "has_web_session": bool(cookies or session_token)}


def _session_browser_relogin(
    email: str,
    password: str,
    totp: str,
    *,
    proxy: str | None,
    log: Callable[[str], None],
    cancel_check: Callable[[], bool] | None = None,
    register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None = None,
) -> dict[str, Any]:
    browser_ops.check_cancelled(cancel_check)
    if not password and not totp:
        if browser_ops.relogin_otp_callback(email, proxy) is None:
            msg = "账号缺凭据源（无密码/TOTP/邮箱码），无法重登取网页会话"
            storage.update_session_fields(email, status="failed", message=msg)
            return {"status": "failed", "message": msg}

    log(f"{email}: [Session] 浏览器重登提取网页会话...")
    try:
        result = browser_ops.run_browser_relogin(
            email,
            password,
            totp_secret=totp,
            proxy=proxy,
            log=log,
            cancel_check=cancel_check,
            register_closer=register_closer,
        )
    except browser_ops.TaskCancelledError:
        return {"status": "cancelled", "message": "任务已取消"}
    except Exception as exc:  # noqa: BLE001
        if cancel_check and cancel_check():
            return {"status": "cancelled", "message": "任务已取消"}
        msg = f"{type(exc).__name__}: {exc}"[:200]
        lower = msg.lower()
        status = (
            "banned"
            if any(m in lower for m in ("account_banned", "account_deactivated", "deleted or deactivated", "已被删除或停用", "已被停用"))
            else "failed"
        )
        storage.update_session_fields(email, status=status, message=msg)
        return {"status": status, "message": msg}

    if result.get("access_token") or result.get("cookies") or result.get("session_token"):
        return _save_browser_session_result(
            email,
            result,
            status="relogged",
            base_message="浏览器重登成功",
        )

    msg = str(result.get("message") or "浏览器重登未返回网页会话")
    lower = msg.lower()
    status = (
        "banned"
        if any(m in lower for m in ("account_banned", "account_deactivated", "deleted or deactivated", "已被删除或停用", "已被停用"))
        else "failed"
    )
    storage.update_session_fields(email, status=status, message=msg)
    return {"status": status, "message": msg}


def process_session_account(
    row: dict[str, Any],
    *,
    action: str = "acquire",
    proxy: str | None = None,
    log: Callable[[str], None] = lambda _m: None,
    fetch_pool=None,
    require_cookies: bool = True,
    cancel_check: Callable[[], bool] | None = None,
    register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None = None,
) -> dict[str, Any]:
    """ChatGPT Session 专属批处理：
    - action='acquire': 校验已有网页会话（缺 Cookies 且 require_cookies=True 则不跳过）→ session_token 刷新 → 浏览器重登 / 新邮箱注册
    - action='verify': 仅验活现有 session_token / Web AT，不弹浏览器重登
    - action='relogin': 强制浏览器重登，提取全新网页 Cookies + session_token + Web AT
    """
    browser_ops.check_cancelled(cancel_check)
    email = str(row.get("email") or "").strip()
    stored = storage.get_account(email, pool=storage.POOL_SESSION) or row
    password = str(stored.get("password") or row.get("password") or "")
    totp = str(stored.get("totp_secret") or row.get("totp_secret") or "")
    web_at = session_access_token_of(stored) or session_access_token_of(row)
    session_token = str(stored.get("session_token") or row.get("session_token") or "").strip()
    cookies = str(stored.get("cookies") or row.get("cookies") or "").strip()
    has_web = bool(cookies or session_token)
    source = str(row.get("source") or stored.get("source") or "")

    # 1) 新邮箱注册直接拿网页会话
    if source == "new" and not has_web and not web_at:
        log(f"{email}: [Session] 新邮箱浏览器注册获取网页会话...")
        try:
            result = browser_ops.run_browser_register(
                email,
                password,
                proxy=proxy,
                log=log,
                bind_totp_2fa=True,
                cancel_check=cancel_check,
                register_closer=register_closer,
            )
        except browser_ops.TaskCancelledError:
            return {"status": "cancelled", "message": "任务已取消"}
        except Exception as exc:  # noqa: BLE001
            if cancel_check and cancel_check():
                return {"status": "cancelled", "message": "任务已取消"}
            msg = f"{type(exc).__name__}: {exc}"[:200]
            storage.update_session_fields(email, status="failed", message=msg)
            return {"status": "failed", "message": msg}
        if result.get("access_token") or result.get("cookies") or result.get("session_token"):
            return _save_browser_session_result(
                email,
                result,
                status="registered",
                base_message="新邮箱注册成功",
            )
        msg = str(result.get("message") or "注册未返回网页会话")
        storage.update_session_fields(email, status="failed", message=msg)
        return {"status": "failed", "message": msg}

    # 2) 强制浏览器重登模式
    if action == "relogin":
        return _session_browser_relogin(
            email,
            password,
            totp,
            proxy=proxy,
            log=log,
            cancel_check=cancel_check,
            register_closer=register_closer,
        )

    # 3) 校验已有网页 AT（注意：若 require_cookies=True 且缺 Cookies/Session Token，则不能直接跳过）
    reason = "无网页会话"
    if web_at and (not require_cookies or has_web):
        browser_ops.check_cancelled(cancel_check)
        browser_fetch = fetch_pool.browser_fetch if fetch_pool is not None else None
        check = check_chatgpt_access_token(
            web_at, proxy=proxy, timeout_seconds=30, browser_fetch=browser_fetch
        )
        browser_ops.check_cancelled(cancel_check)
        state = str(check.get("state") or "")
        expires_in = storage.token_exp_seconds(web_at)
        if state == "valid" and (expires_in is None or expires_in > EXPIRING_SKEW_SECONDS):
            msg = f"网页会话有效（剩余 {expires_in or '?'}s）" + (" · 含 Cookies" if has_web else " · 仅 AT")
            storage.update_session_fields(email, status="ok", message=msg, access_token=web_at)
            log(f"{email}: {msg}")
            return {"status": "ok", "message": msg, "has_web_session": has_web}
        reason = "网页 AT 临期" if state == "valid" else f"网页 AT {state}"
    elif web_at and require_cookies and not has_web:
        reason = "仅有 AT 缺少网页 Cookies/session_token"

    # 4) 若有 session_token，尝试直接通过 /api/auth/session 刷新网页 AT 与 Cookies
    browser_ops.check_cancelled(cancel_check)
    if session_token:
        log(f"{email}: [Session] {reason}，尝试用 session_token 刷新...")
        refreshed = browser_ops.refresh_via_session_token(
            session_token, proxy=proxy, fetch_pool=fetch_pool
        )
        browser_ops.check_cancelled(cancel_check)
        if str(refreshed.get("state") or "") == "valid":
            msg = f"{reason}；session_token 刷新网页会话成功"
            storage.update_session_fields(
                email,
                status="refreshed",
                message=msg,
                access_token=str(refreshed.get("access_token") or web_at),
                session_token=str(refreshed.get("session_token") or session_token),
                cookies=str(refreshed.get("cookies") or cookies),
                account_id=str(refreshed.get("account_id") or ""),
            )
            log(f"{email}: {msg}")
            return {"status": "refreshed", "message": msg, "has_web_session": True}
        reason = f"{reason}；{refreshed.get('message') or 'session_token 刷新失败'}"

    # 5) 仅验活模式止步于此，不触发浏览器重登
    if action == "verify":
        msg = f"仅验活：{reason}"
        storage.update_session_fields(email, status="failed", message=msg)
        return {"status": "failed", "message": msg}

    # 6) 浏览器重登提取全新网页会话
    return _session_browser_relogin(
        email,
        password,
        totp,
        proxy=proxy,
        log=log,
        cancel_check=cancel_check,
        register_closer=register_closer,
    )
