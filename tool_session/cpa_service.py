"""CPA JSON 专属服务：Codex OAuth 凭据（AT / RT / ID Token）验活、RT 刷新、换票补齐、预览与导出。"""
from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from platforms.chatgpt.cpa_upload import generate_token_json, upload_to_cpa
from platforms.chatgpt.credential_checks import (
    check_chatgpt_access_token,
    mint_chatgpt_refresh_token_from_session,
    refresh_chatgpt_tokens,
)
from tool_session import browser_ops, storage

EXPIRING_SKEW_SECONDS = 24 * 60 * 60


def cpa_access_token_of(row: dict[str, Any]) -> str:
    raw = str(row.get("cpa_access_token") or row.get("access_token") or "").strip()
    return raw if storage.is_usable_access_token(raw) else ""


def cpa_status_of(row: dict[str, Any]) -> str:
    return str(row.get("cpa_status") or row.get("status") or "pending").strip()


def cpa_view(row: dict[str, Any]) -> dict[str, Any]:
    """面向前端 CPA 标签页的账号视图。"""
    at = cpa_access_token_of(row)
    rt = str(row.get("refresh_token") or "").strip()
    id_token = str(row.get("id_token") or "").strip()
    account_id = str(row.get("account_id") or "").strip() or storage.extract_account_id_from_token(
        id_token, at
    )
    status = cpa_status_of(row)
    token_kind = storage.classify_access_token(at)
    is_codex_at = bool(at and token_kind != storage.TOKEN_KIND_CHATGPT_WEB)
    is_web_at = bool(at and token_kind == storage.TOKEN_KIND_CHATGPT_WEB)
    exp_in = storage.token_exp_seconds(at) if at else None
    expires_at = storage.token_expires_at_iso(at) if at else ""
    is_expired = exp_in is not None and exp_in <= 0
    is_expiring = exp_in is not None and 0 < exp_in <= EXPIRING_SKEW_SECONDS
    cpa_ready = bool(is_codex_at and status in storage.OK_STATUSES)
    cpa_full_ready = bool(cpa_ready and rt and account_id)
    at_no_rt = bool(at and not rt and status not in {"banned", "failed", "unregistered_codex"})

    return {
        "email": row.get("email") or "",
        "status": status,
        "message": str(row.get("cpa_message") or row.get("message") or ""),
        "updated_at": str(row.get("cpa_updated_at") or row.get("updated_at") or ""),
        "source": str(row.get("source") or ""),
        "account_id": account_id,
        "has_at": bool(at),
        "token_kind": token_kind,
        "is_codex_at": is_codex_at,
        "is_web_at": is_web_at,
        "at_no_rt": at_no_rt,
        "has_rt": bool(rt),
        "has_id_token": bool(id_token),
        "has_account_id": bool(account_id),
        "has_cookies": bool(str(row.get("cookies") or "").strip()),
        "expires_in": exp_in,
        "expires_at": expires_at,
        "is_expired": is_expired,
        "is_expiring": is_expiring,
        "cpa_ready": cpa_ready,
        "cpa_full_ready": cpa_full_ready,
    }


def list_cpa_accounts(emails: list[str] | None = None) -> dict[str, Any]:
    rows = [cpa_view(row) for row in storage.list_accounts(emails, pool=storage.POOL_CPA)]
    summary = {
        "total": len(rows),
        "ready": sum(1 for r in rows if r["cpa_ready"]),
        "full_ready": sum(1 for r in rows if r["cpa_full_ready"]),
        "with_rt": sum(1 for r in rows if r["has_rt"]),
        "missing_rt": sum(1 for r in rows if r["at_no_rt"]),
        "web_at_only": sum(1 for r in rows if r["is_web_at"] and not r["has_rt"]),
        "pending": sum(1 for r in rows if r["status"] == "pending"),
        "unregistered_codex": sum(1 for r in rows if r["status"] == "unregistered_codex"),
        "expiring_or_expired": sum(1 for r in rows if r["is_expired"] or r["is_expiring"]),
        "failed_or_banned": sum(1 for r in rows if r["status"] in {"failed", "banned"}),
    }
    return {"accounts": rows, "summary": summary}


def cpa_json_for(row: dict[str, Any]) -> dict[str, Any]:
    """生成标准 CPA（Codex）Token JSON。"""
    at = cpa_access_token_of(row)
    rt = str(row.get("refresh_token") or "").strip()
    id_token = str(row.get("id_token") or "").strip()
    account_id = str(row.get("account_id") or "").strip() or storage.extract_account_id_from_token(
        id_token, at
    )
    namespace = SimpleNamespace(
        email=row.get("email") or "",
        access_token=at,
        refresh_token=rt,
        id_token=id_token,
        session_token=str(row.get("session_token") or "").strip(),
        account_id=account_id,
        user_id=account_id,
        expired=None,
        last_refresh=str(row.get("cpa_updated_at") or row.get("updated_at") or ""),
        client_id="",
        cookies=str(row.get("cookies") or "").strip(),
        credentials={
            "access_token": at,
            "refresh_token": rt,
            "id_token": id_token,
            "session_token": str(row.get("session_token") or "").strip(),
            "account_id": account_id,
            "chatgpt_account_id": account_id,
            "client_id": "",
            "cookies": str(row.get("cookies") or "").strip(),
        },
    )
    return generate_token_json(namespace)


def _select_export_rows(
    *,
    only_with_rt: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
    only_codex_at: bool = False,
) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    for row in storage.list_accounts(emails, pool=storage.POOL_CPA):
        at = cpa_access_token_of(row)
        if not at:
            continue
        status = cpa_status_of(row)
        if not include_unverified and status not in storage.OK_STATUSES:
            continue
        if include_unverified and status in {"banned", "failed", "unregistered_codex"}:
            continue
        if only_with_rt and not str(row.get("refresh_token") or "").strip():
            continue
        if only_codex_at and storage.classify_access_token(at) == storage.TOKEN_KIND_CHATGPT_WEB:
            continue
        selected.append(row)
    return selected


def export_cpa_list(
    *,
    only_with_rt: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
) -> list[dict[str, Any]]:
    rows = _select_export_rows(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=emails,
    )
    return [cpa_json_for(row) for row in rows]


def export_cpa_zip_bytes(
    *,
    only_with_rt: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
) -> tuple[bytes, int]:
    rows = _select_export_rows(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=emails,
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for row in rows:
            payload = cpa_json_for(row)
            archive.writestr(
                f"{row['email']}.json",
                json.dumps(payload, ensure_ascii=False, indent=2),
            )
    return buffer.getvalue(), len(rows)


def export_cpa_access_tokens_text(
    *,
    only_with_rt: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
    only_codex_at: bool = True,
) -> tuple[str, int]:
    """合并导出为纯文本，一行一个 CPA（Codex OAuth）access_token（默认排除 ChatGPT 网页 AT，自动去空、去重）。"""
    rows = _select_export_rows(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=emails,
        only_codex_at=only_codex_at,
    )
    seen: set[str] = set()
    tokens: list[str] = []
    for row in rows:
        at = cpa_access_token_of(row)
        if at and at not in seen:
            seen.add(at)
            tokens.append(at)
    text = ("\n".join(tokens) + "\n") if tokens else ""
    return text, len(tokens)


def export_cpa_web_access_tokens_text(
    *,
    emails: list[str] | None = None,
    include_failed: bool = False,
) -> tuple[str, int]:
    """单独导出 CPA 号池中仅含 ChatGPT 网页端 access_token 的账号（如未注册 Codex 的账号）。
    严格只导出 chatgpt_web token，绝不混入 CPA/Codex OAuth AT（一行一个，自动去空、去重）。
    """
    seen: set[str] = set()
    tokens: list[str] = []
    for row in storage.list_accounts(emails, pool=storage.POOL_CPA):
        at = cpa_access_token_of(row)
        if not at:
            continue
        if storage.classify_access_token(at) != storage.TOKEN_KIND_CHATGPT_WEB:
            continue
        status = cpa_status_of(row)
        if not include_failed and status in {"banned", "failed"}:
            continue
        if at not in seen:
            seen.add(at)
            tokens.append(at)
    text = ("\n".join(tokens) + "\n") if tokens else ""
    return text, len(tokens)


def upload_cpa_batch(
    *,
    api_url: str,
    api_key: str,
    only_with_rt: bool = False,
    include_unverified: bool = False,
    emails: list[str] | None = None,
) -> dict[str, Any]:
    rows = _select_export_rows(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=emails,
    )
    results: list[dict[str, Any]] = []
    ok_count = 0
    for row in rows:
        payload = cpa_json_for(row)
        ok, message = upload_to_cpa(payload, api_url=api_url, api_key=api_key)
        if ok:
            ok_count += 1
        results.append({"email": row["email"], "ok": ok, "message": message})
    return {
        "total": len(rows),
        "succeeded": ok_count,
        "failed": len(rows) - ok_count,
        "results": results,
    }


def _do_rt_refresh(refresh_token: str, proxy: str | None, fetch_pool=None) -> dict[str, Any]:
    if fetch_pool is not None:
        return browser_ops.browser_refresh_tokens(fetch_pool, refresh_token, proxy)
    return refresh_chatgpt_tokens(refresh_token, proxy=proxy, timeout_seconds=30)


def _try_mint_rt_from_cookies(
    email: str,
    cookies: str,
    proxy: str | None,
    log: Callable[[str], None],
    *,
    cancel_check: Callable[[], bool] | None = None,
) -> dict[str, Any] | None:
    if not cookies:
        return None
    browser_ops.check_cancelled(cancel_check)
    log(f"{email}: 尝试用已有网页 Cookies 静默换取 Codex RT...")
    try:
        minted = mint_chatgpt_refresh_token_from_session(
            cookies,
            proxy=proxy,
            email=email,
            cancel_check=cancel_check,
            authorization_attempts=2,
            retry_delay_seconds=1.5,
        )
    except Exception as exc:  # noqa: BLE001
        if cancel_check and cancel_check():
            raise browser_ops.TaskCancelledError("任务已取消") from exc
        log(f"{email}: Cookies 换取 RT 异常（{str(exc)[:100]}）")
        return None
    if str(minted.get("state") or "") == "valid":
        tokens = minted.get("tokens") or {}
        if tokens.get("refresh_token") or tokens.get("access_token"):
            return tokens
    return None


def _finalize_browser_cpa_result(
    email: str,
    result: dict[str, Any],
    *,
    status: str,
    base_message: str,
    proxy: str | None,
    log: Callable[[str], None],
    fetch_pool=None,
) -> dict[str, Any]:
    at = str(result.get("codex_access_token") or result.get("access_token") or "").strip()
    rt = str(result.get("refresh_token") or "").strip()
    id_token = str(result.get("id_token") or "").strip()
    cookies = str(result.get("cookies") or "").strip()
    session_token = str(result.get("session_token") or "").strip()
    if not session_token and cookies:
        session_token = storage.session_token_from_cookies(cookies)
    account_id = str(result.get("account_id") or "").strip()
    totp_2fa = result.get("totp_2fa") or {}
    bound_secret = (
        str(totp_2fa.get("secret") or "").strip()
        if isinstance(totp_2fa, dict) and totp_2fa.get("bound")
        else ""
    )

    # 若浏览器重登/注册拿到了 RT，但缺 id_token（或仍是网页 AT），顺手用 RT 换一次标准 Codex OAuth 三件套
    if rt and not id_token:
        log(f"{email}: 已拿到 RT，换取完整 Codex OAuth 三件套...")
        refreshed = _do_rt_refresh(rt, proxy, fetch_pool=fetch_pool)
        if str(refreshed.get("state") or "") == "valid":
            tokens = refreshed.get("tokens") or {}
            at = str(tokens.get("access_token") or at).strip()
            rt = str(tokens.get("refresh_token") or rt).strip()
            id_token = str(tokens.get("id_token") or id_token).strip()

    # 若仍缺 RT 且手头有 cookies，再尝试一次静默 OAuth 换 RT
    if not rt and cookies:
        minted = _try_mint_rt_from_cookies(email, cookies, proxy, log)
        if minted:
            at = str(minted.get("access_token") or at).strip()
            rt = str(minted.get("refresh_token") or rt).strip()
            id_token = str(minted.get("id_token") or id_token).strip()

    msg = f"{base_message}；已获 Codex RT" if rt else f"{base_message}（未拿到 RT，仅 AT）"
    storage.update_cpa_fields(
        email,
        status=status,
        message=msg,
        access_token=at,
        refresh_token=rt,
        id_token=id_token,
        account_id=account_id,
        totp_secret=bound_secret or None,
        cookies=cookies or None,
        session_token=session_token or None,
    )
    return {"status": status, "message": msg, "has_rt": bool(rt)}


def process_cpa_account(
    row: dict[str, Any],
    *,
    action: str = "full",
    proxy: str | None = None,
    log: Callable[[str], None] = lambda _m: None,
    fetch_pool=None,
    allow_relogin: bool = True,
    cancel_check: Callable[[], bool] | None = None,
    register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None = None,
) -> dict[str, Any]:
    """CPA JSON 专属批处理：
    - action='verify_refresh': 仅验活 AT + RT 换票（可按 allow_relogin 决定是否兜底重登）
    - action='full': 验活 → RT 刷新 → 缺/失效 RT 优先 Cookies 换 RT → 浏览器重登/新邮箱注册补齐
    - action='mint_rt': 强制换取/补齐 Codex RT（优先用已有 Cookies，不行则浏览器重登）
    """
    browser_ops.check_cancelled(cancel_check)
    email = str(row.get("email") or "").strip()
    stored = storage.get_account(email, pool=storage.POOL_CPA) or row
    password = str(stored.get("password") or row.get("password") or "")
    totp = str(stored.get("totp_secret") or row.get("totp_secret") or "")
    at = cpa_access_token_of(stored) or cpa_access_token_of(row)
    rt = str(stored.get("refresh_token") or row.get("refresh_token") or "").strip()
    id_token = str(stored.get("id_token") or row.get("id_token") or "").strip()
    cookies = str(stored.get("cookies") or row.get("cookies") or "").strip()
    source = str(row.get("source") or stored.get("source") or "")

    # 1) 新邮箱注册并换 CPA RT
    if source == "new" and not at and not rt:
        log(f"{email}: [CPA] 新邮箱浏览器注册并换取 Codex RT...")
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
            storage.update_cpa_fields(email, status="failed", message=msg)
            return {"status": "failed", "message": msg}
        if result.get("access_token") or result.get("refresh_token"):
            return _finalize_browser_cpa_result(
                email,
                result,
                status="registered",
                base_message="新邮箱注册成功",
                proxy=proxy,
                log=log,
                fetch_pool=fetch_pool,
            )
        msg = str(result.get("message") or "注册未返回凭据")
        storage.update_cpa_fields(email, status="failed", message=msg)
        return {"status": "failed", "message": msg}

    # 2) 强制换取/补齐 RT 模式
    if action == "mint_rt":
        if cookies:
            minted = _try_mint_rt_from_cookies(email, cookies, proxy, log, cancel_check=cancel_check)
            if minted and minted.get("refresh_token"):
                new_at = str(minted.get("access_token") or at).strip()
                new_rt = str(minted.get("refresh_token") or "").strip()
                new_id = str(minted.get("id_token") or id_token).strip()
                msg = "通过已有 Cookies 换取 Codex RT 成功"
                storage.update_cpa_fields(
                    email,
                    status="refreshed",
                    message=msg,
                    access_token=new_at,
                    refresh_token=new_rt,
                    id_token=new_id,
                )
                return {"status": "refreshed", "message": msg, "has_rt": True}
        return _cpa_browser_relogin(
            email,
            password,
            totp,
            proxy=proxy,
            log=log,
            fetch_pool=fetch_pool,
            cancel_check=cancel_check,
            register_closer=register_closer,
        )

    # 3) 常规验活 & RT 刷新流程（verify_refresh / full）
    reason = "无 CPA AT"
    if at:
        browser_ops.check_cancelled(cancel_check)
        browser_fetch = fetch_pool.browser_fetch if fetch_pool is not None else None
        check = check_chatgpt_access_token(
            at, proxy=proxy, timeout_seconds=30, browser_fetch=browser_fetch
        )
        browser_ops.check_cancelled(cancel_check)
        state = str(check.get("state") or "")
        expires_in = storage.token_exp_seconds(at)
        if state == "valid" and (expires_in is None or expires_in > EXPIRING_SKEW_SECONDS):
            if not rt and cookies and action == "full":
                minted = _try_mint_rt_from_cookies(email, cookies, proxy, log, cancel_check=cancel_check)
                if minted and minted.get("refresh_token"):
                    new_at = str(minted.get("access_token") or at).strip()
                    new_rt = str(minted.get("refresh_token") or "").strip()
                    new_id = str(minted.get("id_token") or id_token).strip()
                    msg = "CPA AT 有效，并已补齐 Codex RT"
                    storage.update_cpa_fields(
                        email,
                        status="refreshed",
                        message=msg,
                        access_token=new_at,
                        refresh_token=new_rt,
                        id_token=new_id,
                    )
                    return {"status": "refreshed", "message": msg, "has_rt": True}
            msg = f"CPA AT 有效（剩余 {expires_in or '?'}s）" + (" · 含 RT" if rt else " · 缺 RT")
            storage.update_cpa_fields(email, status="ok", message=msg, access_token=at)
            log(f"{email}: {msg}")
            return {"status": "ok", "message": msg, "has_rt": bool(rt)}
        reason = "CPA AT 临期" if state == "valid" else f"CPA AT {state}"

    # 4) 尝试 RT 刷新
    browser_ops.check_cancelled(cancel_check)
    if rt:
        log(f"{email}: [CPA] {reason}，使用 RT 换票...")
        refreshed = _do_rt_refresh(rt, proxy, fetch_pool=fetch_pool)
        browser_ops.check_cancelled(cancel_check)
        if str(refreshed.get("state") or "") == "valid":
            tokens = refreshed.get("tokens") or {}
            new_at = str(tokens.get("access_token") or at).strip()
            new_rt = str(tokens.get("refresh_token") or rt).strip()
            new_id = str(tokens.get("id_token") or id_token).strip()
            msg = f"{reason}；RT 换票成功"
            storage.update_cpa_fields(
                email,
                status="refreshed",
                message=msg,
                access_token=new_at,
                refresh_token=new_rt,
                id_token=new_id,
            )
            log(f"{email}: {msg}")
            return {"status": "refreshed", "message": msg, "has_rt": True}
        log(f"{email}: [CPA] RT 换票失败（{refreshed.get('message')}）")
        reason = f"{reason}，RT 换票失败（{refreshed.get('message')}）"
    else:
        log(f"{email}: [CPA] {reason} 且无 RT")

    # 5) 尝试已有网页 Cookies 静默换 RT
    if cookies:
        minted = _try_mint_rt_from_cookies(email, cookies, proxy, log, cancel_check=cancel_check)
        if minted and (minted.get("refresh_token") or minted.get("access_token")):
            new_at = str(minted.get("access_token") or at).strip()
            new_rt = str(minted.get("refresh_token") or rt).strip()
            new_id = str(minted.get("id_token") or id_token).strip()
            msg = "通过已有网页 Cookies 换取 CPA 凭据成功"
            storage.update_cpa_fields(
                email,
                status="refreshed",
                message=msg,
                access_token=new_at,
                refresh_token=new_rt,
                id_token=new_id,
            )
            return {"status": "refreshed", "message": msg, "has_rt": bool(new_rt)}

    # 6) 仅验活刷新模式（未开启兜底重登）直接止步
    if action == "verify_refresh" and not allow_relogin:
        msg = f"{reason}（未开启浏览器兜底重登）"
        storage.update_cpa_fields(email, status="failed", message=msg)
        return {"status": "failed", "message": msg}

    # 7) 兜底浏览器重登换取 CPA 凭据
    return _cpa_browser_relogin(
        email,
        password,
        totp,
        proxy=proxy,
        log=log,
        fetch_pool=fetch_pool,
        cancel_check=cancel_check,
        register_closer=register_closer,
    )


def _classify_cpa_error(message: str) -> tuple[str, str]:
    lower = str(message or "").lower()
    if "codex_unregistered" in lower or "add-phone" in lower or "add_phone" in lower or "phone-verification" in lower:
        return "unregistered_codex", "未注册 Codex（跳转 add-phone）"
    if any(
        marker in lower
        for marker in ("account_banned", "account_deactivated", "deleted or deactivated", "已被删除或停用", "已被停用")
    ):
        return "banned", message
    return "failed", message


def _cpa_browser_relogin(
    email: str,
    password: str,
    totp: str,
    *,
    proxy: str | None,
    log: Callable[[str], None],
    fetch_pool=None,
    cancel_check: Callable[[], bool] | None = None,
    register_closer: Callable[[Callable[[], None]], Callable[[], None]] | None = None,
) -> dict[str, Any]:
    browser_ops.check_cancelled(cancel_check)
    if not password and not totp:
        if browser_ops.relogin_otp_callback(email, proxy) is None:
            msg = "账号缺凭据源（无密码/TOTP/邮箱码），无法重登换 CPA"
            storage.update_cpa_fields(email, status="failed", message=msg)
            return {"status": "failed", "message": msg}

    log(f"{email}: [CPA] 浏览器直连 Codex OAuth 登录并换取 RT...")
    try:
        result = browser_ops.run_browser_relogin(
            email,
            password,
            totp_secret=totp,
            proxy=proxy,
            log=log,
            cancel_check=cancel_check,
            register_closer=register_closer,
            oauth_mode="codex",
        )
    except browser_ops.TaskCancelledError:
        return {"status": "cancelled", "message": "任务已取消"}
    except Exception as exc:  # noqa: BLE001
        if cancel_check and cancel_check():
            return {"status": "cancelled", "message": "任务已取消"}
        raw_msg = f"{type(exc).__name__}: {exc}"[:200]
        status, msg = _classify_cpa_error(raw_msg)
        storage.update_cpa_fields(email, status=status, message=msg)
        return {"status": status, "message": msg}

    if result.get("access_token") or result.get("refresh_token"):
        return _finalize_browser_cpa_result(
            email,
            result,
            status="relogged",
            base_message="浏览器重登成功",
            proxy=proxy,
            log=log,
            fetch_pool=fetch_pool,
        )

    raw_msg = str(result.get("message") or "浏览器重登未返回凭据")
    status, msg = _classify_cpa_error(raw_msg)
    storage.update_cpa_fields(email, status=status, message=msg)
    return {"status": status, "message": msg}
