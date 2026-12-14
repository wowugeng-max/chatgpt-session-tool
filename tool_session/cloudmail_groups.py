"""session-tool 的 Cloud Mail 管理员账号配置（多组）。

可以有很多组云邮配置（不同 api_base / 管理员账号 / 托管域名）：
按邮箱域名后缀路由到对应组读 OTP 码，匹配不到落默认组。
配置文件：``tool_session/config.json``（首跑从 aBaiFreeGPT provider_settings 种一组）。
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

CONFIG_PATH = Path(__file__).resolve().parent / "config.json"
# load() 持锁期间会调 save()（首跑种配置）：必须可重入，否则自死锁。
_lock = threading.RLock()
_pool_cache: dict[str, Any] = {}


def _default_config() -> dict[str, Any]:
    try:
        from infrastructure.provider_settings_repository import ProviderSettingsRepository

        s = ProviderSettingsRepository().resolve_runtime_settings("mailbox", "cloud_mail_pool")
        api_base = str(s.get("cloud_mail_api_base") or "").strip().rstrip("/")
        admin_email = str(s.get("cloud_mail_admin_email") or "").strip()
        domain = admin_email.split("@")[-1] if "@" in admin_email else "example.com"
        if not api_base:
            return {"default_group": "default", "groups": []}
        group = {
            "name": "default",
            "api_base": api_base,
            "admin_email": admin_email,
            "admin_password": str(s.get("cloud_mail_admin_password") or ""),
            "domains": [domain],
        }
        return {"default_group": "default", "groups": [group]}
    except Exception:
        return {"default_group": "default", "groups": []}


def load() -> dict[str, Any]:
    with _lock:
        if CONFIG_PATH.exists():
            try:
                data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            except Exception:
                data = None
            if isinstance(data, dict) and isinstance(data.get("groups"), list):
                return data
        data = _default_config()
        save(data)
        return data


def save(data: dict[str, Any]) -> None:
    with _lock:
        CONFIG_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        _pool_cache.clear()


def groups() -> list[dict[str, Any]]:
    return [dict(g) for g in load().get("groups") or []]


def default_group() -> dict[str, Any] | None:
    data = load()
    items = data.get("groups") or []
    name = str(data.get("default_group") or "")
    for g in items:
        if str(g.get("name") or "") == name:
            return dict(g)
    return dict(items[0]) if items else None


def _group_matches(group: dict[str, Any], domain: str) -> int:
    best = -1
    for d in group.get("domains") or []:
        d = str(d or "").strip().lower().lstrip("@")
        if not d:
            continue
        if domain == d or domain.endswith("." + d):
            best = max(best, len(d))
    return best


def group_for_email(email: str) -> dict[str, Any] | None:
    email = str(email or "").strip().lower()
    domain = email.split("@")[-1] if "@" in email else ""
    best: dict[str, Any] | None = None
    best_len = -1
    for g in groups():
        length = _group_matches(g, domain)
        if length > best_len:
            best, best_len = dict(g), length
    if best is not None:
        return best
    return default_group()


def pool_for_group(group_name: str = ""):
    """按组名获取 CloudMailMailboxPool；为空时取默认组。"""
    from core.cloud_mail_mailbox import CloudMailMailboxPool

    target: dict[str, Any] | None = None
    wanted = str(group_name or "").strip()
    if wanted:
        for g in groups():
            if str(g.get("name") or "") == wanted:
                target = g
                break
    if target is None:
        target = default_group()
    if target is None:
        return None, None

    key = f"{target.get('name')}|{target.get('api_base')}"
    with _lock:
        cached = _pool_cache.get(key)
    if cached is not None:
        return cached, target
    pool = CloudMailMailboxPool(
        api_base=str(target.get("api_base") or ""),
        admin_email=str(target.get("admin_email") or ""),
        admin_password=str(target.get("admin_password") or ""),
        allow_reuse=True,
        request_timeout=25,
    )
    with _lock:
        _pool_cache[key] = pool
    return pool, target


def pool_for_email(email: str):
    from core.cloud_mail_mailbox import CloudMailMailboxPool

    group = group_for_email(email) or {}
    key = f"{group.get('name')}|{group.get('api_base')}"
    with _lock:
        cached = _pool_cache.get(key)
    if cached is not None:
        return cached
    pool = CloudMailMailboxPool(
        api_base=str(group.get("api_base") or ""),
        admin_email=str(group.get("admin_email") or ""),
        admin_password=str(group.get("admin_password") or ""),
        allow_reuse=True,
        request_timeout=25,
    )
    with _lock:
        _pool_cache[key] = pool
    return pool


def create_mailboxes(count: int, *, group_name: str = "") -> list[dict[str, str]]:
    """使用指定（或默认）Cloud Mail 组批量 addUser 建新邮箱。"""
    import time
    import uuid

    total = max(0, int(count or 0))
    if total <= 0:
        return []
    pool, group = pool_for_group(group_name)
    if pool is None or not str(getattr(pool, "api_base", "") or "").strip():
        raise RuntimeError("未配置可用的 Cloud Mail 管理员组，无法新建邮箱")
    domains = [str(d).strip().lstrip("@") for d in ((group or {}).get("domains") or []) if str(d).strip()]
    admin_email = str(getattr(pool, "admin_email", "") or "")
    domain = domains[0] if domains else (admin_email.split("@")[-1] if "@" in admin_email else "example.com")
    rows: list[dict[str, str]] = []
    stamp = time.strftime("%H%M%S")
    for index in range(total):
        local = f"tool.reg.{stamp}.{index}"
        email = f"{local}@{domain}"
        password = "Tool!" + uuid.uuid4().hex[:10] + "A1"
        pool.create_user_mailbox(email, password)
        rows.append({"email": email, "password": password, "totp_secret": "", "source": "new"})
    return rows


def test_group(group: dict[str, Any]) -> tuple[bool, str]:
    from core.cloud_mail_mailbox import CloudMailMailboxPool

    pool = CloudMailMailboxPool(
        api_base=str(group.get("api_base") or ""),
        admin_email=str(group.get("admin_email") or ""),
        admin_password=str(group.get("admin_password") or ""),
        allow_reuse=True,
        request_timeout=20,
    )
    try:
        token = pool._admin_token()
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"[:140]
    return bool(token), "genToken OK" if token else "no token"


__all__ = [
    "CONFIG_PATH",
    "groups",
    "default_group",
    "group_for_email",
    "pool_for_group",
    "pool_for_email",
    "create_mailboxes",
    "test_group",
    "load",
    "save",
]