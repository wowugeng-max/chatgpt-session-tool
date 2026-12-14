"""session-tool 输入解析器：支持 CSV、CPA JSON（单条/数组/NDJSON/zip）与 ChatGPT Session / accounts-export JSON。"""
from __future__ import annotations

import io
import json
import zipfile
from typing import Any

from tool_session import storage


def parse_csv(text: str, *, source: str = "csv") -> list[dict[str, Any]]:
    """CSV：email,password[,totp_secret]；跳过 # 注释与无 @ 的表头。"""
    rows: list[dict[str, Any]] = []
    for line in (text or "").lstrip("\ufeff").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = [part.strip() for part in stripped.split(",")]
        if "@" not in (parts[0] if parts else ""):
            continue
        rows.append(
            {
                "email": parts[0],
                "password": parts[1] if len(parts) > 1 else "",
                "totp_secret": parts[2] if len(parts) > 2 else "",
                "source": source,
            }
        )
    return rows


def _email_from_jwt(token: str) -> str:
    claims = storage.decode_jwt_payload(token)
    profile = claims.get("https://api.openai.com/profile")
    if isinstance(profile, dict):
        email = str(profile.get("email") or "").strip()
        if "@" in email:
            return email
    email = str(claims.get("email") or "").strip()
    return email if "@" in email else ""


def _normalize_json_item(
    item: dict[str, Any],
    *,
    default_source: str = "import",
    fallback_email: str = "",
) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    creds = item.get("credentials") if isinstance(item.get("credentials"), dict) else {}
    user_obj = item.get("user") if isinstance(item.get("user"), dict) else {}

    def _pick(*keys: str) -> str:
        for key in keys:
            val = item.get(key)
            if val:
                return str(val).strip()
            val2 = creds.get(key)
            if val2:
                return str(val2).strip()
        return ""

    access_token = _pick("access_token", "accessToken")
    id_token = _pick("id_token", "idToken")
    email = (
        _pick("email")
        or str(user_obj.get("email") or "").strip()
        or _email_from_jwt(access_token)
        or _email_from_jwt(id_token)
        or str(fallback_email or "").strip()
    )
    if "@" not in email:
        return None

    cookies_val = item.get("cookies") or creds.get("cookies") or ""
    if isinstance(cookies_val, dict):
        cookies_val = "; ".join(f"{k}={v}" for k, v in cookies_val.items() if v)
    else:
        cookies_val = str(cookies_val or "").strip()

    item_type = str(item.get("type") or "").strip().lower()
    source = default_source
    if item_type == "codex":
        source = "cpa_import"
    elif cookies_val or _pick("session_token", "sessionToken"):
        source = "session_import"

    return {
        "email": email,
        "password": _pick("password"),
        "totp_secret": _pick("totp_secret", "totpSecret"),
        "access_token": access_token,
        "refresh_token": _pick("refresh_token", "refreshToken"),
        "id_token": id_token,
        "session_token": _pick("session_token", "sessionToken"),
        "cookies": cookies_val,
        "account_id": _pick("account_id", "chatgpt_account_id", "accountId"),
        "type": item_type,
        "source": source,
    }


def _collect_items_from_payload(payload: Any) -> list[tuple[dict[str, Any], str]]:
    """把 JSON payload 展平为 (item_dict, fallback_email) 列表。"""
    pairs: list[tuple[dict[str, Any], str]] = []
    if isinstance(payload, list):
        for elem in payload:
            if isinstance(elem, dict):
                pairs.append((elem, ""))
        return pairs
    if isinstance(payload, dict):
        for key in ("accounts", "items", "data", "list", "results"):
            if isinstance(payload.get(key), list):
                for elem in payload[key]:
                    if isinstance(elem, dict):
                        pairs.append((elem, ""))
                return pairs
        # 单账号对象（带 email / access_token / accessToken / user.email）
        if (
            "@" in str(payload.get("email") or "")
            or payload.get("access_token")
            or payload.get("accessToken")
            or isinstance(payload.get("user"), dict)
        ):
            pairs.append((payload, ""))
            return pairs
        # 邮箱为 key 的映射对象：{"a@b.com": {"access_token": ...}, ...}
        for key, val in payload.items():
            if "@" in str(key) and isinstance(val, dict):
                pairs.append((val, str(key)))
    return pairs


def _decode_json_stream(text: str) -> list[Any]:
    """支持标准 JSON（单对象/数组）以及多段拼接 JSON / NDJSON。"""
    stripped = (text or "").lstrip("\ufeff \t\r\n").rstrip()
    if not stripped:
        return []
    try:
        return [json.loads(stripped)]
    except Exception:
        pass

    decoder = json.JSONDecoder()
    objs: list[Any] = []
    idx = 0
    length = len(stripped)
    while idx < length:
        while idx < length and stripped[idx] in " \t\r\n,":
            idx += 1
        if idx >= length:
            break
        try:
            obj, next_idx = decoder.raw_decode(stripped, idx)
        except Exception:
            break
        objs.append(obj)
        idx = next_idx
    return objs


def parse_accounts_json(text: str, *, default_source: str = "import") -> list[dict[str, Any]]:
    """解析单对象 CPA/Session JSON、JSON 数组、accounts-export JSON、NDJSON 或包裹对象。"""
    payloads = _decode_json_stream(text)
    if not payloads:
        return []

    rows: list[dict[str, Any]] = []
    for payload in payloads:
        for item, fallback_email in _collect_items_from_payload(payload):
            normalized = _normalize_json_item(
                item,
                default_source=default_source,
                fallback_email=fallback_email,
            )
            if normalized is not None:
                rows.append(normalized)
    return rows


def parse_input(text: str, *, default_source: str = "import") -> list[dict[str, Any]]:
    """输入自适应：JSON（单条/数组/NDJSON/包裹对象，容忍 UTF-8 BOM）或 CSV（email,password[,totp]）。"""
    stripped = (text or "").lstrip("\ufeff \t\r\n")
    if not stripped:
        return []
    if stripped.startswith("[") or stripped.startswith("{"):
        return parse_accounts_json(stripped, default_source=default_source)
    return parse_csv(stripped)


def parse_uploaded_bytes(filename: str, content: bytes, *, default_source: str = "import") -> list[dict[str, Any]]:
    """解析上传文件：支持 .zip（内含多个 .json/.csv）、.json/.jsonl、.csv/.txt。"""
    lower = str(filename or "").lower()
    if lower.endswith(".zip") or content[:2] == b"PK":
        rows: list[dict[str, Any]] = []
        with zipfile.ZipFile(io.BytesIO(content), "r") as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                name = info.filename.lower()
                if not (
                    name.endswith(".json")
                    or name.endswith(".jsonl")
                    or name.endswith(".csv")
                    or name.endswith(".txt")
                ):
                    continue
                raw = archive.read(info).decode("utf-8-sig", errors="ignore")
                rows.extend(parse_input(raw, default_source=default_source))
        return rows
    text = content.decode("utf-8-sig", errors="ignore")
    return parse_input(text, default_source=default_source)
