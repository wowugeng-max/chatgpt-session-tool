"""session-tool 存储层：CPA 与 ChatGPT Session 双号池物理隔离（独立 SQLite 表）+ 任务历史持久化。"""
from __future__ import annotations

import base64
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_DB = Path(__file__).resolve().parent / "tool.db"

_INIT_LOCK = threading.Lock()
_INITIALIZED_DBS: set[str] = set()
_SQLITE_IN_CHUNK = 400

OK_STATUSES = {"ok", "refreshed", "relogged", "registered"}

CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
CHATGPT_WEB_CLIENT_ID = "app_X8zY6vW2pQ9tR3dE7nK1jL5gH"

TOKEN_KIND_CODEX = "codex"
TOKEN_KIND_CHATGPT_WEB = "chatgpt_web"
TOKEN_KIND_UNKNOWN = "unknown"

POOL_CPA = "cpa"
POOL_SESSION = "session"

_POOL_TABLES = {
    POOL_CPA: "cpa_accounts",
    POOL_SESSION: "session_accounts",
}

_ACCOUNT_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS {table} (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password TEXT DEFAULT '',
    totp_secret TEXT DEFAULT '',
    access_token TEXT DEFAULT '',
    refresh_token TEXT DEFAULT '',
    id_token TEXT DEFAULT '',
    session_token TEXT DEFAULT '',
    cookies TEXT DEFAULT '',
    account_id TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    source TEXT DEFAULT 'csv',
    message TEXT DEFAULT '',
    updated_at TEXT DEFAULT ''
);
"""

_SCHEMA = (
    _ACCOUNT_TABLE_DDL.format(table="cpa_accounts")
    + _ACCOUNT_TABLE_DDL.format(table="session_accounts")
    + """
CREATE TABLE IF NOT EXISTS tool_tasks (
    task_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    action TEXT DEFAULT '',
    status TEXT DEFAULT 'running',
    total INTEGER DEFAULT 0,
    done INTEGER DEFAULT 0,
    ok INTEGER DEFAULT 0,
    failed INTEGER DEFAULT 0,
    concurrency INTEGER DEFAULT 2,
    created_at TEXT DEFAULT '',
    finished_at TEXT DEFAULT '',
    error TEXT DEFAULT '',
    events_json TEXT DEFAULT '[]',
    results_json TEXT DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS tool_meta (
    key TEXT PRIMARY KEY,
    value TEXT DEFAULT ''
);
"""
)

_POOL_COLUMNS = (
    "email",
    "password",
    "totp_secret",
    "access_token",
    "refresh_token",
    "id_token",
    "session_token",
    "cookies",
    "account_id",
    "status",
    "source",
    "message",
    "updated_at",
)


def _table_for_pool(pool: str) -> str:
    key = str(pool or "").strip().lower()
    if key not in _POOL_TABLES:
        raise ValueError(f"未知号池类型: {pool!r}（仅支持 'cpa' 或 'session'）")
    return _POOL_TABLES[key]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def decode_jwt_payload(token: str) -> dict[str, Any]:
    parts = str(token or "").split(".")
    if len(parts) < 2:
        return {}
    try:
        payload = parts[1] + ("=" * ((4 - len(parts[1]) % 4) % 4))
        decoded = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
        return decoded if isinstance(decoded, dict) else {}
    except Exception:
        return {}


def token_exp_seconds(access_token: str) -> int | None:
    claims = decode_jwt_payload(access_token)
    try:
        exp = int(claims.get("exp") or 0)
    except (TypeError, ValueError):
        return None
    if exp <= 0:
        return None
    return exp - int(time.time())


def token_expires_at_iso(access_token: str) -> str:
    claims = decode_jwt_payload(access_token)
    try:
        exp = int(claims.get("exp") or 0)
    except (TypeError, ValueError):
        return ""
    if exp <= 0:
        return ""
    return datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()


def extract_account_id_from_token(*tokens: str) -> str:
    for token in tokens:
        claims = decode_jwt_payload(token)
        auth = claims.get("https://api.openai.com/auth")
        if isinstance(auth, dict):
            aid = str(auth.get("chatgpt_account_id") or "").strip()
            if aid:
                return aid
    return ""


def is_usable_access_token(token: str) -> bool:
    """过滤空串、含空字节/换行/控制字符的损坏 token。"""
    tok = str(token or "").strip()
    if not tok:
        return False
    for ch in tok:
        code = ord(ch)
        if code <= 32 or code == 127:
            return False
    return True


def token_client_id(token: str) -> str:
    claims = decode_jwt_payload(token)
    return str(claims.get("client_id") or claims.get("azp") or "").strip()


def classify_access_token(token: str) -> str:
    """区分 access_token 类型：'codex'（CPA/Codex OAuth）、'chatgpt_web'（ChatGPT 网页端）或 'unknown'。"""
    if not is_usable_access_token(token):
        return ""
    cid = token_client_id(token)
    if cid == CODEX_CLIENT_ID:
        return TOKEN_KIND_CODEX
    if cid == CHATGPT_WEB_CLIENT_ID:
        return TOKEN_KIND_CHATGPT_WEB
    return TOKEN_KIND_UNKNOWN


def session_token_from_cookies(cookies: str) -> str:
    """从 Cookie 请求头字符串提取 NextAuth session token（含 .0/.1 分片变体）。"""
    raw = str(cookies or "").strip()
    if not raw:
        return ""
    chunks: dict[int, str] = {}
    for segment in raw.split(";"):
        if "=" not in segment:
            continue
        name, value = segment.split("=", 1)
        name = name.strip()
        if not name:
            continue
        if name == "__Secure-next-auth.session-token":
            return value.strip()
        prefix = "__Secure-next-auth.session-token."
        if name.startswith(prefix):
            try:
                idx = int(name[len(prefix):])
            except ValueError:
                continue
            chunks[idx] = value.strip()
    if chunks:
        return "".join(chunks[i] for i in sorted(chunks))
    return ""


def _jwt_exp_epoch(token: str) -> int:
    claims = decode_jwt_payload(token)
    try:
        return int(claims.get("exp") or 0)
    except (TypeError, ValueError):
        return 0


def _pick_newer_token(existing: str, incoming: str) -> str:
    old = str(existing or "").strip()
    new = str(incoming or "").strip()
    if not new:
        return old
    if not old:
        return new
    old_exp = _jwt_exp_epoch(old)
    new_exp = _jwt_exp_epoch(new)
    if new_exp > old_exp:
        return new
    return old


def _migrate_legacy_tool_accounts(conn: sqlite3.Connection) -> None:
    """一次性将旧版共享表 tool_accounts 拆分迁移到 cpa_accounts 与 session_accounts。"""
    marker = conn.execute(
        "SELECT value FROM tool_meta WHERE key = 'pools_migrated_v3'"
    ).fetchone()
    if marker and str(marker["value"]) == "1":
        return

    legacy_exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tool_accounts'"
    ).fetchone()
    if not legacy_exists:
        conn.execute(
            "INSERT OR REPLACE INTO tool_meta (key, value) VALUES ('pools_migrated_v3', '1')"
        )
        conn.commit()
        return

    legacy_cols = {
        str(r["name"])
        for r in conn.execute("PRAGMA table_info(tool_accounts)").fetchall()
    }
    has_split_cols = "cpa_status" in legacy_cols and "session_status" in legacy_cols
    rows = conn.execute("SELECT * FROM tool_accounts ORDER BY id").fetchall()

    for r in rows:
        d = dict(r)
        email = str(d.get("email") or "").strip()
        if "@" not in email:
            continue
        source = str(d.get("source") or "csv").strip()
        pw = str(d.get("password") or "")
        totp = str(d.get("totp_secret") or "")
        rt = str(d.get("refresh_token") or "")
        idt = str(d.get("id_token") or "")
        st = str(d.get("session_token") or "")
        ck = str(d.get("cookies") or "")
        aid = str(d.get("account_id") or "")

        if not has_split_cols:
            # v1 最早库：无分列信息，同时迁移到两边避免历史数据丢失
            at = str(d.get("access_token") or "")
            status = str(d.get("status") or "pending")
            msg = str(d.get("message") or "")
            upd = str(d.get("updated_at") or "")
            for tbl in ("cpa_accounts", "session_accounts"):
                conn.execute(
                    f"""
                    INSERT OR IGNORE INTO {tbl}
                    (email, password, totp_secret, access_token, refresh_token, id_token,
                     session_token, cookies, account_id, status, source, message, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (email, pw, totp, at, rt, idt, st, ck, aid, status, source, msg, upd),
                )
            continue

        cpa_at = str(d.get("cpa_access_token") or d.get("access_token") or "")
        cpa_status = str(d.get("cpa_status") or "pending")
        cpa_msg = str(d.get("cpa_message") or "")
        cpa_upd = str(d.get("cpa_updated_at") or "")

        sess_at = str(d.get("session_access_token") or d.get("access_token") or "")
        sess_status = str(d.get("session_status") or "pending")
        sess_msg = str(d.get("session_message") or "")
        sess_upd = str(d.get("session_updated_at") or "")

        # 判定归属：CPA 跑过/导入过的进 cpa_accounts；Session 单独导入/跑过的进 session_accounts
        to_cpa = (
            source in {"cpa_import", "csv", "new"}
            or bool(cpa_upd)
            or cpa_status != "pending"
            or bool(rt)
        )
        to_session = (
            source in {"session_import", "import"}
            or (bool(sess_upd) and sess_upd != cpa_upd)
            or (not to_cpa and (sess_status != "pending" or bool(ck) or bool(st)))
        )

        if to_cpa:
            conn.execute(
                """
                INSERT OR IGNORE INTO cpa_accounts
                (email, password, totp_secret, access_token, refresh_token, id_token,
                 session_token, cookies, account_id, status, source, message, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (email, pw, totp, cpa_at, rt, idt, st, ck, aid, cpa_status, source, cpa_msg, cpa_upd),
            )
        if to_session:
            conn.execute(
                """
                INSERT OR IGNORE INTO session_accounts
                (email, password, totp_secret, access_token, refresh_token, id_token,
                 session_token, cookies, account_id, status, source, message, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (email, pw, totp, sess_at, rt, idt, st, ck, aid, sess_status, source, sess_msg, sess_upd),
            )

    conn.execute(
        "INSERT OR REPLACE INTO tool_meta (key, value) VALUES ('pools_migrated_v3', '1')"
    )
    conn.commit()


def connect() -> sqlite3.Connection:
    db_key = str(Path(TOOL_DB).resolve())
    conn = sqlite3.connect(TOOL_DB, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA temp_store = MEMORY")
    if db_key not in _INITIALIZED_DBS:
        with _INIT_LOCK:
            if db_key not in _INITIALIZED_DBS:
                try:
                    conn.execute("PRAGMA journal_mode = WAL")
                except Exception:
                    pass
                conn.executescript(_SCHEMA)
                _migrate_legacy_tool_accounts(conn)
                _INITIALIZED_DBS.add(db_key)
    return conn


def _upsert_one_on_conn(
    conn: sqlite3.Connection,
    row: dict[str, Any],
    *,
    pool: str | None = None,
    target_mode: str = "auto",
) -> None:
    email = str(row.get("email") or "").strip()
    if "@" not in email:
        return

    resolved_pool = pool
    if not resolved_pool:
        if target_mode in (POOL_CPA, POOL_SESSION):
            resolved_pool = target_mode
        elif str(row.get("type") or "").strip().lower() == "codex" or str(row.get("refresh_token") or "").strip():
            resolved_pool = POOL_CPA
        else:
            resolved_pool = POOL_SESSION
    table = _table_for_pool(resolved_pool)

    access_token = str(
        row.get("cpa_access_token" if resolved_pool == POOL_CPA else "session_access_token")
        or row.get("access_token")
        or ""
    ).strip()
    refresh_token = str(row.get("refresh_token") or "").strip()
    id_token = str(row.get("id_token") or "").strip()
    cookies = str(row.get("cookies") or "").strip()
    session_token = str(row.get("session_token") or "").strip() or session_token_from_cookies(cookies)
    account_id = str(row.get("account_id") or "").strip() or extract_account_id_from_token(
        id_token, access_token
    )

    existing_row = conn.execute(
        f"SELECT access_token FROM {table} WHERE email = ?",
        (email,),
    ).fetchone()
    existing_at = str(existing_row["access_token"] or "") if existing_row else ""

    conn.execute(
        f"""
        INSERT INTO {table} (email, password, totp_secret, source)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(email) DO UPDATE SET
            password = COALESCE(NULLIF(excluded.password, ''), {table}.password),
            totp_secret = COALESCE(NULLIF(excluded.totp_secret, ''), {table}.totp_secret),
            source = CASE
                WHEN excluded.source = 'new' THEN 'new'
                WHEN {table}.source = '' THEN excluded.source
                ELSE excluded.source
            END
        """,
        (
            email,
            str(row.get("password") or ""),
            str(row.get("totp_secret") or ""),
            str(row.get("source") or "csv"),
        ),
    )

    merged_at = _pick_newer_token(existing_at, access_token)
    if merged_at and merged_at != existing_at:
        conn.execute(
            f"UPDATE {table} SET access_token = ? WHERE email = ?",
            (merged_at, email),
        )

    seed_map = {
        "refresh_token": refresh_token,
        "id_token": id_token,
        "session_token": session_token,
        "cookies": cookies,
        "account_id": account_id,
    }
    non_empty = {k: v for k, v in seed_map.items() if v}
    if non_empty:
        set_parts = [f"{k} = COALESCE(NULLIF({k}, ''), ?)" for k in non_empty]
        values = list(non_empty.values()) + [email]
        conn.execute(
            f"UPDATE {table} SET {', '.join(set_parts)} WHERE email = ?",
            values,
        )


def upsert_account(
    row: dict[str, Any],
    *,
    pool: str | None = None,
    target_mode: str = "auto",
) -> None:
    """向指定号池写入或合并账号；CPA 与 Session 号池完全隔离。"""
    conn = connect()
    try:
        _upsert_one_on_conn(conn, row, pool=pool, target_mode=target_mode)
        conn.commit()
    finally:
        conn.close()


def ingest_accounts(
    rows: list[dict[str, Any]],
    *,
    pool: str | None = None,
    target_mode: str = "auto",
) -> None:
    if not rows:
        return
    conn = connect()
    try:
        for row in rows:
            _upsert_one_on_conn(conn, row, pool=pool, target_mode=target_mode)
        conn.commit()
    finally:
        conn.close()


def update_account(email: str, *, pool: str, **fields: Any) -> None:
    if not fields:
        return
    table = _table_for_pool(pool)
    clean = {k: v for k, v in fields.items() if k in _POOL_COLUMNS}
    if not clean:
        return
    clean.setdefault("updated_at", now_iso())
    assignments = ", ".join(f"{key} = ?" for key in clean)
    values = list(clean.values()) + [email]
    conn = connect()
    try:
        conn.execute(f"UPDATE {table} SET {assignments} WHERE email = ?", values)
        conn.commit()
    finally:
        conn.close()


def update_cpa_fields(
    email: str,
    *,
    status: str,
    message: str,
    access_token: str | None = None,
    refresh_token: str | None = None,
    id_token: str | None = None,
    account_id: str | None = None,
    totp_secret: str | None = None,
    cookies: str | None = None,
    session_token: str | None = None,
) -> None:
    """更新 CPA 号池（cpa_accounts）中的账号凭据与状态。"""
    ts = now_iso()
    fields: dict[str, Any] = {
        "status": status,
        "message": message,
        "updated_at": ts,
    }
    if access_token:
        fields["access_token"] = access_token
    if refresh_token:
        fields["refresh_token"] = refresh_token
    if id_token:
        fields["id_token"] = id_token
    resolved_aid = account_id or extract_account_id_from_token(id_token or "", access_token or "")
    if resolved_aid:
        fields["account_id"] = resolved_aid
    if totp_secret:
        fields["totp_secret"] = totp_secret
    if cookies:
        fields["cookies"] = cookies
    if session_token:
        fields["session_token"] = session_token
    update_account(email, pool=POOL_CPA, **fields)


def update_session_fields(
    email: str,
    *,
    status: str,
    message: str,
    access_token: str | None = None,
    session_token: str | None = None,
    cookies: str | None = None,
    account_id: str | None = None,
    totp_secret: str | None = None,
    refresh_token: str | None = None,
    id_token: str | None = None,
) -> None:
    """更新 ChatGPT Session 号池（session_accounts）中的账号凭据与状态。"""
    ts = now_iso()
    fields: dict[str, Any] = {
        "status": status,
        "message": message,
        "updated_at": ts,
    }
    if access_token:
        fields["access_token"] = access_token
    if session_token:
        fields["session_token"] = session_token
    if cookies:
        fields["cookies"] = cookies
    resolved_aid = account_id or extract_account_id_from_token(id_token or "", access_token or "")
    if resolved_aid:
        fields["account_id"] = resolved_aid
    if totp_secret:
        fields["totp_secret"] = totp_secret
    if refresh_token:
        fields["refresh_token"] = refresh_token
    if id_token:
        fields["id_token"] = id_token
    update_account(email, pool=POOL_SESSION, **fields)


def list_accounts(emails: list[str] | None = None, *, pool: str = POOL_SESSION) -> list[dict[str, Any]]:
    table = _table_for_pool(pool)
    conn = connect()
    try:
        cols = ", ".join(_POOL_COLUMNS)
        if emails is not None:
            cleaned = list(dict.fromkeys(str(e).strip() for e in emails if str(e).strip()))
            if not cleaned:
                return []
            collected: list[tuple[int, dict[str, Any]]] = []
            for start in range(0, len(cleaned), _SQLITE_IN_CHUNK):
                batch = cleaned[start : start + _SQLITE_IN_CHUNK]
                placeholders = ", ".join("?" for _ in batch)
                rows = conn.execute(
                    f"SELECT id, {cols} FROM {table} WHERE email IN ({placeholders})",
                    batch,
                ).fetchall()
                for row in rows:
                    d = dict(row)
                    rid = int(d.pop("id"))
                    collected.append((rid, d))
            collected.sort(key=lambda item: item[0])
            return [item[1] for item in collected]
        rows = conn.execute(f"SELECT {cols} FROM {table} ORDER BY id").fetchall()
    finally:
        conn.close()
    return [dict(row) for row in rows]


def get_account(email: str, *, pool: str = POOL_SESSION) -> dict[str, Any] | None:
    rows = list_accounts([email], pool=pool)
    return rows[0] if rows else None


def delete_accounts(emails: list[str], *, pool: str = POOL_SESSION) -> int:
    cleaned = list(dict.fromkeys(str(e).strip() for e in emails if str(e).strip()))
    if not cleaned:
        return 0
    table = _table_for_pool(pool)
    conn = connect()
    try:
        total_deleted = 0
        for start in range(0, len(cleaned), _SQLITE_IN_CHUNK):
            batch = cleaned[start : start + _SQLITE_IN_CHUNK]
            placeholders = ", ".join("?" for _ in batch)
            cur = conn.execute(
                f"DELETE FROM {table} WHERE email IN ({placeholders})",
                batch,
            )
            total_deleted += int(cur.rowcount or 0)
        conn.commit()
        return total_deleted
    finally:
        conn.close()


def save_task_snapshot(task_dict: dict[str, Any]) -> None:
    """持久化批任务状态与日志到 SQLite，重启服务后不丢失历史记录。"""
    task_id = str(task_dict.get("task_id") or "").strip()
    if not task_id:
        return
    conn = connect()
    try:
        conn.execute(
            """
            INSERT INTO tool_tasks (
                task_id, mode, action, status, total, done, ok, failed,
                concurrency, created_at, finished_at, error, events_json, results_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(task_id) DO UPDATE SET
                status = excluded.status,
                total = excluded.total,
                done = excluded.done,
                ok = excluded.ok,
                failed = excluded.failed,
                finished_at = excluded.finished_at,
                error = excluded.error,
                events_json = excluded.events_json,
                results_json = excluded.results_json
            """,
            (
                task_id,
                str(task_dict.get("mode") or ""),
                str(task_dict.get("action") or ""),
                str(task_dict.get("status") or ""),
                int(task_dict.get("total") or 0),
                int(task_dict.get("done") or 0),
                int(task_dict.get("ok") or 0),
                int(task_dict.get("failed") or 0),
                int(task_dict.get("concurrency") or 1),
                str(task_dict.get("created_at") or ""),
                str(task_dict.get("finished_at") or ""),
                str(task_dict.get("error") or ""),
                json.dumps((task_dict.get("events") or [])[-120:], ensure_ascii=False),
                json.dumps(task_dict.get("results") or [], ensure_ascii=False),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _row_to_task_dict(row: sqlite3.Row, *, include_detail: bool) -> dict[str, Any]:
    data: dict[str, Any] = {
        "task_id": str(row["task_id"]),
        "mode": str(row["mode"]),
        "action": str(row["action"]),
        "status": str(row["status"]),
        "total": int(row["total"] or 0),
        "done": int(row["done"] or 0),
        "ok": int(row["ok"] or 0),
        "failed": int(row["failed"] or 0),
        "concurrency": int(row["concurrency"] or 1),
        "active_emails": [],
        "created_at": str(row["created_at"] or ""),
        "finished_at": str(row["finished_at"] or ""),
        "error": str(row["error"] or ""),
    }
    if include_detail:
        try:
            data["events"] = json.loads(row["events_json"] or "[]")
        except Exception:
            data["events"] = []
        try:
            data["results"] = json.loads(row["results_json"] or "[]")
        except Exception:
            data["results"] = []
    return data


def get_task_snapshot(task_id: str) -> dict[str, Any] | None:
    conn = connect()
    try:
        row = conn.execute(
            "SELECT * FROM tool_tasks WHERE task_id = ?",
            (str(task_id or "").strip(),),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return _row_to_task_dict(row, include_detail=True)


def list_task_snapshots(*, mode: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
    conn = connect()
    try:
        if mode:
            rows = conn.execute(
                "SELECT * FROM tool_tasks WHERE mode = ? ORDER BY created_at DESC LIMIT ?",
                (mode, max(1, int(limit or 20))),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM tool_tasks ORDER BY created_at DESC LIMIT ?",
                (max(1, int(limit or 20)),),
            ).fetchall()
    finally:
        conn.close()
    return [_row_to_task_dict(row, include_detail=False) for row in rows]
