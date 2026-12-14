"""session-tool：独立账号管理小应用（port 8010）。

两块核心功能彻底拆分：
  1. CPA JSON（/api/cpa/*）
     Codex OAuth 凭据（AT / RT / ID Token）导入、验活、RT 换票、重登补 RT、导出 ZIP/JSON 与 CPA 推送。
  2. ChatGPT Session（/api/session/*）
     网页端会话（Cookies / session_token / Web AT）导入、浏览器取会话、验活、重登、新邮箱注册与导出 ZIP/JSON。
"""
from __future__ import annotations

import io
import json
import logging
import sys
from pathlib import Path
from typing import Any, Literal

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import APIRouter, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from tool_session import cloudmail_groups as cm
from tool_session import cpa_service, parsers, session_service, storage, tasks, worker

logger = logging.getLogger("session_tool")
app = FastAPI(title="session-tool", version="2.0.0")
INDEX_HTML = Path(__file__).resolve().parent / "index.html"


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": f"服务器内部错误（{type(exc).__name__}）: {str(exc)[:240]}"},
    )


# ---------------------------------------------------------------------------
# 请求模型
# ---------------------------------------------------------------------------


class ImportTextRequest(BaseModel):
    text: str = ""


class CpaRunRequest(BaseModel):
    action: Literal["verify_refresh", "full", "mint_rt"] = "full"
    input_text: str = ""
    emails: list[str] = Field(default_factory=list)
    new_mailboxes: int = 0
    cloudmail_group: str = ""
    concurrency: int = 2
    proxy: str = ""
    allow_relogin: bool = True


class CpaUploadRequest(BaseModel):
    api_url: str = ""
    api_key: str = ""
    only_with_rt: bool = False
    include_unverified: bool = False
    emails: list[str] = Field(default_factory=list)


class CpaExportRequest(BaseModel):
    only_with_rt: bool = False
    include_unverified: bool = False
    emails: list[str] = Field(default_factory=list)


class SessionExportRequest(BaseModel):
    only_with_cookies: bool = False
    include_unverified: bool = False
    emails: list[str] = Field(default_factory=list)


class SessionRunRequest(BaseModel):
    action: Literal["acquire", "verify", "relogin"] = "acquire"
    input_text: str = ""
    emails: list[str] = Field(default_factory=list)
    new_mailboxes: int = 0
    cloudmail_group: str = ""
    concurrency: int = 2
    proxy: str = ""
    require_cookies: bool = True


class DeleteAccountsRequest(BaseModel):
    emails: list[str] = Field(default_factory=list)


class LegacyRunRequest(BaseModel):
    csv: str = ""
    new_mailboxes: int = 0
    concurrency: int = 2
    proxy: str = ""
    mode: Literal["session", "cpa"] = "session"


class GroupRequest(BaseModel):
    name: str = ""
    api_base: str = ""
    admin_email: str = ""
    admin_password: str = ""
    domains: list[str] = Field(default_factory=list)


def _parse_email_query(emails: str | None) -> list[str] | None:
    if not emails:
        return None
    parsed = [item.strip() for item in emails.split(",") if item.strip()]
    return parsed or None


def _collect_run_rows(
    *,
    input_text: str,
    emails: list[str],
    new_mailboxes: int,
    cloudmail_group: str,
    target_mode: str,
) -> list[dict[str, Any]]:
    pool = storage.POOL_CPA if target_mode == "cpa" else storage.POOL_SESSION
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()

    if (input_text or "").strip():
        parsed = parsers.parse_input(
            input_text,
            default_source="cpa_import" if target_mode == "cpa" else "session_import",
        )
        storage.ingest_accounts(parsed, pool=pool)
        for row in parsed:
            email = str(row.get("email") or "").strip()
            if email and email not in seen:
                seen.add(email)
                rows.append(storage.get_account(email, pool=pool) or row)

    if emails:
        for row in storage.list_accounts(emails, pool=pool):
            email = str(row.get("email") or "").strip()
            if email and email not in seen:
                seen.add(email)
                rows.append(row)

    if new_mailboxes and int(new_mailboxes) > 0:
        try:
            created = cm.create_mailboxes(int(new_mailboxes), group_name=cloudmail_group)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(400, f"新建邮箱失败: {exc}") from exc
        storage.ingest_accounts(created, pool=pool)
        for row in created:
            email = str(row.get("email") or "").strip()
            if email and email not in seen:
                seen.add(email)
                rows.append(row)

    return rows


# ---------------------------------------------------------------------------
# 1. CPA JSON 专属路由（/api/cpa/*）
# ---------------------------------------------------------------------------

cpa_router = APIRouter(prefix="/api/cpa", tags=["CPA JSON"])


@cpa_router.get("/accounts")
def cpa_accounts() -> dict[str, Any]:
    return cpa_service.list_cpa_accounts()


def _unique_emails(rows: list[dict[str, Any]]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for row in rows:
        email = str(row.get("email") or "").strip()
        if email and email not in seen:
            seen.add(email)
            out.append(email)
    return out


@cpa_router.post("/import")
def cpa_import_text(body: ImportTextRequest) -> dict[str, Any]:
    rows = parsers.parse_input(body.text, default_source="cpa_import")
    if not rows:
        raise HTTPException(400, "未识别到有效的 CPA JSON 或 CSV 账号行")
    storage.ingest_accounts(rows, pool=storage.POOL_CPA)
    emails = _unique_emails(rows)
    return {"imported": len(emails), "emails": emails}


@cpa_router.post("/import-file")
async def cpa_import_file(file: UploadFile = File(...)) -> dict[str, Any]:
    content = await file.read()
    try:
        rows = parsers.parse_uploaded_bytes(
            file.filename or "upload.json",
            content,
            default_source="cpa_import",
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, f"文件解析失败: {exc}") from exc
    if not rows:
        raise HTTPException(400, "上传文件中未识别到有效账号（支持 .json / .zip / .csv）")
    storage.ingest_accounts(rows, pool=storage.POOL_CPA)
    emails = _unique_emails(rows)
    return {"imported": len(emails), "filename": file.filename, "emails": emails}


@cpa_router.post("/accounts/delete")
def cpa_delete_accounts(body: DeleteAccountsRequest) -> dict[str, Any]:
    deleted = storage.delete_accounts(body.emails, pool=storage.POOL_CPA)
    return {"ok": True, "pool": "cpa", "deleted": deleted}


@cpa_router.delete("/accounts/{email}")
def cpa_delete_account_one(email: str) -> dict[str, Any]:
    deleted = storage.delete_accounts([email], pool=storage.POOL_CPA)
    return {"ok": True, "pool": "cpa", "deleted": deleted}


@cpa_router.post("/run")
def cpa_run(body: CpaRunRequest) -> dict[str, Any]:
    rows = _collect_run_rows(
        input_text=body.input_text,
        emails=body.emails,
        new_mailboxes=body.new_mailboxes,
        cloudmail_group=body.cloudmail_group,
        target_mode="cpa",
    )
    if not rows:
        raise HTTPException(400, "请粘贴/导入账号、勾选号池账号或指定新建邮箱名额")
    task = tasks.BatchTask.start_cpa(
        rows,
        action=body.action,
        concurrency=body.concurrency,
        proxy=(body.proxy or "").strip() or None,
        allow_relogin=body.allow_relogin,
    )
    return {"task_id": task.task_id, "mode": "cpa", "action": body.action, "total": task.total}


@cpa_router.get("/tasks")
def cpa_tasks() -> dict[str, Any]:
    return {"tasks": tasks.BatchTask.list_tasks(mode="cpa")}


@cpa_router.get("/task/{task_id}")
def cpa_task_detail(task_id: str) -> dict[str, Any]:
    current = tasks.BatchTask.get_dict(task_id)
    if current is None or current.get("mode") != "cpa":
        raise HTTPException(404, "CPA 任务不存在")
    return current


@cpa_router.post("/task/{task_id}/cancel")
def cpa_task_cancel(task_id: str) -> dict[str, Any]:
    current = tasks.BatchTask.get(task_id)
    if current is None or current.mode != "cpa":
        raise HTTPException(404, "CPA 任务不存在")
    current.cancel()
    return {"ok": True, "task_id": task_id, "task": current.to_dict()}


@cpa_router.get("/preview/{email}")
def cpa_preview_one(email: str) -> dict[str, Any]:
    row = storage.get_account(email, pool=storage.POOL_CPA)
    if row is None:
        raise HTTPException(404, f"CPA 号池中不存在该账号: {email}")
    return {"email": email, "format": "cpa_json", "payload": cpa_service.cpa_json_for(row)}


@cpa_router.get("/export/zip")
def cpa_export_zip(
    only_with_rt: bool = Query(default=False),
    include_unverified: bool = Query(default=False),
    emails: str | None = Query(default=None),
) -> StreamingResponse:
    data, count = cpa_service.export_cpa_zip_bytes(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=_parse_email_query(emails),
    )
    headers = {
        "Content-Disposition": 'attachment; filename="session_tool_cpa.zip"',
        "X-Export-Count": str(count),
    }
    return StreamingResponse(io.BytesIO(data), media_type="application/zip", headers=headers)


@cpa_router.get("/export/json")
def cpa_export_json(
    only_with_rt: bool = Query(default=False),
    include_unverified: bool = Query(default=False),
    emails: str | None = Query(default=None),
) -> StreamingResponse:
    items = cpa_service.export_cpa_list(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=_parse_email_query(emails),
    )
    raw = json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8")
    headers = {
        "Content-Disposition": 'attachment; filename="session_tool_cpa.json"',
        "X-Export-Count": str(len(items)),
    }
    return StreamingResponse(io.BytesIO(raw), media_type="application/json", headers=headers)


def _cpa_txt_response(
    *,
    only_with_rt: bool,
    include_unverified: bool,
    emails: list[str] | None,
) -> StreamingResponse:
    text, count = cpa_service.export_cpa_access_tokens_text(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=emails,
        only_codex_at=True,
    )
    raw = text.encode("utf-8")
    headers = {
        "Content-Disposition": 'attachment; filename="cpa_codex_access_tokens.txt"',
        "X-Export-Count": str(count),
        "X-Token-Type": "cpa_codex",
    }
    return StreamingResponse(io.BytesIO(raw), media_type="text/plain; charset=utf-8", headers=headers)


@cpa_router.get("/export/txt")
def cpa_export_txt(
    only_with_rt: bool = Query(default=False),
    include_unverified: bool = Query(default=False),
    emails: str | None = Query(default=None),
) -> StreamingResponse:
    return _cpa_txt_response(
        only_with_rt=only_with_rt,
        include_unverified=include_unverified,
        emails=_parse_email_query(emails),
    )


@cpa_router.post("/export/txt")
def cpa_export_txt_post(body: CpaExportRequest) -> StreamingResponse:
    return _cpa_txt_response(
        only_with_rt=body.only_with_rt,
        include_unverified=body.include_unverified,
        emails=body.emails or None,
    )


def _cpa_web_txt_response(*, emails: list[str] | None, include_failed: bool = False) -> StreamingResponse:
    text, count = cpa_service.export_cpa_web_access_tokens_text(
        emails=emails,
        include_failed=include_failed,
    )
    raw = text.encode("utf-8")
    headers = {
        "Content-Disposition": 'attachment; filename="chatgpt_web_access_tokens.txt"',
        "X-Export-Count": str(count),
        "X-Token-Type": "chatgpt_web",
    }
    return StreamingResponse(io.BytesIO(raw), media_type="text/plain; charset=utf-8", headers=headers)


@cpa_router.get("/export/web-txt")
def cpa_export_web_txt(
    include_failed: bool = Query(default=False),
    emails: str | None = Query(default=None),
) -> StreamingResponse:
    return _cpa_web_txt_response(
        emails=_parse_email_query(emails),
        include_failed=include_failed,
    )


@cpa_router.post("/export/web-txt")
def cpa_export_web_txt_post(body: CpaExportRequest) -> StreamingResponse:
    return _cpa_web_txt_response(
        emails=body.emails or None,
        include_failed=False,
    )


@cpa_router.post("/upload")
def cpa_upload(body: CpaUploadRequest) -> dict[str, Any]:
    if not (body.api_url or "").strip():
        raise HTTPException(400, "请填写 CPA API URL")
    return cpa_service.upload_cpa_batch(
        api_url=body.api_url.strip(),
        api_key=body.api_key.strip(),
        only_with_rt=body.only_with_rt,
        include_unverified=body.include_unverified,
        emails=body.emails or None,
    )


# ---------------------------------------------------------------------------
# 2. ChatGPT Session 专属路由（/api/session/*）
# ---------------------------------------------------------------------------

session_router = APIRouter(prefix="/api/session", tags=["ChatGPT Session"])


@session_router.get("/accounts")
def session_accounts() -> dict[str, Any]:
    return session_service.list_session_accounts()


@session_router.post("/import")
def session_import_text(body: ImportTextRequest) -> dict[str, Any]:
    rows = parsers.parse_input(body.text, default_source="session_import")
    if not rows:
        raise HTTPException(400, "未识别到有效的 CSV 或 Session JSON 账号行")
    storage.ingest_accounts(rows, pool=storage.POOL_SESSION)
    emails = _unique_emails(rows)
    return {"imported": len(emails), "emails": emails}


@session_router.post("/import-file")
async def session_import_file(file: UploadFile = File(...)) -> dict[str, Any]:
    content = await file.read()
    try:
        rows = parsers.parse_uploaded_bytes(
            file.filename or "upload.csv",
            content,
            default_source="session_import",
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(400, f"文件解析失败: {exc}") from exc
    if not rows:
        raise HTTPException(400, "上传文件中未识别到有效账号（支持 .csv / .json / .zip）")
    storage.ingest_accounts(rows, pool=storage.POOL_SESSION)
    emails = _unique_emails(rows)
    return {"imported": len(emails), "filename": file.filename, "emails": emails}


@session_router.post("/accounts/delete")
def session_delete_accounts(body: DeleteAccountsRequest) -> dict[str, Any]:
    deleted = storage.delete_accounts(body.emails, pool=storage.POOL_SESSION)
    return {"ok": True, "pool": "session", "deleted": deleted}


@session_router.delete("/accounts/{email}")
def session_delete_account_one(email: str) -> dict[str, Any]:
    deleted = storage.delete_accounts([email], pool=storage.POOL_SESSION)
    return {"ok": True, "pool": "session", "deleted": deleted}


@session_router.post("/run")
def session_run(body: SessionRunRequest) -> dict[str, Any]:
    rows = _collect_run_rows(
        input_text=body.input_text,
        emails=body.emails,
        new_mailboxes=body.new_mailboxes,
        cloudmail_group=body.cloudmail_group,
        target_mode="session",
    )
    if not rows:
        raise HTTPException(400, "请粘贴/导入账号、勾选号池账号或指定新建邮箱名额")
    task = tasks.BatchTask.start_session(
        rows,
        action=body.action,
        concurrency=body.concurrency,
        proxy=(body.proxy or "").strip() or None,
        require_cookies=body.require_cookies,
    )
    return {"task_id": task.task_id, "mode": "session", "action": body.action, "total": task.total}


@session_router.get("/tasks")
def session_tasks() -> dict[str, Any]:
    return {"tasks": tasks.BatchTask.list_tasks(mode="session")}


@session_router.get("/task/{task_id}")
def session_task_detail(task_id: str) -> dict[str, Any]:
    current = tasks.BatchTask.get_dict(task_id)
    if current is None or current.get("mode") != "session":
        raise HTTPException(404, "Session 任务不存在")
    return current


@session_router.post("/task/{task_id}/cancel")
def session_task_cancel(task_id: str) -> dict[str, Any]:
    current = tasks.BatchTask.get(task_id)
    if current is None or current.mode != "session":
        raise HTTPException(404, "Session 任务不存在")
    current.cancel()
    return {"ok": True, "task_id": task_id, "task": current.to_dict()}


@session_router.get("/preview/{email}")
def session_preview_one(email: str) -> dict[str, Any]:
    row = storage.get_account(email, pool=storage.POOL_SESSION)
    if row is None:
        raise HTTPException(404, f"Session 号池中不存在该账号: {email}")
    return {"email": email, "format": "chatgpt_session", "payload": session_service.session_json_for(row)}


@session_router.get("/export/zip")
def session_export_zip(
    only_with_cookies: bool = Query(default=False),
    include_unverified: bool = Query(default=False),
    emails: str | None = Query(default=None),
) -> StreamingResponse:
    data, count = session_service.export_session_zip_bytes(
        only_with_cookies=only_with_cookies,
        include_unverified=include_unverified,
        emails=_parse_email_query(emails),
    )
    headers = {
        "Content-Disposition": 'attachment; filename="session_tool_sessions.zip"',
        "X-Export-Count": str(count),
    }
    return StreamingResponse(io.BytesIO(data), media_type="application/zip", headers=headers)


@session_router.get("/export/json")
def session_export_json(
    only_with_cookies: bool = Query(default=False),
    include_unverified: bool = Query(default=False),
    emails: str | None = Query(default=None),
) -> StreamingResponse:
    items = session_service.export_session_list(
        only_with_cookies=only_with_cookies,
        include_unverified=include_unverified,
        emails=_parse_email_query(emails),
    )
    raw = json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8")
    headers = {
        "Content-Disposition": 'attachment; filename="session_tool_sessions.json"',
        "X-Export-Count": str(len(items)),
    }
    return StreamingResponse(io.BytesIO(raw), media_type="application/json", headers=headers)


def _session_txt_response(
    *,
    only_with_cookies: bool,
    include_unverified: bool,
    emails: list[str] | None,
) -> StreamingResponse:
    text, count = session_service.export_session_access_tokens_text(
        only_with_cookies=only_with_cookies,
        include_unverified=include_unverified,
        emails=emails,
        only_web_at=True,
    )
    raw = text.encode("utf-8")
    headers = {
        "Content-Disposition": 'attachment; filename="chatgpt_session_access_tokens.txt"',
        "X-Export-Count": str(count),
        "X-Token-Type": "chatgpt_web",
    }
    return StreamingResponse(io.BytesIO(raw), media_type="text/plain; charset=utf-8", headers=headers)


@session_router.get("/export/txt")
def session_export_txt(
    only_with_cookies: bool = Query(default=False),
    include_unverified: bool = Query(default=False),
    emails: str | None = Query(default=None),
) -> StreamingResponse:
    return _session_txt_response(
        only_with_cookies=only_with_cookies,
        include_unverified=include_unverified,
        emails=_parse_email_query(emails),
    )


@session_router.post("/export/txt")
def session_export_txt_post(body: SessionExportRequest) -> StreamingResponse:
    return _session_txt_response(
        only_with_cookies=body.only_with_cookies,
        include_unverified=body.include_unverified,
        emails=body.emails or None,
    )


app.include_router(cpa_router)
app.include_router(session_router)


# ---------------------------------------------------------------------------
# 3. 共享页面、账号清理与 Cloud Mail 多组配置
# ---------------------------------------------------------------------------


@app.get("/")
def index() -> FileResponse:
    return FileResponse(INDEX_HTML, headers={"Cache-Control": "no-store"})


@app.delete("/api/accounts/{email}")
def delete_account_one(email: str, pool: Literal["session", "cpa"] = Query(default="session")) -> dict[str, Any]:
    deleted = storage.delete_accounts([email], pool=pool)
    return {"ok": True, "pool": pool, "deleted": deleted}


@app.post("/api/accounts/delete")
def delete_accounts_batch(body: DeleteAccountsRequest, pool: Literal["session", "cpa"] = Query(default="session")) -> dict[str, Any]:
    deleted = storage.delete_accounts(body.emails, pool=pool)
    return {"ok": True, "pool": pool, "deleted": deleted}


@app.get("/api/cloudmail/groups")
def cloudmail_groups_list() -> dict[str, Any]:
    default = cm.default_group() or {}
    return {
        "groups": cm.groups(),
        "default_group": str(default.get("name") or ""),
    }


@app.post("/api/cloudmail/groups")
def cloudmail_group_upsert(body: GroupRequest) -> dict[str, Any]:
    name = (body.name or "").strip()
    if not name:
        raise HTTPException(400, "组名必填")
    data = cm.load()
    items = [
        g for g in data.get("groups") or []
        if str(g.get("name") or "") != name
    ]
    items.append(
        {
            "name": name,
            "api_base": (body.api_base or "").strip().rstrip("/"),
            "admin_email": (body.admin_email or "").strip(),
            "admin_password": body.admin_password or "",
            "domains": [str(d).strip().lstrip("@") for d in (body.domains or []) if str(d).strip()],
        }
    )
    data["groups"] = items
    if not data.get("default_group"):
        data["default_group"] = name
    cm.save(data)
    return {"ok": True, "groups": cm.groups()}


@app.delete("/api/cloudmail/groups/{name}")
def cloudmail_group_delete(name: str) -> dict[str, Any]:
    data = cm.load()
    items = [
        g for g in data.get("groups") or []
        if str(g.get("name") or "") != name
    ]
    data["groups"] = items
    if str(data.get("default_group") or "") == name:
        data["default_group"] = str((items[0] or {}).get("name") or "") if items else ""
    cm.save(data)
    return {"ok": True, "groups": cm.groups()}


@app.post("/api/cloudmail/default")
def cloudmail_group_set_default(body: GroupRequest) -> dict[str, Any]:
    name = (body.name or "").strip()
    data = cm.load()
    if not any(str(g.get("name") or "") == name for g in data.get("groups") or []):
        raise HTTPException(404, f"组不存在: {name}")
    data["default_group"] = name
    cm.save(data)
    return {"ok": True, "default_group": name}


@app.post("/api/cloudmail/test")
def cloudmail_group_test(body: GroupRequest) -> dict[str, Any]:
    name = (body.name or "").strip()
    group: dict[str, Any] | None = None
    for existing in cm.groups():
        if str(existing.get("name") or "") == name:
            group = existing
            break
    if group is None:
        group = body.model_dump()
    ok, message = cm.test_group(group)
    return {"ok": ok, "message": message}


# ---------------------------------------------------------------------------
# 4. 向后兼容旧版路由（保留既有脚本兼容）
# ---------------------------------------------------------------------------


@app.get("/api/accounts")
def legacy_accounts(pool: Literal["session", "cpa"] = Query(default="session")) -> dict[str, Any]:
    rows = storage.list_accounts(pool=pool)
    for row in rows:
        row["has_tokens"] = bool(row.get("access_token"))
    return {"accounts": rows}


@app.post("/api/run")
def legacy_run(body: LegacyRunRequest) -> dict[str, Any]:
    rows = _collect_run_rows(
        input_text=body.csv,
        emails=[],
        new_mailboxes=body.new_mailboxes,
        cloudmail_group="",
        target_mode=body.mode,
    )
    if not rows:
        raise HTTPException(400, "CSV/JSON 为空且没有新建邮箱名额")
    task = worker.SessionToolTask.start(
        rows,
        concurrency=body.concurrency,
        proxy=(body.proxy or "").strip() or None,
        mode=body.mode,
    )
    return {"task_id": task.task_id, "total": task.total}


@app.get("/api/task/{task_id}")
def legacy_task(task_id: str) -> dict[str, Any]:
    current = tasks.BatchTask.get_dict(task_id)
    if current is None:
        raise HTTPException(404, "任务不存在")
    return current


@app.get("/api/export")
def legacy_export_cpa() -> StreamingResponse:
    return cpa_export_zip(only_with_rt=False, include_unverified=False, emails=None)


@app.get("/api/export/session")
def legacy_export_session() -> StreamingResponse:
    return session_export_zip(only_with_cookies=False, include_unverified=False, emails=None)


@app.post("/api/export/preview")
def legacy_export_preview() -> dict[str, Any]:
    cpa_items = cpa_service.list_cpa_accounts()
    session_items = session_service.list_session_accounts()
    ready_cpa = [r["email"] for r in cpa_items["accounts"] if r["cpa_ready"]]
    ready_session = [r["email"] for r in session_items["accounts"] if r["session_ready"]]
    return {
        "count": len(ready_cpa),
        "emails": ready_cpa[:50],
        "cpa_count": len(ready_cpa),
        "session_count": len(ready_session),
    }
