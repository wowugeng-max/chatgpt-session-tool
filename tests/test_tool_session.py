"""session-tool 单元测试：验证 CPA JSON 与 ChatGPT Session 两条功能线的独立性、解析、迁移、导出与 API。"""
from __future__ import annotations

import base64
import io
import json
import sqlite3
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tool_session import cpa_service, main, parsers, session_service, storage


def _fake_jwt(
    account_id: str = "acct_test_123",
    exp_offset: int = 7200 * 24,
    client_id: str = "",
) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).rstrip(b"=").decode()
    payload_dict = {
        "exp": int(time.time()) + exp_offset,
        "iat": int(time.time()),
        "https://api.openai.com/auth": {"chatgpt_account_id": account_id},
    }
    if client_id:
        payload_dict["client_id"] = client_id
    payload = base64.urlsafe_b64encode(json.dumps(payload_dict).encode()).rstrip(b"=").decode()
    return f"{header}.{payload}.sig"


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path = tmp_path / "test_tool.db"
    monkeypatch.setattr(storage, "TOOL_DB", db_path)
    storage._INITIALIZED_DBS.clear()
    return db_path


def test_legacy_db_migration_preserves_data(isolated_db: Path):
    conn = sqlite3.connect(isolated_db)
    conn.executescript(
        """
        CREATE TABLE tool_accounts (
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
    )
    tok = _fake_jwt("acct_legacy_1")
    conn.execute(
        """
        INSERT INTO tool_accounts (email, access_token, cookies, account_id, status, source, message, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("legacy@example.com", tok, "a=1; b=2", "acct_legacy_1", "relogged", "csv", "ok", "2026-12-12T10:00:00+00:00"),
    )
    conn.commit()
    conn.close()

    cpa_row = storage.get_account("legacy@example.com", pool=storage.POOL_CPA)
    sess_row = storage.get_account("legacy@example.com", pool=storage.POOL_SESSION)
    assert cpa_row is not None
    assert sess_row is not None
    assert cpa_row["access_token"] == tok
    assert sess_row["access_token"] == tok
    assert sess_row["status"] == "relogged"
    assert cpa_row["status"] == "relogged"
    assert sess_row["cookies"] == "a=1; b=2"


def test_parsers_single_cpa_json_and_zip():
    single_cpa = json.dumps(
        {
            "type": "codex",
            "email": "one@example.com",
            "access_token": _fake_jwt("acct_one"),
            "refresh_token": "rt_one",
            "id_token": _fake_jwt("acct_one"),
            "account_id": "acct_one",
        }
    )
    rows = parsers.parse_input(single_cpa)
    assert len(rows) == 1
    assert rows[0]["email"] == "one@example.com"
    assert rows[0]["refresh_token"] == "rt_one"
    assert rows[0]["source"] == "cpa_import"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("one@example.com.json", single_cpa)
        zf.writestr("list.csv", "email,password\ntwo@example.com,pass123,TOTPSECRET\n")
    zip_rows = parsers.parse_uploaded_bytes("bundle.zip", buf.getvalue())
    assert {r["email"] for r in zip_rows} == {"one@example.com", "two@example.com"}


def test_cpa_and_session_pools_are_strictly_isolated(isolated_db: Path):
    cpa_at = _fake_jwt("acct_indep")
    sess_at = _fake_jwt("acct_indep")
    storage.upsert_account({"email": "only_cpa@example.com", "password": "pw"}, pool=storage.POOL_CPA)
    storage.upsert_account({"email": "only_sess@example.com", "password": "pw"}, pool=storage.POOL_SESSION)

    assert storage.get_account("only_cpa@example.com", pool=storage.POOL_CPA) is not None
    assert storage.get_account("only_cpa@example.com", pool=storage.POOL_SESSION) is None
    assert storage.get_account("only_sess@example.com", pool=storage.POOL_SESSION) is not None
    assert storage.get_account("only_sess@example.com", pool=storage.POOL_CPA) is None

    # 同邮箱分别存在于两个池时，修改或删除其中一个池互不影响
    storage.upsert_account({"email": "indep@example.com", "password": "pw"}, pool=storage.POOL_CPA)
    storage.upsert_account({"email": "indep@example.com", "password": "pw"}, pool=storage.POOL_SESSION)

    storage.update_session_fields(
        "indep@example.com",
        status="relogged",
        message="浏览器网页会话成功",
        access_token=sess_at,
        session_token="st_abc",
        cookies="__Secure-next-auth.session-token=st_abc",
    )
    storage.update_cpa_fields(
        "indep@example.com",
        status="refreshed",
        message="RT 换票成功",
        access_token=cpa_at,
        refresh_token="rt_xyz",
        id_token=_fake_jwt("acct_indep"),
    )

    cpa_row = storage.get_account("indep@example.com", pool=storage.POOL_CPA)
    sess_row = storage.get_account("indep@example.com", pool=storage.POOL_SESSION)
    assert cpa_row is not None and sess_row is not None
    assert cpa_row["status"] == "refreshed"
    assert cpa_row["refresh_token"] == "rt_xyz"
    assert sess_row["status"] == "relogged"
    assert sess_row["session_token"] == "st_abc"

    # 删除 CPA 池中的账号，Session 池中的同邮箱账号不受影响
    assert storage.delete_accounts(["indep@example.com"], pool=storage.POOL_CPA) == 1
    assert storage.get_account("indep@example.com", pool=storage.POOL_CPA) is None
    assert storage.get_account("indep@example.com", pool=storage.POOL_SESSION) is not None


def test_cpa_process_verify_refresh_and_cookie_mint(isolated_db: Path, monkeypatch: pytest.MonkeyPatch):
    old_at = _fake_jwt("acct_cpa", exp_offset=-100)
    new_at = _fake_jwt("acct_cpa", exp_offset=7200 * 24)
    storage.upsert_account(
        {
            "email": "cpa1@example.com",
            "access_token": old_at,
            "refresh_token": "rt_old",
            "id_token": _fake_jwt("acct_cpa"),
        },
        target_mode="cpa",
    )
    monkeypatch.setattr(
        cpa_service,
        "check_chatgpt_access_token",
        lambda *_a, **_kw: {"state": "invalid"},
    )
    monkeypatch.setattr(
        cpa_service,
        "refresh_chatgpt_tokens",
        lambda *_a, **_kw: {
            "state": "valid",
            "tokens": {"access_token": new_at, "refresh_token": "rt_new", "id_token": new_at},
        },
    )

    outcome = cpa_service.process_cpa_account(
        {"email": "cpa1@example.com"},
        action="verify_refresh",
        allow_relogin=False,
    )
    assert outcome["status"] == "refreshed"
    row = storage.get_account("cpa1@example.com", pool=storage.POOL_CPA)
    assert row is not None
    assert row["access_token"] == new_at
    assert row["refresh_token"] == "rt_new"

    # 测试无 RT 时用已有网页 Cookies 静默换取 Codex RT
    storage.upsert_account(
        {
            "email": "cpa_cookie@example.com",
            "cookies": "oai-did=123; __Secure-next-auth.session-token=st123",
        },
        pool=storage.POOL_CPA,
    )
    monkeypatch.setattr(
        cpa_service,
        "mint_chatgpt_refresh_token_from_session",
        lambda *_a, **_kw: {
            "state": "valid",
            "tokens": {"access_token": new_at, "refresh_token": "rt_from_cookie", "id_token": new_at},
        },
    )
    outcome2 = cpa_service.process_cpa_account({"email": "cpa_cookie@example.com"}, action="mint_rt")
    assert outcome2["status"] == "refreshed"
    assert outcome2["has_rt"] is True
    row2 = storage.get_account("cpa_cookie@example.com", pool=storage.POOL_CPA)
    assert row2 is not None
    assert row2["refresh_token"] == "rt_from_cookie"


def test_session_process_require_cookies_and_verify_mode(isolated_db: Path, monkeypatch: pytest.MonkeyPatch):
    valid_at = _fake_jwt("acct_sess", exp_offset=7200 * 24)
    storage.upsert_account(
        {"email": "atonly@example.com", "access_token": valid_at},
        target_mode="session",
    )
    monkeypatch.setattr(
        session_service,
        "check_chatgpt_access_token",
        lambda *_a, **_kw: {"state": "valid"},
    )

    # verify 模式下：仅有 AT 缺少 Cookies，require_cookies=True 时不会误判为完整网页会话，也不会触发浏览器重登
    outcome = session_service.process_session_account(
        {"email": "atonly@example.com"},
        action="verify",
        require_cookies=True,
    )
    assert outcome["status"] == "failed"
    assert "Cookies" in outcome["message"]

    # 若带 session_token，则可通过 refresh_via_session_token 轻量续期
    storage.upsert_account(
        {"email": "withst@example.com", "session_token": "st_live"},
        target_mode="session",
    )
    monkeypatch.setattr(
        session_service.browser_ops,
        "refresh_via_session_token",
        lambda *_a, **_kw: {
            "state": "valid",
            "access_token": valid_at,
            "session_token": "st_live_2",
            "cookies": "__Secure-next-auth.session-token=st_live_2",
            "account_id": "acct_sess",
        },
    )
    outcome2 = session_service.process_session_account(
        {"email": "withst@example.com"},
        action="acquire",
        require_cookies=True,
    )
    assert outcome2["status"] == "refreshed"
    assert outcome2["has_web_session"] is True


def test_fastapi_cpa_and_session_endpoints_separated(isolated_db: Path):
    client = TestClient(main.app)
    at = _fake_jwt("acct_api_1")

    # 1. 通过 CPA 接口导入一个带 RT 的 CPA 账号
    cpa_payload = json.dumps(
        {
            "type": "codex",
            "email": "cpa_user@example.com",
            "access_token": at,
            "refresh_token": "rt_api_1",
            "id_token": at,
            "account_id": "acct_api_1",
        }
    )
    resp = client.post("/api/cpa/import", json={"text": cpa_payload})
    assert resp.status_code == 200
    assert resp.json()["imported"] == 1
    storage.update_cpa_fields("cpa_user@example.com", status="ok", message="CPA ready", access_token=at, refresh_token="rt_api_1")

    # 2. 通过 Session 接口导入一个带 Cookies 的 Session 账号
    sess_payload = json.dumps(
        [
            {
                "email": "sess_user@example.com",
                "access_token": at,
                "session_token": "st_api_2",
                "cookies": "__Secure-next-auth.session-token=st_api_2",
                "account_id": "acct_api_2",
            }
        ]
    )
    resp2 = client.post("/api/session/import", json={"text": sess_payload})
    assert resp2.status_code == 200
    assert resp2.json()["imported"] == 1
    storage.update_session_fields(
        "sess_user@example.com",
        status="relogged",
        message="Session ready",
        access_token=at,
        session_token="st_api_2",
        cookies="__Secure-next-auth.session-token=st_api_2",
    )

    # 3. CPA 导出（only_with_rt=true）只包含 cpa_user，且格式为 type="codex"
    cpa_json_resp = client.get("/api/cpa/export/json?only_with_rt=true")
    assert cpa_json_resp.status_code == 200
    cpa_items = cpa_json_resp.json()
    assert [i["email"] for i in cpa_items] == ["cpa_user@example.com"]
    assert cpa_items[0]["type"] == "codex"
    assert cpa_items[0]["refresh_token"] == "rt_api_1"

    cpa_zip_resp = client.get("/api/cpa/export/zip?only_with_rt=true")
    assert cpa_zip_resp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(cpa_zip_resp.content)) as zf:
        assert zf.namelist() == ["cpa_user@example.com.json"]

    # 4. Session 导出（only_with_cookies=true）只包含 sess_user，且格式为 type="chatgpt_session"
    sess_json_resp = client.get("/api/session/export/json?only_with_cookies=true")
    assert sess_json_resp.status_code == 200
    sess_items = sess_json_resp.json()
    assert [i["email"] for i in sess_items] == ["sess_user@example.com"]
    assert sess_items[0]["type"] == "chatgpt_session"
    assert sess_items[0]["session_token"] == "st_api_2"
    assert "refresh_token" not in sess_items[0]

    sess_zip_resp = client.get("/api/session/export/zip?only_with_cookies=true")
    assert sess_zip_resp.status_code == 200
    with zipfile.ZipFile(io.BytesIO(sess_zip_resp.content)) as zf:
        assert zf.namelist() == ["sess_user@example.com.session.json"]

    # 5. 单账号预览接口返回对应格式
    prev_cpa = client.get("/api/cpa/preview/cpa_user@example.com").json()
    assert prev_cpa["format"] == "cpa_json"
    assert prev_cpa["payload"]["type"] == "codex"

    prev_sess = client.get("/api/session/preview/sess_user@example.com").json()
    assert prev_sess["format"] == "chatgpt_session"
    assert prev_sess["payload"]["type"] == "chatgpt_session"

    # 6. 页面渲染正常且包含两大模块标签
    html_resp = client.get("/")
    assert html_resp.status_code == 200
    assert "CPA JSON" in html_resp.text
    assert "ChatGPT Session" in html_resp.text


def test_session_task_cancel_interrupts_blocking_otp_and_closes_browser(
    isolated_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    import threading
    from tool_session import browser_ops, tasks

    client = TestClient(main.app)
    storage.upsert_account({"email": "cancel_me@example.com", "password": "pw"})

    started = threading.Event()
    browser_closed = threading.Event()

    def _fake_relogin(
        email: str,
        password: str,
        *,
        totp_secret: str = "",
        proxy: str | None = None,
        log=lambda _m: None,
        cancel_check=None,
        register_closer=None,
    ):
        if register_closer is not None:
            register_closer(browser_closed.set)

        # 模拟一个长达 30 秒阻塞的 OTP 等待回调
        def _slow_otp() -> str:
            time.sleep(30)
            return "123456"

        wrapped = browser_ops.wrap_cancellable_otp(_slow_otp, cancel_check)
        started.set()
        assert wrapped is not None
        wrapped()
        return {"access_token": "never"}

    monkeypatch.setattr(browser_ops, "BROWSER_BACKEND", "protocol")
    monkeypatch.setattr(browser_ops, "run_browser_relogin", _fake_relogin)

    resp = client.post(
        "/api/session/run",
        json={"action": "relogin", "emails": ["cancel_me@example.com"], "concurrency": 1},
    )
    assert resp.status_code == 200
    task_id = resp.json()["task_id"]

    assert started.wait(timeout=3.0), "worker did not start"

    t0 = time.monotonic()
    cancel_resp = client.post(f"/api/session/task/{task_id}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["ok"] is True

    assert browser_closed.wait(timeout=2.0), "browser closer was not invoked on cancel"

    deadline = time.monotonic() + 3.0
    final_state = ""
    while time.monotonic() < deadline:
        detail = client.get(f"/api/session/task/{task_id}").json()
        final_state = detail["status"]
        if final_state == "cancelled":
            break
        time.sleep(0.1)

    elapsed = time.monotonic() - t0
    assert final_state == "cancelled"
    assert elapsed < 3.0
    # 取消任务不应把账号误标为 failed
    row = storage.get_account("cancel_me@example.com", pool=storage.POOL_SESSION)
    assert row is not None
    assert row["status"] == "pending"


def test_parse_multi_account_export_json_bom_ndjson_and_newer_token(isolated_db: Path):
    client = TestClient(main.app)
    old_at = _fake_jwt("acct_m1", exp_offset=60)
    new_at = _fake_jwt("acct_m1", exp_offset=86400 * 5)

    # 1. 带 UTF-8 BOM 的多账号 accounts-export JSON 数组
    payload = [
        {
            "access_token": old_at,
            "management_id": "acct_1",
            "type": "free",
            "source_type": "web",
            "status": "正常",
            "email": "m1@example.com",
            "account_id": "acct_m1",
        },
        {
            "access_token": _fake_jwt("acct_m2", exp_offset=86400),
            "management_id": "acct_2",
            "type": "free",
            "source_type": "web",
            "status": "正常",
            "email": "m2@example.com",
            "account_id": "acct_m2",
        },
    ]
    bom_bytes = b"\xef\xbb\xbf" + json.dumps(payload, ensure_ascii=False).encode("utf-8")
    resp = client.post(
        "/api/session/import-file",
        files={"file": ("accounts-export.json", bom_bytes, "application/json")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["imported"] == 2
    assert body["emails"] == ["m1@example.com", "m2@example.com"]

    # 2. 再次导入含更新 exp 的 token 时应覆盖旧的快过期 token
    ndjson = (
        json.dumps({"email": "m1@example.com", "access_token": new_at})
        + "\n"
        + json.dumps({"email": "m3@example.com", "access_token": _fake_jwt("acct_m3")})
    )
    resp2 = client.post("/api/session/import", json={"text": ndjson})
    assert resp2.status_code == 200
    assert resp2.json()["imported"] == 2

    row_m1 = storage.get_account("m1@example.com", pool=storage.POOL_SESSION)
    assert row_m1 is not None
    assert row_m1["access_token"] == new_at


def test_lazy_fetch_pool_starts_on_demand_and_default_concurrency_is_2(
    isolated_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from tool_session import browser_ops

    created_calls: list[str] = []
    closed_calls: list[str] = []

    class _FakePool:
        def browser_fetch(self, url, **_kw):
            return {"status": 200, "text": "{}"}

        def close(self):
            closed_calls.append("closed")

    monkeypatch.setattr(browser_ops, "BROWSER_BACKEND", "browser")
    monkeypatch.setattr(browser_ops, "_CHROME_LAUNCH_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(browser_ops, "create_fetch_pool", lambda _p: (created_calls.append("new") or _FakePool()))

    # 1. 所有账号仅有 AT 且缺 Cookies（require_cookies=True）：不会走验活池，直接重登，不应启动 Chrome 验活池
    storage.upsert_account({"email": "lazy_relogin@example.com", "password": "pw", "access_token": _fake_jwt("acct_l1")})
    monkeypatch.setattr(
        browser_ops,
        "run_browser_relogin",
        lambda *_a, **_kw: {"access_token": _fake_jwt("acct_l1"), "cookies": "c=1", "session_token": "st1"},
    )

    client = TestClient(main.app)
    resp = client.post(
        "/api/session/run",
        json={"action": "acquire", "emails": ["lazy_relogin@example.com"], "require_cookies": True},
    )
    assert resp.status_code == 200
    task_id = resp.json()["task_id"]

    deadline = time.monotonic() + 3.0
    detail = {}
    while time.monotonic() < deadline:
        detail = client.get(f"/api/session/task/{task_id}").json()
        if detail["status"] != "running":
            break
        time.sleep(0.05)

    assert detail["status"] == "succeeded"
    assert detail["concurrency"] == 2
    assert created_calls == [], "LazyFetchPool should not spawn Chrome when browser_fetch is unused"

    # 2. 当显式调用 browser_fetch 时才按需创建并在 close() 时关闭
    lazy = browser_ops.LazyFetchPool(None)
    assert lazy.started is False
    res = lazy.browser_fetch("https://api.openai.com/v1/me")
    assert res["status"] == 200
    assert lazy.started is True
    assert len(created_calls) == 1
    lazy.close()
    assert closed_calls == ["closed"]


def test_browser_drission_chunked_session_cookie_and_logged_out_homepage():
    from types import SimpleNamespace
    from platforms.chatgpt import browser_drission as bd

    fake_home = SimpleNamespace(url="https://chatgpt.com/")
    # 未登录首页无 session-token cookie：不应误判为 complete
    assert bd._derive_stage(fake_home, {"oai-did": "123"}) == "entry"

    # 带 NextAuth 分片 cookie（.0 + .1）：应识别为 complete 并正确拼接
    chunked = {
        "__Secure-next-auth.session-token.1": "PART2",
        "__Secure-next-auth.session-token.0": "PART1_",
    }
    assert bd._extract_session_token_from_cookies(chunked) == "PART1_PART2"
    assert bd._derive_stage(fake_home, chunked) == "complete"


def test_drission_concurrent_options_use_unique_ports_and_profiles():
    import shutil
    from platforms.chatgpt.browser_drission import DrissionBrowserRegister

    workers = [DrissionBrowserRegister(headless=True) for _ in range(5)]
    options = [w._build_options() for w in workers]
    try:
        addresses = [opt.address for opt in options]
        profiles = [opt.user_data_path for opt in options]
        assert len(set(addresses)) == 5, f"expected 5 distinct ports, got {addresses}"
        assert all(not addr.endswith(":9222") for addr in addresses)
        assert len(set(profiles)) == 5
    finally:
        for w in workers:
            if getattr(w, "_user_data_dir", ""):
                shutil.rmtree(w._user_data_dir, ignore_errors=True)


def test_export_access_tokens_as_txt_one_per_line(isolated_db: Path):
    client = TestClient(main.app)
    at1 = _fake_jwt("acct_t1")
    at2 = _fake_jwt("acct_t2")
    at3 = _fake_jwt("acct_t3")

    storage.upsert_account({"email": "a1@example.com"}, pool=storage.POOL_CPA)
    storage.upsert_account({"email": "a2@example.com"}, pool=storage.POOL_CPA)
    storage.upsert_account({"email": "a1@example.com"}, pool=storage.POOL_SESSION)
    storage.upsert_account({"email": "a3@example.com"}, pool=storage.POOL_SESSION)

    storage.update_cpa_fields("a1@example.com", status="ok", message="ok", access_token=at1, refresh_token="rt1")
    storage.update_cpa_fields("a2@example.com", status="refreshed", message="ok", access_token=at2)
    storage.update_session_fields("a1@example.com", status="relogged", message="ok", access_token=at1, cookies="c=1")
    storage.update_session_fields("a3@example.com", status="relogged", message="ok", access_token=at3, cookies="c=3")

    # 校验两个号池各自删除接口互不影响
    del_cpa = client.post("/api/cpa/accounts/delete", json={"emails": ["a1@example.com"]})
    assert del_cpa.status_code == 200
    assert del_cpa.json()["deleted"] == 1
    assert client.get("/api/session/accounts").json()["summary"]["total"] == 2
    # 恢复 a1 进 CPA 池继续验证导出
    storage.upsert_account({"email": "a1@example.com"}, pool=storage.POOL_CPA)
    storage.update_cpa_fields("a1@example.com", status="ok", message="ok", access_token=at1, refresh_token="rt1")

    cpa_txt = client.get("/api/cpa/export/txt")
    assert cpa_txt.status_code == 200
    assert cpa_txt.headers["x-export-count"] == "2"
    assert set(cpa_txt.text.splitlines()) == {at1, at2}

    cpa_txt_rt = client.get("/api/cpa/export/txt?only_with_rt=true")
    assert cpa_txt_rt.status_code == 200
    assert cpa_txt_rt.text.splitlines() == [at1]

    sess_txt = client.get("/api/session/export/txt?only_with_cookies=true")
    assert sess_txt.status_code == 200
    assert sess_txt.headers["x-export-count"] == "2"
    assert sess_txt.text.splitlines() == [at1, at3]

    sess_txt_sel = client.get("/api/session/export/txt?emails=a3@example.com")
    assert sess_txt_sel.status_code == 200
    assert sess_txt_sel.text.splitlines() == [at3]


def test_mint_codex_tokens_in_page_captures_redirect_via_cdp(monkeypatch: pytest.MonkeyPatch):
    from platforms.chatgpt import browser_drission as bd

    callbacks: dict[str, Any] = {}

    class _FakeDriver:
        def set_callback(self, event, cb, immediate=False):
            if cb is None:
                callbacks.pop(event, None)
            else:
                callbacks[event] = cb

    class _FakePage:
        def __init__(self):
            self.driver = _FakeDriver()
            self.url = "https://chatgpt.com/"

        def run_cdp(self, cmd, **_kw):
            return {}

        def get(self, url, timeout=25):
            if "/oauth/authorize" in url:
                # 模拟 Chrome 收到 302 Location: http://localhost:1455/auth/callback?code=ac_demo_123
                cb = callbacks.get("Network.requestWillBeSent")
                if cb:
                    cb(
                        request={"url": "http://localhost:1455/auth/callback?code=ac_demo_123&state=ok"},
                        redirectResponse={"headers": {"Location": "http://localhost:1455/auth/callback?code=ac_demo_123&state=ok"}},
                    )
                self.url = "http://localhost:1455/auth/callback?code=ac_demo_123&state=ok"
                raise RuntimeError("ERR_CONNECTION_REFUSED")
            self.url = url

        def run_js(self, script, args, timeout=30):
            if args.get("url", "").endswith("/oauth/token"):
                assert "code=ac_demo_123" in str(args.get("body") or "")
                return {
                    "ok": True,
                    "status": 200,
                    "text": json.dumps(
                        {
                            "access_token": "codex_at_999",
                            "refresh_token": "rt_codex_999",
                            "id_token": "id_codex_999",
                        }
                    ),
                }
            return {"ok": False, "status": 0, "text": ""}

    page = _FakePage()
    tokens = bd._mint_codex_tokens_in_page(page, lambda _m: None)
    assert tokens == {
        "access_token": "codex_at_999",
        "refresh_token": "rt_codex_999",
        "id_token": "id_codex_999",
    }
    assert "Network.requestWillBeSent" not in callbacks


def test_task_history_persists_across_in_memory_restart(isolated_db: Path):
    from tool_session import tasks

    storage.save_task_snapshot(
        {
            "task_id": "cpa_persisted_1",
            "mode": "cpa",
            "action": "full",
            "status": "succeeded",
            "total": 3,
            "done": 3,
            "ok": 2,
            "failed": 1,
            "concurrency": 2,
            "created_at": "2026-12-14T02:00:00+00:00",
            "finished_at": "2026-12-14T02:01:00+00:00",
            "error": "",
            "events": [{"at": "2026-12-14T02:01:00+00:00", "message": "done"}],
            "results": [{"email": "a@b.com", "status": "ok", "message": "ok"}],
        }
    )
    client = TestClient(main.app)
    listed = client.get("/api/cpa/tasks").json()["tasks"]
    assert any(t["task_id"] == "cpa_persisted_1" for t in listed)

    detail = client.get("/api/cpa/task/cpa_persisted_1").json()
    assert detail["status"] == "succeeded"
    assert detail["ok"] == 2
    assert len(detail["events"]) == 1


def test_codex_direct_oauth_mode_returns_refresh_token(monkeypatch: pytest.MonkeyPatch):
    from platforms.chatgpt import browser_drission as bd

    callbacks: dict[str, Any] = {}
    codex_at = _fake_jwt("acct_codex_direct")
    codex_id = _fake_jwt("acct_codex_direct")

    class _FakeDriver:
        def set_callback(self, event, cb, immediate=False):
            if cb is None:
                callbacks.pop(event, None)
            else:
                callbacks[event] = cb

    class _FakePage:
        def __init__(self):
            self.driver = _FakeDriver()
            self.url = ""
            self.title = "OpenAI"

        def run_cdp(self, cmd, **_kw):
            return {}

        def get(self, url, timeout=60):
            self.url = url
            if "client_id=app_EMoamEEZ73f0CkXaXp7hrann" in url:
                # 模拟 Codex OAuth 授权完成后 302 跳到 localhost:1455/auth/callback?code=...
                cb = callbacks.get("Network.requestWillBeSent")
                if cb:
                    cb(
                        request={"url": "http://localhost:1455/auth/callback?code=ac_direct_777&state=ok"},
                        redirectResponse={"headers": {"Location": "http://localhost:1455/auth/callback?code=ac_direct_777&state=ok"}},
                    )

        def ele(self, *_a, **_kw):
            return None

        def cookies(self, **_kw):
            return []

        def run_js(self, script, args=None, timeout=30):
            if isinstance(args, dict) and str(args.get("url") or "").endswith("/oauth/token"):
                assert "code=ac_direct_777" in str(args.get("body") or "")
                return {
                    "ok": True,
                    "status": 200,
                    "text": json.dumps(
                        {
                            "access_token": codex_at,
                            "refresh_token": "rt_direct_777",
                            "id_token": codex_id,
                        }
                    ),
                }
            return {"ok": False, "status": 0, "text": ""}

    monkeypatch.setattr(bd, "_wait_cloudflare_pass", lambda *_a, **_kw: True)
    monkeypatch.setattr(bd, "_dp_fill_email", lambda *_a, **_kw: None)
    monkeypatch.setattr(bd.time, "sleep", lambda _s: None)

    page = _FakePage()
    result = bd._browser_registration_flow(
        page,
        "codex@example.com",
        "pw",
        lambda: "",
        lambda _m: None,
        require_password=False,
        oauth_mode="codex",
    )
    assert result["refresh_token"] == "rt_direct_777"
    assert result["codex_access_token"] == codex_at
    assert result["id_token"] == codex_id
    assert result["account_id"] == "acct_codex_direct"
    assert "Network.requestWillBeSent" not in callbacks


def test_add_phone_marks_account_as_unregistered_codex(
    isolated_db: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    from types import SimpleNamespace
    from platforms.chatgpt import browser_drission as bd
    from tool_session import browser_ops

    # 1. _derive_stage 立刻识别 add-phone，不再误判成 otp
    fake_add_phone = SimpleNamespace(url="https://auth.openai.com/add-phone")
    assert bd._derive_stage(fake_add_phone, {}) == "add_phone"

    # 2. CPA 服务将 add-phone 错误标记为 unregistered_codex（未注册 Codex）
    storage.upsert_account({"email": "phone_req@example.com", "password": "pw"}, pool=storage.POOL_CPA)

    def _raise_add_phone(*_a, **_kw):
        raise RuntimeError("codex_unregistered: 跳转 add-phone（未注册 Codex）: https://auth.openai.com/add-phone")

    monkeypatch.setattr(browser_ops, "run_browser_relogin", _raise_add_phone)
    outcome = cpa_service.process_cpa_account({"email": "phone_req@example.com"}, action="mint_rt")
    assert outcome["status"] == "unregistered_codex"
    assert "未注册 Codex" in outcome["message"]

    listed = cpa_service.list_cpa_accounts()
    assert listed["summary"]["unregistered_codex"] == 1
    assert listed["accounts"][0]["status"] == "unregistered_codex"


def test_storage_handles_over_1000_selected_emails_and_wal(isolated_db: Path):
    rows = [{"email": f"u{i}@example.com", "password": "pw"} for i in range(1050)]
    storage.ingest_accounts(rows, pool=storage.POOL_CPA)
    emails = [r["email"] for r in rows]
    found = storage.list_accounts(emails, pool=storage.POOL_CPA)
    assert len(found) == 1050
    deleted = storage.delete_accounts(emails, pool=storage.POOL_CPA)
    assert deleted == 1050


def test_relogin_password_page_prefers_otp_login_and_chinese_ban_classification(
    monkeypatch: pytest.MonkeyPatch,
):
    from platforms.chatgpt import browser_drission as bd

    stages = iter(["password", "add_phone"])
    clicked_selectors: list[list[str]] = []
    filled: list[str] = []

    class _FakePage:
        url = "https://auth.openai.com/log-in/password"
        title = "Log in"

        def get(self, *_a, **_kw):
            pass

        def cookies(self, **_kw):
            return []

    monkeypatch.setattr(bd, "_wait_cloudflare_pass", lambda *_a, **_kw: True)
    monkeypatch.setattr(bd, "_dp_fill_email", lambda *_a, **_kw: "input[type=email]")
    monkeypatch.setattr(bd, "_dp_cookies", lambda *_a, **_kw: {})
    monkeypatch.setattr(bd, "_derive_stage", lambda *_a, **_kw: next(stages))
    monkeypatch.setattr(bd, "_dp_fill", lambda _p, _s, val: filled.append(val))
    monkeypatch.setattr(bd.time, "sleep", lambda _s: None)

    def _fake_click_first(_page, selectors, timeout=5):
        clicked_selectors.append(list(selectors))
        if selectors is bd._OTP_LOGIN_FALLBACK_SELECTORS:
            return selectors[0]
        return selectors[0]

    monkeypatch.setattr(bd, "_dp_click_first", _fake_click_first)

    with pytest.raises(RuntimeError, match="codex_unregistered"):
        bd._browser_registration_flow(
            _FakePage(),
            "otp_only@example.com",
            "stale_password",
            lambda: "123456",
            lambda _m, **_kw: None,
            require_password=False,
            oauth_mode="web",
        )

    # 密码页应直接点一次性验证码登录，未把 stale_password 填进密码框
    assert "stale_password" not in filled
    assert any(s == list(bd._OTP_LOGIN_FALLBACK_SELECTORS) for s in clicked_selectors)

    # 中文停用提示应归类为 banned
    st, _msg = cpa_service._classify_cpa_error("注册流程报错: 身份验证错误 你没有账户，因为该账户已被删除或停用。")
    assert st == "banned"


def test_cpa_and_chatgpt_txt_export_strictly_separated_by_token_kind(isolated_db: Path):
    client = TestClient(main.app)
    codex_at = _fake_jwt("acct_codex_1", client_id=storage.CODEX_CLIENT_ID)
    web_at_in_cpa = _fake_jwt("acct_web_in_cpa", client_id=storage.CHATGPT_WEB_CLIENT_ID)
    web_at_in_sess = _fake_jwt("acct_web_in_sess", client_id=storage.CHATGPT_WEB_CLIENT_ID)
    codex_at_in_sess = _fake_jwt("acct_codex_in_sess", client_id=storage.CODEX_CLIENT_ID)

    # CPA 号池里混入 1 个真 Codex AT、1 个 ChatGPT Web AT、1 个损坏的空字节 token
    storage.upsert_account({"email": "codex_ok@example.com"}, pool=storage.POOL_CPA)
    storage.upsert_account({"email": "legacy_web@example.com"}, pool=storage.POOL_CPA)
    storage.upsert_account({"email": "corrupt@example.com"}, pool=storage.POOL_CPA)
    storage.update_cpa_fields("codex_ok@example.com", status="relogged", message="ok", access_token=codex_at, refresh_token="rt_c1")
    storage.update_cpa_fields("legacy_web@example.com", status="relogged", message="web only", access_token=web_at_in_cpa)
    storage.update_cpa_fields("corrupt@example.com", status="ok", message="bad", access_token="\x00\x00bad")

    # Session 号池里混入 1 个真 ChatGPT Web AT 和 1 个 CPA Codex AT
    storage.upsert_account({"email": "sess_web@example.com"}, pool=storage.POOL_SESSION)
    storage.upsert_account({"email": "sess_codex@example.com"}, pool=storage.POOL_SESSION)
    storage.update_session_fields("sess_web@example.com", status="relogged", message="ok", access_token=web_at_in_sess, cookies="c=1")
    storage.update_session_fields("sess_codex@example.com", status="relogged", message="ok", access_token=codex_at_in_sess, cookies="c=2")

    # CPA TXT 导出只包含 Codex AT，自动排除 ChatGPT Web AT 与损坏 token，且文件名与响应头独立
    cpa_resp = client.get("/api/cpa/export/txt")
    assert cpa_resp.status_code == 200
    assert cpa_resp.headers["x-export-count"] == "1"
    assert cpa_resp.headers["x-token-type"] == "cpa_codex"
    assert "cpa_codex_access_tokens.txt" in cpa_resp.headers["content-disposition"]
    assert cpa_resp.text.splitlines() == [codex_at]

    cpa_post_resp = client.post("/api/cpa/export/txt", json={"emails": ["codex_ok@example.com", "legacy_web@example.com"]})
    assert cpa_post_resp.status_code == 200
    assert cpa_post_resp.text.splitlines() == [codex_at]

    # CPA 号池里未注册 Codex 的网页 Web AT 可通过 /api/cpa/export/web-txt 单独导出，不混入 Codex AT
    unreg_web_at = _fake_jwt("acct_unreg_web", client_id=storage.CHATGPT_WEB_CLIENT_ID)
    storage.upsert_account({"email": "unreg_web@example.com"}, pool=storage.POOL_CPA)
    storage.update_cpa_fields("unreg_web@example.com", status="unregistered_codex", message="未注册 Codex", access_token=unreg_web_at)

    web_txt_resp = client.post("/api/cpa/export/web-txt", json={"emails": ["codex_ok@example.com", "unreg_web@example.com"]})
    assert web_txt_resp.status_code == 200
    assert web_txt_resp.headers["x-export-count"] == "1"
    assert web_txt_resp.headers["x-token-type"] == "chatgpt_web"
    assert "chatgpt_web_access_tokens.txt" in web_txt_resp.headers["content-disposition"]
    assert web_txt_resp.text.splitlines() == [unreg_web_at]

    # ChatGPT Session TXT 导出只包含 ChatGPT Web AT，自动排除 Codex AT，且文件名与响应头独立
    sess_resp = client.get("/api/session/export/txt")
    assert sess_resp.status_code == 200
    assert sess_resp.headers["x-export-count"] == "1"
    assert sess_resp.headers["x-token-type"] == "chatgpt_web"
    assert "chatgpt_session_access_tokens.txt" in sess_resp.headers["content-disposition"]
    assert sess_resp.text.splitlines() == [web_at_in_sess]

    sess_post_resp = client.post("/api/session/export/txt", json={"emails": ["sess_web@example.com", "sess_codex@example.com"]})
    assert sess_post_resp.status_code == 200
    assert sess_post_resp.text.splitlines() == [web_at_in_sess]

    # 视图准确区分 token_kind 与 cpa_ready
    cpa_list = client.get("/api/cpa/accounts").json()
    assert cpa_list["summary"]["ready"] == 1
    assert cpa_list["summary"]["missing_rt"] == 1
    assert cpa_list["summary"]["web_at_only"] == 2
    by_email = {a["email"]: a for a in cpa_list["accounts"]}
    assert by_email["codex_ok@example.com"]["token_kind"] == "codex"
    assert by_email["codex_ok@example.com"]["cpa_ready"] is True
    assert by_email["legacy_web@example.com"]["token_kind"] == "chatgpt_web"
    assert by_email["legacy_web@example.com"]["cpa_ready"] is False
    assert by_email["corrupt@example.com"]["has_at"] is False
