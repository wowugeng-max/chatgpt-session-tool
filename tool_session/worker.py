"""session-tool 兼容门面层（保持旧导入路径可用）。

实际逻辑已拆分为：
- tool_session.storage         SQLite 存储与迁移（CPA / Session 独立状态列）
- tool_session.parsers         CSV / CPA JSON / Session JSON / ZIP 解析
- tool_session.browser_ops     Chrome / OTP / RT 换票底层操作
- tool_session.cpa_service     CPA JSON 专属服务
- tool_session.session_service ChatGPT Session 专属服务
- tool_session.tasks           分模式批任务管理
"""
from __future__ import annotations

from typing import Any

from tool_session import cloudmail_groups, cpa_service, parsers, session_service, storage, tasks

TOOL_DB = storage.TOOL_DB
EXPIRING_SKEW_SECONDS = cpa_service.EXPIRING_SKEW_SECONDS

list_accounts = storage.list_accounts
get_account = storage.get_account
delete_accounts = storage.delete_accounts

parse_csv = parsers.parse_csv
parse_accounts_json = parsers.parse_accounts_json
parse_input = parsers.parse_input
parse_uploaded_bytes = parsers.parse_uploaded_bytes

cpa_json_for = cpa_service.cpa_json_for
session_json_for = session_service.session_json_for


def ingest(rows: list[dict[str, Any]], *, target_mode: str = "session") -> None:
    pool = storage.POOL_CPA if target_mode == "cpa" else storage.POOL_SESSION
    storage.ingest_accounts(rows, pool=pool)


def new_mailbox_rows(count: int, *, group_name: str = "") -> list[dict[str, str]]:
    """通过 Cloud Mail 组批量 addUser 建新邮箱。"""
    return cloudmail_groups.create_mailboxes(count, group_name=group_name)


class SessionToolTask:
    """向后兼容旧版 SessionToolTask 接口（默认按 ChatGPT Session 批跑）。"""

    @classmethod
    def get(cls, task_id: str) -> tasks.BatchTask | None:
        return tasks.BatchTask.get(task_id)

    @classmethod
    def start(
        cls,
        rows: list[dict[str, Any]],
        *,
        concurrency: int = 2,
        proxy: str | None = None,
        mode: str = "session",
        action: str | None = None,
    ) -> tasks.BatchTask:
        if mode == "cpa":
            return tasks.BatchTask.start_cpa(
                rows,
                action=action or "full",
                concurrency=concurrency,
                proxy=proxy,
            )
        return tasks.BatchTask.start_session(
            rows,
            action=action or "acquire",
            concurrency=concurrency,
            proxy=proxy,
            require_cookies=False,
        )
