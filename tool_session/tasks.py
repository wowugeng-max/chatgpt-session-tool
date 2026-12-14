"""session-tool 批任务管理器：区分 CPA 与 ChatGPT Session 两类独立任务，支持并发、即时取消与进度轮询。"""
from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from tool_session import browser_ops, cpa_service, session_service, storage


class BatchTask:
    """一次 CPA 或 ChatGPT Session 批处理任务。"""

    _tasks: dict[str, "BatchTask"] = {}
    _order: list[str] = []
    _lock = threading.Lock()

    def __init__(
        self,
        task_id: str,
        *,
        mode: str,
        action: str,
        total: int,
        concurrency: int,
    ) -> None:
        self.task_id = task_id
        self.mode = mode  # "cpa" | "session"
        self.action = action
        self.total = total
        self.concurrency = concurrency
        self.done = 0
        self.status = "running"
        self.created_at = storage.now_iso()
        self.finished_at = ""
        self.events: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = []
        self.error = ""
        self._cancel_event = threading.Event()
        self._state_lock = threading.Lock()
        self._closers: dict[int, Callable[[], None]] = {}
        self._closer_seq = 0
        self._active_emails: list[str] = []

    @classmethod
    def get(cls, task_id: str) -> "BatchTask | None":
        with cls._lock:
            return cls._tasks.get(task_id)

    @classmethod
    def get_dict(cls, task_id: str) -> dict[str, Any] | None:
        live = cls.get(task_id)
        if live is not None:
            return live.to_dict()
        saved = storage.get_task_snapshot(task_id)
        if saved is not None and saved.get("status") in {"running", "cancelling"}:
            saved["status"] = "interrupted"
            saved["error"] = saved.get("error") or "服务重启导致任务中断"
        return saved

    @classmethod
    def list_tasks(cls, *, mode: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
        with cls._lock:
            ids = list(reversed(cls._order))
            live_tasks = [cls._tasks[tid] for tid in ids if tid in cls._tasks]
        if mode:
            live_tasks = [t for t in live_tasks if t.mode == mode]
        merged: list[dict[str, Any]] = []
        seen: set[str] = set()
        for t in live_tasks:
            seen.add(t.task_id)
            merged.append(t.summary_dict())
        for saved in storage.list_task_snapshots(mode=mode, limit=limit):
            tid = str(saved.get("task_id") or "")
            if not tid or tid in seen:
                continue
            if saved.get("status") in {"running", "cancelling"}:
                saved["status"] = "interrupted"
                saved["error"] = saved.get("error") or "服务重启导致任务中断"
            seen.add(tid)
            merged.append(saved)
        merged.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
        return merged[:limit]

    def _persist(self) -> None:
        try:
            storage.save_task_snapshot(self.to_dict())
        except Exception:
            pass

    def register_closer(self, fn: Callable[[], None]) -> Callable[[], None]:
        """注册可中断资源关闭回调（如活跃 Chrome 实例、验活池）；若已取消则立刻关闭。"""
        run_now = False
        with self._state_lock:
            if self._cancel_event.is_set():
                run_now = True
                token = -1
            else:
                self._closer_seq += 1
                token = self._closer_seq
                self._closers[token] = fn
        if run_now:
            try:
                fn()
            except Exception:
                pass
            return lambda: None

        def _unregister() -> None:
            with self._state_lock:
                self._closers.pop(token, None)

        return _unregister

    def cancel(self) -> None:
        self._cancel_event.set()
        with self._state_lock:
            closers = list(self._closers.values())
            self._closers.clear()
            if self.status == "running":
                self.status = "cancelling"
                self.events.append({"at": storage.now_iso(), "message": "已收到取消请求，正在中止等待并关闭浏览器..."})

        # 异步立即关闭所有活跃浏览器/连接池，避免取消接口本身阻塞
        if closers:
            def _close_all() -> None:
                for fn in closers:
                    try:
                        fn()
                    except Exception:
                        pass

            threading.Thread(target=_close_all, daemon=True).start()

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def _log(self, message: str) -> None:
        with self._state_lock:
            self.events.append({"at": storage.now_iso(), "message": str(message)[:240]})
            if len(self.events) > 300:
                self.events = self.events[-200:]

    def summary_dict(self) -> dict[str, Any]:
        with self._state_lock:
            ok_count = sum(1 for r in self.results if r.get("status") in storage.OK_STATUSES)
            fail_count = sum(1 for r in self.results if r.get("status") in {"failed", "banned", "unregistered_codex"})
            return {
                "task_id": self.task_id,
                "mode": self.mode,
                "action": self.action,
                "status": self.status,
                "total": self.total,
                "done": self.done,
                "ok": ok_count,
                "failed": fail_count,
                "concurrency": self.concurrency,
                "active_emails": list(self._active_emails),
                "created_at": self.created_at,
                "finished_at": self.finished_at,
                "error": self.error,
            }

    def to_dict(self) -> dict[str, Any]:
        with self._state_lock:
            ok_count = sum(1 for r in self.results if r.get("status") in storage.OK_STATUSES)
            fail_count = sum(1 for r in self.results if r.get("status") in {"failed", "banned", "unregistered_codex"})
            return {
                "task_id": self.task_id,
                "mode": self.mode,
                "action": self.action,
                "status": self.status,
                "total": self.total,
                "done": self.done,
                "ok": ok_count,
                "failed": fail_count,
                "concurrency": self.concurrency,
                "active_emails": list(self._active_emails),
                "created_at": self.created_at,
                "finished_at": self.finished_at,
                "error": self.error,
                "events": list(self.events[-100:]),
                "results": list(self.results),
            }

    def _run(
        self,
        rows: list[dict[str, Any]],
        *,
        proxy: str | None,
        runner: Callable[[dict[str, Any], Callable[[str], None], Any], dict[str, Any]],
        needs_fetch_pool: bool,
    ) -> None:
        fetch_pool = None
        if needs_fetch_pool and browser_ops.BROWSER_BACKEND == "browser" and not self.is_cancelled():
            # 按需启动：仅当账号实际需要通过 Chrome 网络栈验活/RT换票时才拉起验活池
            fetch_pool = browser_ops.LazyFetchPool(
                proxy,
                log=self._log,
                cancel_check=self.is_cancelled,
                register_closer=self.register_closer,
            )

        def _work(row: dict[str, Any]) -> None:
            email = str(row.get("email") or "").strip()
            if self.is_cancelled():
                with self._state_lock:
                    self.results.append({"email": email, "status": "cancelled", "message": "任务已取消"})
                    self.done += 1
                return

            def _account_log(message: str, **_kwargs: Any) -> None:
                text = str(message)
                if email and not text.startswith(email) and not text.startswith(f"[{email}]"):
                    self._log(f"[{email}] {text}")
                else:
                    self._log(text)

            with self._state_lock:
                if email and email not in self._active_emails:
                    self._active_emails.append(email)
            try:
                outcome = runner(row, _account_log, fetch_pool)
            except browser_ops.TaskCancelledError:
                outcome = {"status": "cancelled", "message": "任务已取消"}
            except Exception as exc:  # noqa: BLE001
                if self.is_cancelled():
                    outcome = {"status": "cancelled", "message": "任务已取消"}
                else:
                    msg = f"{type(exc).__name__}: {exc}"[:200]
                    outcome = {"status": "failed", "message": msg}
                    if self.mode == "cpa":
                        storage.update_cpa_fields(email, status="failed", message=msg)
                    else:
                        storage.update_session_fields(email, status="failed", message=msg)
            finally:
                with self._state_lock:
                    if email in self._active_emails:
                        self._active_emails.remove(email)
            with self._state_lock:
                self.results.append({"email": email, **outcome})
                self.done += 1
            self._log(f"{email}: {outcome.get('status')} — {outcome.get('message')}")
            self._persist()

        workers = max(1, min(self.concurrency, len(rows) or 1))
        try:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(_work, rows))
        finally:
            if fetch_pool is not None:
                try:
                    fetch_pool.close()
                except Exception:
                    pass
            with self._state_lock:
                self.finished_at = storage.now_iso()
                if self.is_cancelled():
                    self.status = "cancelled"
                    self.events.append({"at": self.finished_at, "message": "任务已取消。"})
                else:
                    self.status = "succeeded" if self.results else "failed"
            self._persist()

    @classmethod
    def start_cpa(
        cls,
        rows: list[dict[str, Any]],
        *,
        action: str = "full",
        concurrency: int = 2,
        proxy: str | None = None,
        allow_relogin: bool = True,
    ) -> "BatchTask":
        task_id = f"cpa_{int(time.time() * 1000)}_{uuid.uuid4().hex[:6]}"
        task = cls(
            task_id,
            mode="cpa",
            action=action,
            total=len(rows),
            concurrency=max(1, int(concurrency or 1)),
        )
        with cls._lock:
            cls._tasks[task_id] = task
            cls._order.append(task_id)
        task._persist()

        def _runner(row: dict[str, Any], log_fn: Callable[[str], None], pool: Any) -> dict[str, Any]:
            return cpa_service.process_cpa_account(
                row,
                action=action,
                proxy=proxy,
                log=log_fn,
                fetch_pool=pool,
                allow_relogin=allow_relogin,
                cancel_check=task.is_cancelled,
                register_closer=task.register_closer,
            )

        needs_pool = action in {"verify_refresh", "full"}
        thread = threading.Thread(
            target=task._run,
            args=(rows,),
            kwargs={"proxy": proxy, "runner": _runner, "needs_fetch_pool": needs_pool},
            daemon=True,
        )
        thread.start()
        return task

    @classmethod
    def start_session(
        cls,
        rows: list[dict[str, Any]],
        *,
        action: str = "acquire",
        concurrency: int = 2,
        proxy: str | None = None,
        require_cookies: bool = True,
    ) -> "BatchTask":
        task_id = f"sess_{int(time.time() * 1000)}_{uuid.uuid4().hex[:6]}"
        task = cls(
            task_id,
            mode="session",
            action=action,
            total=len(rows),
            concurrency=max(1, int(concurrency or 1)),
        )
        with cls._lock:
            cls._tasks[task_id] = task
            cls._order.append(task_id)
        task._persist()

        def _runner(row: dict[str, Any], log_fn: Callable[[str], None], pool: Any) -> dict[str, Any]:
            return session_service.process_session_account(
                row,
                action=action,
                proxy=proxy,
                log=log_fn,
                fetch_pool=pool,
                require_cookies=require_cookies,
                cancel_check=task.is_cancelled,
                register_closer=task.register_closer,
            )

        needs_pool = action in {"acquire", "verify"}
        thread = threading.Thread(
            target=task._run,
            args=(rows,),
            kwargs={"proxy": proxy, "runner": _runner, "needs_fetch_pool": needs_pool},
            daemon=True,
        )
        thread.start()
        return task
