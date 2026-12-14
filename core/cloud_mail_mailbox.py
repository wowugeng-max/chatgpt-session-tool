"""Cloud Mail mailbox pool: CSV import plus admin-token OTP reads."""

from __future__ import annotations

import csv
import hashlib
import io
import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse

import requests

from core.base_mailbox import BaseMailbox, MailboxAccount, _extract_verification_link


DEFAULT_CODE_PATTERN = r"(?<!#)(?<!\d)(\d{6})(?!\d)"
_TOKEN_TTL_SECONDS = 600

_HEADER_ALIASES = {
    "email": {"email", "mail", "mailbox", "邮箱", "邮件"},
    "password": {"password", "pass", "passwd", "密码"},
    "app_password": {"app_password", "app password", "apppassword", "应用密码"},
    "profile_id": {"profile_id", "profile", "profileid", "配置", "配置id"},
    "name": {"name", "姓名"},
    "age": {"age", "年龄"},
    "birthday": {"birthday", "birth", "生日"},
}


def _truthy(value: object) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "y"}


def _normalize_header(value: object) -> str:
    return re.sub(r"\s+", "_", str(value or "").strip().lower().strip("\ufeff"))


def _mapped_headers(fieldnames: list[str] | None) -> dict[str, str]:
    mapped: dict[str, str] = {}
    for raw in fieldnames or []:
        normalized = _normalize_header(raw)
        for canonical, aliases in _HEADER_ALIASES.items():
            if normalized in aliases or normalized == canonical:
                mapped[canonical] = raw
                break
    return mapped


@dataclass(frozen=True)
class CloudMailMailboxEntry:
    email: str
    password: str = ""
    app_password: str = ""
    profile_id: str = ""
    name: str = ""
    age: str = ""
    birthday: str = ""

    @property
    def key(self) -> str:
        return self.email.strip().lower()

    @property
    def login_password(self) -> str:
        return str(self.password or self.app_password or "").strip()


def parse_cloud_mail_csv(text: str) -> list[CloudMailMailboxEntry]:
    """Parse cloudmailmanual export/history CSV into mailbox entries."""

    payload = str(text or "").lstrip("\ufeff")
    if not payload.strip():
        return []
    reader = csv.DictReader(io.StringIO(payload))
    mapped = _mapped_headers(list(reader.fieldnames or []))
    if "email" not in mapped:
        raise ValueError("Cloud Mail CSV 缺少 email 列，请上传 cloudmailmanual 导出的文件")

    entries: dict[str, CloudMailMailboxEntry] = {}
    for row in reader:
        if not isinstance(row, dict):
            continue
        email = str(row.get(mapped["email"]) or "").strip()
        password = str(row.get(mapped.get("password", ""), "") or "").strip()
        app_password = str(row.get(mapped.get("app_password", ""), "") or "").strip()
        if "@" not in email or not (password or app_password):
            continue
        entry = CloudMailMailboxEntry(
            email=email,
            password=password,
            app_password=app_password,
            profile_id=str(row.get(mapped.get("profile_id", ""), "") or "").strip(),
            name=str(row.get(mapped.get("name", ""), "") or "").strip(),
            age=str(row.get(mapped.get("age", ""), "") or "").strip(),
            birthday=str(row.get(mapped.get("birthday", ""), "") or "").strip(),
        )
        entries[entry.key] = entry
    return list(entries.values())


class CloudMailMailboxPool(BaseMailbox):
    """Read OTPs for imported Cloud Mail addresses using the admin genToken."""

    _lock = threading.Lock()
    _admin_token_lock = threading.Lock()
    _admin_tokens: dict[str, tuple[str, float]] = {}

    def __init__(
        self,
        *,
        api_base: str = "",
        admin_email: str = "",
        admin_password: str = "",
        allow_reuse: bool = False,
        poll_interval: float | str = 3,
        request_timeout: float | str = 20,
        insecure_tls: bool = False,
        proxy: str | None = None,
        repository=None,
        session: requests.Session | None = None,
    ):
        self.api_base = str(api_base or "").strip().rstrip("/")
        self.admin_email = str(admin_email or "").strip()
        self.admin_password = str(admin_password or "").strip()
        self.allow_reuse = bool(allow_reuse)
        self.poll_interval = max(0.0, float(3 if poll_interval in (None, "") else poll_interval))
        self.request_timeout = max(1.0, float(20 if request_timeout in (None, "") else request_timeout))
        self.verify_tls = not bool(insecure_tls)
        self.proxy = {"http": proxy, "https": proxy} if proxy else None
        self.repository = repository
        self.session = session or requests.Session()

    @classmethod
    def reset_admin_tokens(cls) -> None:
        cls._admin_tokens.clear()

    @classmethod
    def from_config(cls, config: dict) -> "CloudMailMailboxPool":
        from infrastructure.cloud_mail_mailbox_repository import CloudMailMailboxRepository

        return cls(
            api_base=config.get("cloud_mail_api_base", ""),
            admin_email=config.get("cloud_mail_admin_email", ""),
            admin_password=config.get("cloud_mail_admin_password", ""),
            allow_reuse=_truthy(config.get("cloud_mail_allow_reuse")),
            poll_interval=config.get("cloud_mail_poll_interval", 3),
            request_timeout=config.get("cloud_mail_request_timeout", 20),
            insecure_tls=_truthy(config.get("cloud_mail_insecure_tls")),
            proxy=config.get("proxy") or config.get("mailbox_proxy") or None,
            repository=CloudMailMailboxRepository(),
        )

    def _require_api_base(self) -> str:
        parsed = urlparse(self.api_base)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise RuntimeError("请填写有效的 Cloud Mail API 地址，例如 https://mail.example.com")
        return self.api_base

    def _require_admin(self) -> tuple[str, str]:
        email = str(self.admin_email or "").strip()
        password = str(self.admin_password or "").strip()
        if not email or not password:
            raise RuntimeError(
                "请填写 Cloud Mail 管理员邮箱和密码。"
                "公开接口 /api/public/genToken 只接受管理员账号，不能用 CSV 里的用户邮箱登录。"
            )
        return email, password

    def _repo(self):
        if self.repository is not None:
            return self.repository
        from infrastructure.cloud_mail_mailbox_repository import CloudMailMailboxRepository

        self.repository = CloudMailMailboxRepository()
        return self.repository

    def test_connection(self) -> str:
        self._admin_token()
        try:
            record = self._repo().peek(allow_reuse=True)
        except RuntimeError:
            return self.admin_email
        self._email_list({"email": record.email, "api_base": self.api_base})
        return self.admin_email

    def peek_email(self) -> str:
        return self._repo().peek(allow_reuse=self.allow_reuse).email

    def get_email(self) -> MailboxAccount:
        with self._lock:
            record = self._repo().reserve(allow_reuse=self.allow_reuse)
        credentials = {
            "email": record.email,
            "password": record.login_password,
            "app_password": record.app_password,
            "api_base": self._require_api_base(),
            "admin_email": self.admin_email,
            "profile_id": record.profile_id,
        }
        return MailboxAccount(
            email=record.email,
            account_id=record.key,
            extra={
                "provider_account": {
                    "provider_type": "mailbox",
                    "provider_name": "cloud_mail_pool",
                    "login_identifier": record.email,
                    "display_name": record.email,
                    "credentials": credentials,
                    "metadata": {"source": "cloudmailmanual_csv", "name": record.name},
                },
                "provider_resource": {
                    "provider_type": "mailbox",
                    "provider_name": "cloud_mail_pool",
                    "resource_type": "mailbox",
                    "resource_identifier": record.key,
                    "handle": record.email,
                    "display_name": record.email,
                    "metadata": {"email": record.email, "source": "cloudmailmanual_csv"},
                },
            },
        )

    def commit_email(self, account: MailboxAccount) -> bool:
        return bool(self._repo().commit(str(account.email or "")))

    def release_email(self, account: MailboxAccount) -> bool:
        return bool(self._repo().release(str(account.email or "")))

    def create_user_mailbox(self, email: str, password: str, *, role_name: str = "") -> dict:
        """POST /api/public/addUser 新建一个邮箱（新账号注册的邮箱来源）。

        与 grok-register 同款调用：``{"list": [{"email", "password"(, "roleName")}]}``，
        管理员 genToken 鉴权，401 时强刷 token 重试一次。
        """
        api_base = self._require_api_base()
        payload = {"list": [{"email": str(email), "password": str(password)}]}
        if role_name:
            payload["list"][0]["roleName"] = str(role_name)
        headers = {"Authorization": self._admin_token()}
        response = self._request_with_retry(api_base, "/api/public/addUser", payload, headers)
        if response.status_code == 401:
            headers = {"Authorization": self._admin_token(force=True)}
            response = self._request_with_retry(api_base, "/api/public/addUser", payload, headers)
        if response.status_code != 200:
            raise RuntimeError(
                f"Cloud Mail addUser HTTP {response.status_code}: {response.text[:160]}"
            )
        data = response.json()
        if data.get("code") != 200:
            raise RuntimeError(f"Cloud Mail addUser code={data.get('code')}: {str(data)[:160]}")
        result = data.get("data")
        return result if isinstance(result, dict) else {}

    def _credentials(self, account: MailboxAccount) -> dict[str, str]:
        extra = dict(getattr(account, "extra", {}) or {})
        provider_account = dict(extra.get("provider_account") or {})
        credentials = dict(provider_account.get("credentials") or {})
        email = str(credentials.get("email") or account.email or "").strip()
        api_base = str(credentials.get("api_base") or self.api_base or "").strip().rstrip("/")
        if email and not api_base:
            record = self._repo().get_by_email(email)
            if record is not None:
                api_base = api_base or self.api_base
        if not email or not api_base:
            raise RuntimeError("Cloud Mail 账号缺少邮箱或 API 地址")
        parsed = urlparse(api_base)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise RuntimeError("请填写有效的 Cloud Mail API 地址，例如 https://mail.example.com")
        if credentials.get("admin_email") and not self.admin_email:
            self.admin_email = str(credentials.get("admin_email") or "").strip()
        if credentials.get("admin_password") and not self.admin_password:
            self.admin_password = str(credentials.get("admin_password") or "").strip()
        return {"email": email, "api_base": api_base.rstrip("/")}

    def _request(self, api_base: str, path: str, payload: dict, headers: dict | None = None):
        response = self.session.post(
            f"{api_base}{path}",
            json=payload,
            headers={"Accept": "application/json", "Content-Type": "application/json", **(headers or {})},
            proxies=self.proxy,
            timeout=self.request_timeout,
            verify=self.verify_tls,
        )
        return response

    def _request_with_retry(
        self,
        api_base: str,
        path: str,
        payload: dict,
        headers: dict | None = None,
        attempts: int = 3,
    ):
        """D1 边缘偶发 SSL EOF / 连接重置：网络层异常重试几次。"""
        last: Exception | None = None
        for attempt in range(max(1, attempts)):
            try:
                return self._request(api_base, path, payload, headers)
            except requests.exceptions.RequestException as exc:
                last = exc
                if attempt + 1 < attempts:
                    time.sleep(2)
        raise last if last is not None else RuntimeError("Cloud Mail 请求失败")

    def _admin_cache_key(self) -> str:
        admin_email, _password = self._require_admin()
        return f"{self._require_api_base()}|{admin_email.lower()}"

    def _admin_token(self, *, force: bool = False) -> str:
        admin_email, admin_password = self._require_admin()
        api_base = self._require_api_base()
        cache_key = self._admin_cache_key()
        with type(self)._admin_token_lock:
            cached = type(self)._admin_tokens.get(cache_key)
            if not force and cached and (time.time() - cached[1] < _TOKEN_TTL_SECONDS):
                return cached[0]
            response = self._request_with_retry(
                api_base,
                "/api/public/genToken",
                {"email": admin_email, "password": admin_password},
            )
            if response.status_code != 200:
                raise RuntimeError(f"Cloud Mail 管理员登录失败 HTTP {response.status_code}")
            data = response.json()
            if data.get("code") != 200:
                raise RuntimeError(f"Cloud Mail 管理员登录失败: {data}")
            token = str((data.get("data") or {}).get("token") or "").strip()
            if not token:
                raise RuntimeError("Cloud Mail 管理员登录未返回 token")
            type(self)._admin_tokens[cache_key] = (token, time.time())
            return token

    def _email_list(self, credentials: dict[str, str], *, size: int = 50) -> list[dict]:
        payload = {
            "toEmail": credentials["email"],
            "type": 0,
            "isDel": 0,
            "timeSort": "desc",
            "num": 1,
            "size": size,
        }
        headers = {"Authorization": self._admin_token()}
        response = self._request(credentials["api_base"], "/api/public/emailList", payload, headers)
        if response.status_code == 401:
            headers = {"Authorization": self._admin_token(force=True)}
            response = self._request(credentials["api_base"], "/api/public/emailList", payload, headers)
        if response.status_code != 200:
            # Surface the error instead of pretending the inbox is empty: the
            # OTP wait reports it as "最后错误" instead of a bare timeout.
            raise RuntimeError(f"Cloud Mail emailList HTTP {response.status_code}")
        try:
            data = response.json()
        except Exception:
            raise RuntimeError(
                f"Cloud Mail emailList 非 JSON 响应 (HTTP {response.status_code})"
            ) from None
        if data.get("code") == 401:
            # 缓存内的管理员 token 可能提前失效（D1 抖动时出现过
            # "Token validation failed"）；强制重新 genToken 再试一次。
            headers = {"Authorization": self._admin_token(force=True)}
            response = self._request(credentials["api_base"], "/api/public/emailList", payload, headers)
            if response.status_code == 200:
                try:
                    data = response.json()
                except Exception:
                    data = {}
        if data.get("code") != 200:
            raise RuntimeError(
                f"Cloud Mail emailList code={data.get('code')}: {str(data)[:160]}"
            )
        rows = data.get("data")
        if isinstance(rows, list):
            return [item for item in rows if isinstance(item, dict)]
        if isinstance(rows, dict):
            nested = rows.get("list") or rows.get("records") or rows.get("rows") or []
            return [item for item in nested if isinstance(item, dict)]
        return []

    @staticmethod
    def _message_id(row: dict) -> str:
        explicit = row.get("id") or row.get("emailId") or row.get("email_id")
        if explicit not in (None, ""):
            return str(explicit)
        digest = hashlib.sha256(
            "|".join(
                str(row.get(key) or "")
                for key in ("createTime", "subject", "sendEmail", "text", "content")
            ).encode("utf-8")
        ).hexdigest()
        return digest

    @staticmethod
    def _message_text(row: dict) -> str:
        html = str(row.get("content") or "")
        html = re.sub(r"<style[^>]*>.*?</style>", " ", html, flags=re.I | re.S)
        html = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.I | re.S)
        html = re.sub(r"<[^>]+>", " ", html)
        return "\n".join((
            str(row.get("subject") or ""),
            str(row.get("text") or ""),
            html,
        ))

    @classmethod
    def _extract_code(cls, text: str, code_pattern: str | None = None) -> str:
        pattern = re.compile(code_pattern or DEFAULT_CODE_PATTERN)
        cleaned = re.sub(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", " ", text, flags=re.IGNORECASE)
        cleaned = re.sub(r"https?://\S+", " ", cleaned, flags=re.IGNORECASE)
        labelled = re.search(
            r"(?:验证码|校验码|动态码|verification\s*code|one[- ]?time\s*code|otp|code)"
            r"[^0-9]{0,20}(\d{6})(?!\d)",
            cleaned,
            flags=re.IGNORECASE,
        )
        if labelled:
            return labelled.group(1)
        match = pattern.search(cleaned)
        return match.group(1) if match else ""

    def get_current_ids(self, account: MailboxAccount) -> set:
        try:
            credentials = self._credentials(account)
            return {self._message_id(row) for row in self._email_list(credentials) if self._message_id(row)}
        except Exception:
            return set()

    def wait_for_code(
        self,
        account: MailboxAccount,
        keyword: str = "",
        timeout: int = 120,
        before_ids: set | None = None,
        code_pattern: str | None = None,
    ) -> str:
        credentials = self._credentials(account)
        seen = set(before_ids or set())
        deadline = time.monotonic() + timeout
        last_error = ""
        while time.monotonic() < deadline:
            try:
                for row in self._email_list(credentials):
                    message_id = self._message_id(row)
                    if message_id in seen:
                        continue
                    text = self._message_text(row)
                    if keyword and keyword.lower() not in text.lower():
                        if message_id:
                            seen.add(message_id)
                        continue
                    code = self._extract_code(text, code_pattern=code_pattern)
                    if message_id:
                        seen.add(message_id)
                    if code:
                        return code
            except Exception as exc:
                last_error = str(exc).strip() or exc.__class__.__name__
            time.sleep(self.poll_interval)
        suffix = f"，最后错误: {last_error}" if last_error else ""
        raise TimeoutError(f"等待 Cloud Mail 验证码超时 ({timeout}s){suffix}")

    def wait_for_link(
        self,
        account: MailboxAccount,
        keyword: str = "",
        timeout: int = 120,
        before_ids: set | None = None,
    ) -> str:
        credentials = self._credentials(account)
        seen = set(before_ids or set())
        deadline = time.monotonic() + timeout
        last_error = ""
        while time.monotonic() < deadline:
            try:
                for row in self._email_list(credentials):
                    message_id = self._message_id(row)
                    if message_id in seen:
                        continue
                    text = self._message_text(row)
                    link = _extract_verification_link(text, keyword) or ""
                    if message_id:
                        seen.add(message_id)
                    if link:
                        return link
            except Exception as exc:
                last_error = str(exc).strip() or exc.__class__.__name__
            time.sleep(self.poll_interval)
        suffix = f"，最后错误: {last_error}" if last_error else ""
        raise TimeoutError(f"等待 Cloud Mail 验证链接超时 ({timeout}s){suffix}")
