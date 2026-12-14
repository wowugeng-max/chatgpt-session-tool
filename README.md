# chatgpt-session-tool

独立账号凭据管理工作台（FastAPI + SQLite + DrissionPage/Chrome），将 **CPA JSON（Codex OAuth）** 与 **ChatGPT Session（网页端会话）** 两条功能通道彻底隔离。

## 核心功能

### 1. CPA JSON（Codex OAuth 通道）
- 独立 SQLite 号池（`cpa_accounts`），支持粘贴或上传 `.json` / `.jsonl` / `.zip` / `.csv` 导入
- 账号验活、`refresh_token` 换票、已有网页 Cookies 静默换取 Codex RT、直连 Codex OAuth 浏览器登录补齐 RT
- 自动识别未注册 Codex（跳转 `add-phone` -> `unregistered_codex`）与封禁/停用账号（`banned`）
- 导出：
  - CPA ZIP（按账号分文件 `{email}.json`）
  - CPA 合并 JSON
  - **CPA (Codex) Access Token TXT**（一行一个，`cpa_codex_access_tokens.txt`，自动排除 ChatGPT 网页 AT）
  - **网页 Web Access Token TXT**（一行一个，`chatgpt_web_access_tokens.txt`，可单独导出未注册 Codex 的网页 AT）
  - 直推到 CPA 管理平台（`/v0/management/auth-files`）

### 2. ChatGPT Session（网页端会话通道）
- 独立 SQLite 号池（`session_accounts`），与 CPA 号池完全隔离（导入、运行、删除、导出互不影响）
- 支持浏览器真实登录/注册提取网页 `cookies` / `session_token` / 网页 `access_token`，支持 `session_token` 轻量续期
- 导出：
  - Session ZIP（`{email}.session.json`）
  - Session 合并 JSON
  - **ChatGPT Access Token TXT**（一行一个，`chatgpt_session_access_tokens.txt`，自动排除 CPA/Codex AT）

### 3. Cloud Mail 多管理员组
- 在 Web 界面「Cloud Mail 邮箱组」中配置多个云邮管理员组，按邮箱域名自动路由读取 OTP 验证码，支持批量新建邮箱。
- 配置保存在 `tool_session/config.json`（已被 `.gitignore` 忽略，参考 `tool_session/config.example.json`）。

## 快速启动

### 环境要求
- Python 3.11+
- 本地已安装 Google Chrome（用于浏览器登录/换票）

### 安装依赖
```bash
python -m venv .venv

# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# Linux / macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

### 运行服务
```bash
uvicorn tool_session.main:app --host 127.0.0.1 --port 8010
```
或 Windows 下直接双击运行：
```bat
tool_session\start_session_tool.bat
```
启动后浏览器访问：`http://127.0.0.1:8010`

## 运行测试
```bash
pytest tests/test_tool_session.py -v
```
