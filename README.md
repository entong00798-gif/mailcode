# MailCode

自建临时邮箱 / 接码服务：Cloudflare Email Routing 收信 → Worker 转发 → 本服务自动抽取验证码。

## 部署到 Altair（Docker image 模式）

1. 本仓库推送后，GitHub Actions 自动构建镜像并推到 GHCR：
   `ghcr.io/<你的用户名>/mailcode:latest`
2. Altair 创建应用 → Docker image → 填上面的地址 → Check → Continue
3. Details 里设置环境变量与数据目录（见下）
4. Cloudflare Worker `mailcode-ingest` 的 `INGEST_URL` 改成新公网地址 `/api/ingest`

### 环境变量

| 变量 | 值 |
|---|---|
| `MAILCODE_DOMAINS` | `kriswu09.de5.net,hotmail1.ccwu.cc` |
| `MAILCODE_INGEST_KEY` | 与 Cloudflare Worker 的 `INGEST_KEY` 一致 |
| `MAILCODE_ADMIN_PASSWORD` | 管理页登录密码 |
| `MAILCODE_SMTP_ENABLED` | `0` |
| `MAILCODE_DB` | `/data/mailcode.db`（默认已是这个） |

### 持久化

把 Altair 的 data 目录挂到 `/data`，SQLite 数据库就在里面，重新部署不丢数据。

### 端口

容器监听 `0.0.0.0:8000`，也支持平台注入的 `PORT` 环境变量；健康检查用 `/api/health`。

## 本地运行

```
pip install -r requirements.txt
python run.py
```
