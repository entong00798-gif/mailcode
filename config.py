"""MailCode 配置：全部支持环境变量覆盖。"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _domains() -> list[str]:
    raw = os.environ.get("MAILCODE_DOMAINS", "mail.example.com,gmail.com")
    out = []
    for d in raw.split(","):
        d = d.strip().lower().lstrip("@")
        if d and d not in out:
            out.append(d)
    return out or ["mail.example.com", "gmail.com"]


# 接码域名（多个用逗号分隔），必须把 MX 记录指向本机
DOMAINS = _domains()
DOMAIN_SET = set(DOMAINS)
DEFAULT_DOMAIN = DOMAINS[0]

# SMTP 监听（生产环境用 25，本机调试默认 2525）
SMTP_HOST = os.environ.get("MAILCODE_SMTP_HOST", "0.0.0.0")
SMTP_PORT = _int("MAILCODE_SMTP_PORT", 2525)
SMTP_HOSTNAME = os.environ.get("MAILCODE_SMTP_HOSTNAME", "mx.mailcode.local")

# HTTP API / 前端
HTTP_HOST = os.environ.get("MAILCODE_HTTP_HOST", "0.0.0.0")
# 端口优先级：MAILCODE_HTTP_PORT > 平台注入的 PORT > 8000（Altair / Railway 等 PaaS 用 PORT）
HTTP_PORT = _int("MAILCODE_HTTP_PORT", _int("PORT", 8000))

# 数据库
DB_PATH = os.environ.get("MAILCODE_DB", str(BASE_DIR / "data" / "mailcode.db"))

# 邮箱默认有效期（秒）与上限
DEFAULT_TTL = _int("MAILCODE_DEFAULT_TTL", 1800)
MAX_TTL = _int("MAILCODE_MAX_TTL", 86400)

# 单邮箱最多保留多少封邮件
MAX_MESSAGES_PER_MAILBOX = _int("MAILCODE_MAX_MESSAGES", 100)

# 单封邮件最大字节数
MAX_MESSAGE_BYTES = _int("MAILCODE_MAX_MESSAGE_BYTES", 5 * 1024 * 1024)

# 每个 IP 每分钟最多创建多少个邮箱
CREATE_LIMIT_PER_MIN = _int("MAILCODE_CREATE_LIMIT", 60)

# 前端展示用（可选），例如 https://mail.yourdomain.com
PUBLIC_URL = os.environ.get("MAILCODE_PUBLIC_URL", "").rstrip("/")

# 绑定自己邮箱（IMAP）的管理密钥：设置后 /api/imap/* 必须带 X-Admin-Key 头
ADMIN_KEY = os.environ.get("MAILCODE_ADMIN_KEY", "")

# 外部收信网关（Cloudflare Email Worker 等）调用 /api/ingest 的密钥：必须带 X-Ingest-Key 头；
# 留空则 /api/ingest 关闭（404）
INGEST_KEY = os.environ.get("MAILCODE_INGEST_KEY", "")

# 管理页 / 管理接口的访问密码（HTTP Basic）：设置后打开 / 需要输用户名+密码，
# 顾客的 /r/<slug> 接码链接和 /api/share/* 不受影响；留空不启用
ADMIN_USER = os.environ.get("MAILCODE_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("MAILCODE_ADMIN_PASSWORD", "")

# 是否启动内置 SMTP 收信服务（PaaS 平台暴露不了 25 端口时可设 0，只跑 HTTP + ingest）
SMTP_ENABLED = os.environ.get("MAILCODE_SMTP_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off")

# 绑定邮箱的默认同步间隔（秒）、首次回填封数、收件箱只保留最新几封
IMAP_POLL_INTERVAL = _int("MAILCODE_IMAP_POLL", 5)
IMAP_BACKFILL = _int("MAILCODE_IMAP_BACKFILL", 1)
IMAP_KEEP_LATEST = _int("MAILCODE_IMAP_KEEP_LATEST", 1)
