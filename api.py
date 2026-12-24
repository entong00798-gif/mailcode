"""HTTP API + 前端托管（FastAPI）。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import config
import db
import imap_sync
import smtp_server

log = logging.getLogger("mailcode.api")

WEB_DIR = Path(__file__).resolve().parent / "web"
_LOCAL_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,63}$")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$")
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
# 绑定自己邮箱时，邮箱记录长期有效（10 年），不会被过期清理误删
IMAP_MAILBOX_TTL = 10 * 365 * 86400

_stop = threading.Event()


def _purge_loop() -> None:
    while not _stop.wait(60):
        try:
            n = db.purge_expired()
            if n:
                log.info("purged %s expired mailbox(es)", n)
        except Exception:
            log.exception("purge loop error")


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init_db()
    _stop.clear()
    t = threading.Thread(target=_purge_loop, name="purge-loop", daemon=True)
    t.start()
    imap_sync.start_all()
    try:
        yield
    finally:
        imap_sync.stop_all()
        _stop.set()


app = FastAPI(title="MailCode", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


# ---------------------------------------------------------------- 管理密码（登录页 + Cookie 会话）

# 不需要登录就能访问的路径：登录页/登录接口、顾客接码页/接口、健康检查、外部收信网关
_PUBLIC_EXACT = {
    "/login", "/api/login", "/api/logout",
    "/api/health", "/api/domains", "/api/ingest", "/favicon.ico",
}
_PUBLIC_PREFIXES = ("/r/", "/api/share/")

_SESSION_COOKIE = "mc_session"
_SESSION_TTL = 7 * 86400
# 进程级随机密钥：重启后旧 cookie 失效，需要重新登录一次
_SESSION_SECRET = secrets.token_hex(32)


def _make_session() -> str:
    exp = str(int(time.time() + _SESSION_TTL))
    sig = hmac.new(_SESSION_SECRET.encode(), exp.encode(), hashlib.sha256).hexdigest()
    return exp + "." + sig


def _session_ok(value: str) -> bool:
    if not value or "." not in value:
        return False
    exp, _, sig = value.partition(".")
    expect = hmac.new(_SESSION_SECRET.encode(), exp.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expect):
        return False
    try:
        return int(exp) > time.time()
    except ValueError:
        return False


def _basic_ok(auth: str) -> bool:
    if not auth or not auth.lower().startswith("basic "):
        return False
    try:
        raw = base64.b64decode(auth[6:].strip()).decode("utf-8")
    except Exception:
        return False
    user, sep, pwd = raw.partition(":")
    if not sep:
        return False
    return secrets.compare_digest(user.encode(), config.ADMIN_USER.encode()) and secrets.compare_digest(
        pwd.encode(), config.ADMIN_PASSWORD.encode()
    )


@app.middleware("http")
async def _admin_gate(request: Request, call_next):
    """设置 MAILCODE_ADMIN_PASSWORD 后：管理页/管理接口需要登录（登录页 + Cookie，或 HTTP Basic）。

    顾客的 /r/<slug> 接码页与 /api/share/* 不受影响；/api/ingest 自带 X-Ingest-Key 鉴权。
    """
    if not config.ADMIN_PASSWORD:
        return await call_next(request)
    path = request.url.path
    if path in _PUBLIC_EXACT or path.startswith(_PUBLIC_PREFIXES):
        return await call_next(request)
    if _session_ok(request.cookies.get(_SESSION_COOKIE, "")) or _basic_ok(
        request.headers.get("authorization", "")
    ):
        return await call_next(request)

    # API 请求返回 JSON 401；浏览器打开页面则跳到登录页
    if path.startswith("/api/"):
        return JSONResponse(
            {"detail": {"error": "unauthorized", "message": "请先登录"}},
            status_code=401,
        )
    nxt = path if path != "/" else ""
    target = "/login" + ("?next=" + nxt if nxt else "")
    return RedirectResponse(target, status_code=302)


# ---------------------------------------------------------------- helpers

_hits: dict[str, deque[float]] = defaultdict(deque)
_hits_lock = threading.Lock()


def _rate_ok(key: str, limit: int, window: float = 60.0) -> bool:
    now = time.time()
    with _hits_lock:
        dq = _hits[key]
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            return False
        dq.append(now)
        if len(_hits) > 5000:  # 防止字典无限膨胀
            for k in [k for k, v in _hits.items() if not v or now - v[-1] > window][:1000]:
                _hits.pop(k, None)
        return True


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _get_mb(token: str) -> dict:
    mb = db.get_mailbox_by_token(token)
    if not mb:
        raise HTTPException(404, detail={"error": "not_found", "message": "邮箱不存在或已被销毁"})
    if mb["expires_at"] <= time.time():
        db.delete_mailbox(mb["id"])
        raise HTTPException(410, detail={"error": "expired", "message": "邮箱已过期，请重新生成"})
    return mb


def _rand_local(n: int = 10) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


def _mb_public(mb: dict) -> dict:
    return {
        "address": mb["address"],
        "token": mb["token"],
        "domain": mb["address"].rpartition("@")[2],
        "created_at": mb["created_at"],
        "expires_at": mb["expires_at"],
        "ttl": max(0, int(mb["expires_at"] - time.time())),
    }


def _require_admin(request: Request) -> None:
    """设置了 MAILCODE_ADMIN_KEY 时，管理接口必须带 X-Admin-Key 头。"""
    key = config.ADMIN_KEY
    if not key:
        return
    got = request.headers.get("x-admin-key", "")
    if not secrets.compare_digest(got, key):
        raise HTTPException(401, detail={"error": "unauthorized", "message": "需要管理密钥（X-Admin-Key）"})


def _require_ingest(request: Request) -> None:
    """外部收信网关鉴权：未设置 MAILCODE_INGEST_KEY 时接口关闭（404），密钥不符 401。"""
    key = config.INGEST_KEY
    if not key:
        raise HTTPException(
            404, detail={"error": "disabled", "message": "未启用 ingest 接口（需设置 MAILCODE_INGEST_KEY）"}
        )
    if not secrets.compare_digest(request.headers.get("x-ingest-key", ""), key):
        raise HTTPException(401, detail={"error": "unauthorized", "message": "X-Ingest-Key 不正确"})


def _imap_public(acc: dict) -> dict:
    """对外的绑定信息，绝不返回密码/授权码。"""
    return {
        "id": acc["id"],
        "name": acc.get("name") or "",
        "email": acc["email"],
        "host": acc["host"],
        "port": acc["port"],
        "security": acc["security"],
        "username": acc["username"],
        "folder": acc["folder"],
        "poll_interval": acc["poll_interval"],
        "backfill": acc["backfill"],
        "keep_latest": acc.get("keep_latest", 1),
        "enabled": bool(acc["enabled"]),
        "last_uid": acc["last_uid"],
        "last_sync_at": acc["last_sync_at"],
        "last_ok_at": acc["last_ok_at"],
        "last_error": acc["last_error"] or "",
        "created_at": acc["created_at"],
    }


def _imap_of_mailbox(mailbox_id: int) -> dict | None:
    acc = db.get_imap_account_by_mailbox(mailbox_id)
    return _imap_public(acc) if acc else None


def _resolve_imap(email: str, host: str | None, port: int | None, security: str) -> tuple[str, int, str]:
    """把邮箱地址 + 可选参数解析成 (host, port, security)，缺省按常见服务商预设补全。"""
    security = (security or "ssl").strip().lower()
    if security not in ("ssl", "starttls", "none"):
        raise HTTPException(400, detail={"error": "bad_security", "message": "security 只能是 ssl / starttls / none"})
    preset = imap_sync.preset_for(email)
    host = (host or "").strip().lower()
    if not host:
        if not preset:
            raise HTTPException(
                400,
                detail={"error": "bad_host", "message": "未能识别该邮箱的 IMAP 服务器，请手动填写（如 imap.qq.com）"},
            )
        host = preset[0]
    if port is None:
        port = preset[1] if (preset and host == preset[0]) else (993 if security == "ssl" else 143)
    if not (1 <= int(port) <= 65535):
        raise HTTPException(400, detail={"error": "bad_port", "message": "端口不合法"})
    return host, int(port), security


# ---------------------------------------------------------------- share helpers

def _serve_web(name: str) -> FileResponse:
    f = WEB_DIR / name
    if not f.exists():
        raise HTTPException(500, detail="frontend missing")
    return FileResponse(str(f), headers={"Cache-Control": "no-store"})


def _public_base(request: Request) -> str:
    """生成对外链接的前缀：优先 MAILCODE_PUBLIC_URL，其次按请求头推断（兼容反代）。"""
    if config.PUBLIC_URL:
        return config.PUBLIC_URL
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "http").split(",")[0].strip()
    host = (
        request.headers.get("x-forwarded-host")
        or request.headers.get("host")
        or request.url.netloc
    ).split(",")[0].strip()
    return f"{proto}://{host}"


def _share_effective_expires(link: dict, mb: dict) -> float:
    """接码链接的实际到期时间；0 表示长期有效（绑定邮箱且链接未设过期）。"""
    now = time.time()
    link_exp = float(link.get("expires_at") or 0)
    mb_exp = float(mb.get("expires_at") or 0)
    if link_exp <= 0 and mb_exp > now + 86400 * 30:
        return 0.0
    candidates = [x for x in (link_exp, mb_exp) if x > 0]
    return float(min(candidates)) if candidates else 0.0


def _share_public(link: dict, request: Request, mb: dict | None = None) -> dict:
    now = time.time()
    expires = 0.0
    state = "active"
    if mb is not None:
        expires = _share_effective_expires(link, mb)
        if mb["expires_at"] <= now or (link["expires_at"] and link["expires_at"] <= now):
            state = "expired"
    return {
        "id": link["id"],
        "slug": link["slug"],
        "url": _public_base(request) + "/r/" + link["slug"],
        "label": link.get("label") or "",
        "created_at": link["created_at"],
        "expires_at": float(link.get("expires_at") or 0),
        "effective_expires_at": expires,
        "views": int(link.get("views") or 0),
        "last_view_at": float(link.get("last_view_at") or 0),
        "state": state,
    }


def _get_share(slug: str) -> tuple[dict, dict]:
    """校验接码链接并返回 (link, mailbox)；失效给 404 / 410。"""
    link = db.get_share_link(slug)
    if not link:
        raise HTTPException(404, detail={"error": "not_found", "message": "接码链接不存在或已被撤销"})
    mb = db.get_mailbox_by_id(link["mailbox_id"])
    now = time.time()
    if not mb or mb["expires_at"] <= now:
        raise HTTPException(410, detail={"error": "expired", "message": "邮箱已过期，请联系对方重新生成链接"})
    if link["expires_at"] and link["expires_at"] <= now:
        raise HTTPException(410, detail={"error": "expired", "message": "接码链接已过期，请联系对方重新生成"})
    return link, mb


# ---------------------------------------------------------------- models

class CreateMailboxIn(BaseModel):
    domain: str | None = None
    local: str | None = Field(default=None, max_length=128)
    ttl: int | None = None


class BatchCreateIn(BaseModel):
    """一次创建多个临时邮箱。"""
    domain: str | None = None
    local: str | None = Field(default=None, max_length=64)
    ttl: int | None = None
    count: int = Field(default=5, ge=1, le=20)


class ImapAccountIn(BaseModel):
    email: str
    password: str
    host: str | None = None
    port: int | None = None
    security: str = "ssl"          # ssl | starttls | none
    username: str | None = None
    folder: str = "INBOX"
    name: str = ""
    poll_interval: int | None = None
    backfill: int | None = None
    keep_latest: int | None = None


class ImapAccountPatch(BaseModel):
    password: str | None = None
    host: str | None = None
    port: int | None = None
    security: str | None = None
    username: str | None = None
    folder: str | None = None
    name: str | None = None
    poll_interval: int | None = None
    backfill: int | None = None
    keep_latest: int | None = None
    enabled: bool | None = None


class ShareCreateIn(BaseModel):
    label: str = ""
    ttl: int | None = None   # 秒；0 或 null = 跟随邮箱有效期（绑定邮箱则长期有效）


class IngestIn(BaseModel):
    """外部收信网关转发进来的邮件（Cloudflare Email Worker 等）。"""
    to: str | list[str]
    raw: str | None = None        # 原始 RFC822 文本
    raw_b64: str | None = None    # 原始 RFC822 的 base64（推荐，避免编码问题）
    mail_from: str | None = None


class LoginIn(BaseModel):
    password: str = ""



# ---------------------------------------------------------------- routes

@app.get("/login")
async def login_page(request: Request):
    """管理员登录页；已登录或未设置密码时直接回管理页。"""
    if not config.ADMIN_PASSWORD or _session_ok(request.cookies.get(_SESSION_COOKIE, "")):
        return RedirectResponse("/", status_code=302)
    return _serve_web("login.html")


@app.post("/api/login")
async def do_login(body: LoginIn):
    if not config.ADMIN_PASSWORD:
        return {"ok": True}
    if not secrets.compare_digest((body.password or "").encode(), config.ADMIN_PASSWORD.encode()):
        raise HTTPException(401, detail={"error": "bad_password", "message": "密码不正确"})
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        _SESSION_COOKIE, _make_session(), max_age=_SESSION_TTL,
        httponly=True, samesite="lax", path="/",
    )
    return resp


@app.post("/api/logout")
async def do_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(_SESSION_COOKIE, path="/")
    return resp


@app.get("/")
async def index():
    return _serve_web("index.html")


@app.get("/r/{slug}")
async def share_page(slug: str):
    """顾客接码页：只读，只看得到这一个邮箱。"""
    return _serve_web("share.html")


@app.get("/claim")
async def claim_page():
    """公共领取页：每个打开的顾客自动领一个新临时邮箱。"""
    return _serve_web("share.html")


@app.get("/api/health")
async def health():
    return {
        "ok": True,
        "service": "mailcode",
        "time": time.time(),
        "domains": config.DOMAINS,
        "smtp_port": config.SMTP_PORT,
        "default_ttl": config.DEFAULT_TTL,
        "max_ttl": config.MAX_TTL,
    }


@app.get("/api/domains")
async def domains():
    return {
        "domains": config.DOMAINS,
        "default_ttl": config.DEFAULT_TTL,
        "max_ttl": config.MAX_TTL,
    }


@app.post("/api/ingest", dependencies=[Depends(_require_ingest)])
async def ingest(body: IngestIn, request: Request):
    """外部收信网关（Cloudflare Email Worker 等）转发邮件 → 复用 SMTP 那套解析/抽取/入库。

    鉴权：请求头 X-Ingest-Key 必须等于 MAILCODE_INGEST_KEY；该环境变量留空时接口关闭。
    """
    raw_tos = [body.to] if isinstance(body.to, str) else list(body.to or [])
    tos = [str(t).strip().lower().strip("<>") for t in raw_tos if str(t).strip()]
    if not tos:
        raise HTTPException(400, detail={"error": "bad_to", "message": "缺少收件人地址"})

    if body.raw_b64:
        try:
            raw = base64.b64decode(body.raw_b64, validate=False)
        except Exception:
            raise HTTPException(400, detail={"error": "bad_raw", "message": "raw_b64 不是合法的 base64"})
    elif body.raw:
        raw = body.raw.encode("utf-8", "replace")
    else:
        raise HTTPException(400, detail={"error": "bad_raw", "message": "缺少 raw 或 raw_b64"})

    if not raw:
        raise HTTPException(400, detail={"error": "bad_raw", "message": "邮件内容为空"})
    if len(raw) > config.MAX_MESSAGE_BYTES:
        raise HTTPException(413, detail={"error": "too_large", "message": "邮件超过大小上限"})

    loop = asyncio.get_running_loop()
    stored = await loop.run_in_executor(
        None, smtp_server.process_incoming, (body.mail_from or "").strip().lower(), tos, raw
    )
    skipped = [t for t in tos if t.rpartition("@")[2] not in config.DOMAIN_SET]
    return {"ok": True, "stored": stored, "skipped": skipped}


def _normalize_target(local: str | None, domain: str | None) -> tuple[str, str]:
    """校验并规范化 local / domain；local 允许直接填完整地址 local@domain。"""
    local = (local or "").strip().lower()
    domain = (domain or "").strip().lower().lstrip("@")
    if "@" in local:
        l2, _, d2 = local.rpartition("@")
        local, domain = l2, (domain or d2)
    if domain:
        if domain not in config.DOMAIN_SET:
            raise HTTPException(400, detail={"error": "bad_domain", "message": f"不支持的域名：{domain}"})
    else:
        domain = config.DEFAULT_DOMAIN
    if local and not _LOCAL_RE.match(local):
        raise HTTPException(
            400,
            detail={"error": "bad_local", "message": "前缀只能用小写字母、数字、点、下划线、短横线，且以字母或数字开头"},
        )
    return local, domain


def _clamp_ttl(ttl: int | None) -> int:
    ttl = config.DEFAULT_TTL if ttl is None else int(ttl)
    return max(60, min(ttl, config.MAX_TTL))


def _acquire_custom(address: str, ttl: int) -> dict:
    """自定义地址通道：有效期内直接取回原邮箱；已过期（哪怕清理线程还没删）就清掉残留、原地址重建。

    返回的 dict 带标记：reused=True 表示取回原邮箱（原 token、原邮件都在）；
    revived=True 表示该地址曾过期，本次重新启用（旧邮件已随过期记录清掉）。
    """
    existing = db.get_mailbox_by_address(address)
    if existing:
        if existing["expires_at"] > time.time():
            out = _mb_public(existing)
            out["reused"] = True
            return out
        db.delete_mailbox(existing["id"])
        out = _mb_public(db.create_mailbox(address, secrets.token_urlsafe(24), ttl))
        out["revived"] = True
        return out
    return _mb_public(db.create_mailbox(address, secrets.token_urlsafe(24), ttl))


@app.post("/api/mailboxes", status_code=201)
async def create_mailbox(body: CreateMailboxIn, request: Request):
    if not _rate_ok("create:" + _client_ip(request), config.CREATE_LIMIT_PER_MIN):
        raise HTTPException(429, detail={"error": "rate_limited", "message": "创建太频繁，请稍后再试"})

    local, domain = _normalize_target(body.local, body.domain)

    if local:
        address = f"{local}@{domain}"
        existing = db.get_mailbox_by_address(address)
        if existing and existing["expires_at"] > time.time() and db.get_imap_account_by_mailbox(existing["id"]):
            # 该地址已绑定 IMAP（自己的邮箱）：不重建、不换 token，直接返回原邮箱
            out = _mb_public(existing)
            out["imap"] = _imap_of_mailbox(existing["id"])
            return out
        ttl = _clamp_ttl(body.ttl)
        return _acquire_custom(address, ttl)
    else:
        for _ in range(8):
            address = f"{_rand_local()}@{domain}"
            if db.get_mailbox_by_address(address) is None:
                break
        else:
            raise HTTPException(503, detail={"error": "no_address", "message": "地址池暂时不可用，请重试"})

    ttl = _clamp_ttl(body.ttl)

    mb = db.create_mailbox(address, secrets.token_urlsafe(24), ttl)
    return _mb_public(mb)


@app.post("/api/mailboxes/batch", status_code=201)
async def create_mailboxes_batch(body: BatchCreateIn, request: Request):
    """一次生成多个临时邮箱（1~20 个）。

    - 不填前缀：每个地址随机生成；
    - 填前缀且数量 > 1：自动编号 前缀-01、前缀-02 …（重名时补 2 位随机字符）。
    每个邮箱独立 token、独立收件箱，互不影响。
    """
    count = int(body.count)
    ip = _client_ip(request)
    # 先把配额一次性占满，避免建了一半被限流
    for _ in range(count):
        if not _rate_ok("create:" + ip, config.CREATE_LIMIT_PER_MIN):
            raise HTTPException(429, detail={"error": "rate_limited", "message": "创建太频繁，请稍后再试"})

    local, domain = _normalize_target(body.local, body.domain)
    ttl = _clamp_ttl(body.ttl)

    items: list[dict] = []
    for i in range(count):
        if local and count == 1:
            address = f"{local}@{domain}"
            existing = db.get_mailbox_by_address(address)
            if existing and existing["expires_at"] > time.time() and db.get_imap_account_by_mailbox(existing["id"]):
                out = _mb_public(existing)
                out["imap"] = _imap_of_mailbox(existing["id"])
                items.append(out)
                continue
            items.append(_acquire_custom(address, ttl))
            continue
        elif local:
            base = local[:58].rstrip("-._") or "mb"
            address = ""
            for n in range(100):
                cand = f"{base}-{i + 1:02d}" if n == 0 else f"{base}-{i + 1:02d}-{_rand_local(2)}"
                if db.get_mailbox_by_address(f"{cand}@{domain}") is None:
                    address = f"{cand}@{domain}"
                    break
            if not address:
                raise HTTPException(503, detail={"error": "no_address", "message": "地址池暂时不可用，请重试"})
        else:
            for _ in range(8):
                address = f"{_rand_local()}@{domain}"
                if db.get_mailbox_by_address(address) is None:
                    break
            else:
                raise HTTPException(503, detail={"error": "no_address", "message": "地址池暂时不可用，请重试"})

        mb = db.create_mailbox(address, secrets.token_urlsafe(24), ttl)
        items.append(_mb_public(mb))

    return {"ok": True, "count": len(items), "items": items}


@app.get("/api/mailboxes/{token}")
async def get_mailbox(token: str):
    mb = _get_mb(token)
    out = _mb_public(mb)
    out["message_count"] = db.count_messages(mb["id"])
    latest = db.latest_code(mb["id"])
    out["latest_code"] = latest["code"] if latest else None
    out["imap"] = _imap_of_mailbox(mb["id"])
    return out


@app.delete("/api/mailboxes/{token}")
async def delete_mailbox(token: str):
    mb = db.get_mailbox_by_token(token)
    if mb:
        if db.get_imap_account_by_mailbox(mb["id"]):
            # 绑定了 IMAP 的邮箱不能当临时邮箱删掉，防止误删自己的绑定
            raise HTTPException(
                400, detail={"error": "imap_bound", "message": "该邮箱已绑定 IMAP，请在绑定处解除绑定"}
            )
        db.delete_mailbox(mb["id"])
    return {"ok": True}


@app.get("/api/mailboxes/{token}/messages")
async def list_messages(token: str, since_id: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)):
    mb = _get_mb(token)
    items = db.list_messages(mb["id"], since_id=since_id, limit=limit)
    return {
        "messages": items,
        "count": len(items),
        "latest_id": items[0]["id"] if items else since_id,
        "expires_at": mb["expires_at"],
        "imap": _imap_of_mailbox(mb["id"]),
    }


@app.get("/api/mailboxes/{token}/messages/{message_id}")
async def get_message(token: str, message_id: int):
    mb = _get_mb(token)
    msg = db.get_message(mb["id"], message_id)
    if not msg:
        raise HTTPException(404, detail={"error": "not_found", "message": "邮件不存在"})
    msg.pop("dedupe_key", None)
    return msg


@app.get("/api/mailboxes/{token}/code")
async def get_code(
    token: str,
    since_id: int = Query(0, ge=0),
    wait: int = Query(0, ge=0, le=30),
):
    """取最新验证码。wait>0 时做长轮询：最多等 wait 秒，有新验证码立刻返回。"""
    mb = _get_mb(token)
    deadline = time.time() + wait
    while True:
        row = db.latest_code(mb["id"], since_id=since_id)
        if row:
            return {"found": True, "expires_at": mb["expires_at"], **row}
        if time.time() >= deadline:
            return {"found": False, "code": None, "codes": [], "link": None, "links": []}
        await asyncio.sleep(0.35)


# ---------------------------------------------------------------- IMAP 绑定自己的邮箱

@app.post("/api/imap/accounts")
async def bind_imap_account(body: ImapAccountIn, request: Request, response: Response):
    """绑定一个已有邮箱：校验 IMAP 登录 → 建立长期邮箱 → 后台线程只读同步邮件。"""
    _require_admin(request)

    email = body.email.strip().lower()
    if not _EMAIL_RE.match(email):
        raise HTTPException(400, detail={"error": "bad_email", "message": "邮箱地址格式不对"})
    password = body.password
    if not password:
        raise HTTPException(400, detail={"error": "bad_password", "message": "请填写授权码 / 应用专用密码"})

    host, port, security = _resolve_imap(email, body.host, body.port, body.security)

    username = (body.username or email).strip()
    folder = (body.folder or "INBOX").strip() or "INBOX"
    poll_interval = max(2, min(int(body.poll_interval or config.IMAP_POLL_INTERVAL), 300))
    backfill = max(1, min(int(body.backfill or config.IMAP_BACKFILL), 100))
    keep_latest = max(0, min(
        int(body.keep_latest if body.keep_latest is not None else config.IMAP_KEEP_LATEST), 100
    ))
    name = (body.name or "").strip()[:64]

    # 先真实登录一次，失败直接告诉用户原因，不入库
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(
            None, imap_sync.test_connection, host, int(port), security, username, password, folder
        )
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            400, detail={"error": "imap_connect_failed", "message": imap_sync.friendly_error(exc)}
        )

    existing = db.get_imap_account_by_email(email)
    if existing:
        fields = {
            "name": name, "host": host, "port": int(port), "security": security,
            "username": username, "password": password, "folder": folder,
            "poll_interval": poll_interval, "backfill": backfill,
            "keep_latest": keep_latest, "enabled": 1,
        }
        acc = db.update_imap_account(existing["id"], fields)
        db.extend_mailbox(existing["mailbox_id"], IMAP_MAILBOX_TTL)
        mb = db.get_mailbox_by_id(existing["mailbox_id"])
        response.status_code = 200
    else:
        mb = db.ensure_mailbox(email, lambda: secrets.token_urlsafe(24), IMAP_MAILBOX_TTL)
        db.extend_mailbox(mb["id"], IMAP_MAILBOX_TTL)
        mb = db.get_mailbox_by_id(mb["id"])
        acc = db.create_imap_account(
            mb["id"], name, email, host, int(port), security, username, password,
            folder, poll_interval, backfill, keep_latest,
        )
        response.status_code = 201

    imap_sync.stop_worker(acc["id"])
    imap_sync.start_worker(acc["id"])
    log.info("imap account=%s bound: %s@%s:%s (%s)", acc["id"], username, host, port, folder)

    pub = _imap_public(acc)
    return {
        "ok": True,
        "account": pub,
        "imap": pub,
        "address": mb["address"],
        "token": mb["token"],
        "expires_at": mb["expires_at"],
    }


@app.get("/api/imap/accounts")
async def list_imap_accounts(request: Request):
    _require_admin(request)
    out = []
    for acc in db.list_imap_accounts():
        d = _imap_public(acc)
        mb = db.get_mailbox_by_id(acc["mailbox_id"])
        d["token"] = mb["token"] if mb else None
        d["message_count"] = db.count_messages(acc["mailbox_id"])
        out.append(d)
    return {"accounts": out}


@app.post("/api/imap/accounts/{acc_id}/sync")
async def sync_imap_account(acc_id: int, request: Request):
    """立即同步一次（同步执行，返回本次新入库的邮件数）。"""
    _require_admin(request)
    acc = db.get_imap_account(acc_id)
    if not acc:
        raise HTTPException(404, detail={"error": "not_found", "message": "绑定账号不存在"})

    def _do() -> int:
        conn = imap_sync.connect(acc)
        try:
            return imap_sync.sync_once(conn, acc)
        finally:
            imap_sync.close_quiet(conn)

    loop = asyncio.get_running_loop()
    try:
        stored = await loop.run_in_executor(None, _do)
    except Exception as exc:  # noqa: BLE001
        msg = imap_sync.friendly_error(exc)
        db.update_imap_state(acc_id, sync_at=time.time(), ok=False, error=msg)
        raise HTTPException(400, detail={"error": "imap_sync_failed", "message": msg})

    fresh = db.get_imap_account(acc_id)
    return {"ok": True, "stored": stored, "account": _imap_public(fresh) if fresh else None}


@app.patch("/api/imap/accounts/{acc_id}")
async def patch_imap_account(acc_id: int, body: ImapAccountPatch, request: Request):
    """改授权码 / 文件夹 / 同步间隔 / 启停。改动连接参数会先验证再保存。"""
    _require_admin(request)
    acc = db.get_imap_account(acc_id)
    if not acc:
        raise HTTPException(404, detail={"error": "not_found", "message": "绑定账号不存在"})

    updates: dict = {}
    if body.password is not None:
        if not body.password:
            raise HTTPException(400, detail={"error": "bad_password", "message": "授权码不能为空"})
        updates["password"] = body.password
    if body.host is not None:
        updates["host"] = body.host.strip().lower()
    if body.port is not None:
        if not (1 <= int(body.port) <= 65535):
            raise HTTPException(400, detail={"error": "bad_port", "message": "端口不合法"})
        updates["port"] = int(body.port)
    if body.security is not None:
        if body.security not in ("ssl", "starttls", "none"):
            raise HTTPException(400, detail={"error": "bad_security", "message": "security 只能是 ssl / starttls / none"})
        updates["security"] = body.security
    if body.username is not None:
        updates["username"] = body.username.strip()
    if body.folder is not None:
        updates["folder"] = body.folder.strip() or "INBOX"
    if body.name is not None:
        updates["name"] = body.name.strip()[:64]
    if body.poll_interval is not None:
        updates["poll_interval"] = max(2, min(int(body.poll_interval), 300))
    if body.backfill is not None:
        updates["backfill"] = max(1, min(int(body.backfill), 100))
    if body.keep_latest is not None:
        updates["keep_latest"] = max(0, min(int(body.keep_latest), 100))
    if body.enabled is not None:
        updates["enabled"] = 1 if body.enabled else 0

    merged = {**acc, **updates}
    conn_fields = {"password", "host", "port", "security", "username", "folder"}
    if conn_fields & set(updates.keys()):
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(
                None, imap_sync.test_connection, merged["host"], int(merged["port"]),
                merged["security"], merged["username"], merged["password"], merged["folder"],
            )
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                400, detail={"error": "imap_connect_failed", "message": imap_sync.friendly_error(exc)}
            )

    fresh = db.update_imap_account(acc_id, updates) if updates else acc
    imap_sync.stop_worker(acc_id)
    if fresh and fresh["enabled"]:
        imap_sync.start_worker(acc_id)
    return {"ok": True, "account": _imap_public(fresh) if fresh else None}


@app.delete("/api/imap/accounts/{acc_id}")
async def unbind_imap_account(acc_id: int, request: Request):
    _require_admin(request)
    acc = db.get_imap_account(acc_id)
    if not acc:
        raise HTTPException(404, detail={"error": "not_found", "message": "绑定账号不存在"})
    imap_sync.stop_worker(acc_id)
    db.delete_imap_account(acc_id)
    log.info("imap account=%s unbound (%s)", acc_id, acc["email"])
    return {"ok": True}


# ---------------------------------------------------------------- 接码链接（发给顾客，只读）

@app.post("/api/mailboxes/{token}/shares", status_code=201)
async def create_share(token: str, body: ShareCreateIn, request: Request):
    """给当前邮箱生成一条只读接码链接：/r/<slug>。ttl 秒；0/null 跟随邮箱有效期。"""
    mb = _get_mb(token)
    ttl = body.ttl
    if ttl is not None and int(ttl) > 0:
        ttl = max(60, min(int(ttl), 30 * 86400))
        expires_at = time.time() + ttl
    else:
        expires_at = 0.0

    slug = ""
    for _ in range(8):
        candidate = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        if db.get_share_link(candidate) is None:
            slug = candidate
            break
    if not slug:
        raise HTTPException(503, detail={"error": "no_slug", "message": "生成失败，请重试"})

    link = db.create_share_link(mb["id"], slug, (body.label or "").strip()[:40], expires_at)
    pub = _share_public(link, request, mb)
    log.info("share link created id=%s for mailbox=%s ttl=%s", link["id"], mb["id"], ttl)
    return {"ok": True, "link": pub, "url": pub["url"], "slug": pub["slug"]}


@app.get("/api/mailboxes/{token}/shares")
async def list_shares(token: str, request: Request):
    mb = _get_mb(token)
    links = db.list_share_links(mb["id"])
    return {"shares": [_share_public(l, request, mb) for l in links]}


@app.delete("/api/mailboxes/{token}/shares/{link_id}")
async def revoke_share(token: str, link_id: int):
    mb = _get_mb(token)
    if not db.delete_share_link(mb["id"], link_id):
        raise HTTPException(404, detail={"error": "not_found", "message": "链接不存在或已撤销"})
    log.info("share link revoked id=%s mailbox=%s", link_id, mb["id"])
    return {"ok": True}


@app.get("/api/share/{slug}")
async def share_info(slug: str):
    link, mb = _get_share(slug)
    db.touch_share_link(link["id"])
    link = db.get_share_link(slug) or link
    latest = db.latest_code(mb["id"])
    acc = db.get_imap_account_by_mailbox(mb["id"])
    return {
        "address": mb["address"],
        "label": link.get("label") or "",
        "created_at": mb["created_at"],
        "expires_at": _share_effective_expires(link, mb),
        "message_count": db.count_messages(mb["id"]),
        "latest_code": latest["code"] if latest else None,
        "keep_latest": (acc.get("keep_latest") if acc else 0) or 0,
    }


@app.get("/api/share/{slug}/messages")
async def share_messages(
    slug: str, since_id: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=100)
):
    link, mb = _get_share(slug)
    items = db.list_messages(mb["id"], since_id=since_id, limit=limit)
    return {
        "messages": items,
        "count": len(items),
        "latest_id": items[0]["id"] if items else since_id,
        "expires_at": _share_effective_expires(link, mb),
    }


@app.get("/api/share/{slug}/messages/{message_id}")
async def share_message(slug: str, message_id: int):
    _, mb = _get_share(slug)
    msg = db.get_message(mb["id"], message_id)
    if not msg:
        raise HTTPException(404, detail={"error": "not_found", "message": "邮件不存在"})
    msg.pop("dedupe_key", None)
    return msg


@app.get("/api/share/{slug}/code")
async def share_code(slug: str, since_id: int = Query(0, ge=0), wait: int = Query(0, ge=0, le=30)):
    """顾客端长轮询验证码；链接被撤销/过期立刻返回 404/410。"""
    link, mb = _get_share(slug)
    deadline = time.time() + wait
    while True:
        _get_share(slug)
        row = db.latest_code(mb["id"], since_id=since_id)
        if row:
            return {"found": True, "expires_at": _share_effective_expires(link, mb), **row}
        if time.time() >= deadline:
            return {"found": False, "code": None, "codes": [], "link": None, "links": []}
        await asyncio.sleep(0.35)
