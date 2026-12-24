"""绑定自己的邮箱：IMAP 只读轮询拉取新邮件 → 复用解析/抽取 → 入库。

- 每个绑定账号一个后台线程，保持长连接，按 poll_interval 增量拉取（UID 递增）。
- 只读访问（EXAMINE + BODY.PEEK[]），不改动邮箱里的已读/未读状态。
- 网易系(163/126/yeah)与 QQ 登录后需先发 ID 命令，否则 SELECT 报 Unsafe Login。
"""
from __future__ import annotations

import imaplib
import logging
import socket
import ssl
import threading
import time
from typing import Any

import db
from smtp_server import parse_message

log = logging.getLogger("mailcode.imap")

# 常见邮箱的 IMAP 服务器预设：(host, port)
PRESETS: dict[str, tuple[str, int]] = {
    "qq.com": ("imap.qq.com", 993),
    "vip.qq.com": ("imap.qq.com", 993),
    "foxmail.com": ("imap.qq.com", 993),
    "exmail.qq.com": ("imap.exmail.qq.com", 993),   # 腾讯企业邮
    "163.com": ("imap.163.com", 993),
    "126.com": ("imap.126.com", 993),
    "yeah.net": ("imap.yeah.net", 993),
    "188.com": ("imap.188.com", 993),
    "qiye.163.com": ("imap.qiye.163.com", 993),     # 网易企业邮
    "sina.com": ("imap.sina.com", 993),
    "sina.cn": ("imap.sina.com", 993),
    "sohu.com": ("imap.sohu.com", 993),
    "aliyun.com": ("imap.aliyun.com", 993),
    "139.com": ("imap.139.com", 993),
    "feishu.cn": ("imap.feishu.cn", 993),           # 飞书邮箱
    "gmail.com": ("imap.gmail.com", 993),
    "googlemail.com": ("imap.gmail.com", 993),
    "outlook.com": ("outlook.office365.com", 993),
    "hotmail.com": ("outlook.office365.com", 993),
    "live.com": ("outlook.office365.com", 993),
    "icloud.com": ("imap.mail.me.com", 993),
    "me.com": ("imap.mail.me.com", 993),
    "yahoo.com": ("imap.mail.yahoo.com", 993),
}

_workers: dict[int, tuple[threading.Event, threading.Thread]] = {}
_workers_lock = threading.Lock()


class ImapError(Exception):
    """IMAP 业务错误（文件夹打不开、搜索失败等）。"""


def preset_for(email_addr: str) -> tuple[str, int] | None:
    domain = email_addr.rpartition("@")[2].strip().lower()
    return PRESETS.get(domain)


def friendly_error(exc: BaseException) -> str:
    """把底层异常翻译成用户能看懂的中文提示。"""
    raw = str(exc) or exc.__class__.__name__
    low = raw.lower()
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in low:
        return "连接超时，检查服务器地址、端口和网络"
    if isinstance(exc, ssl.SSLError):
        return "SSL 握手失败，检查端口与加密方式（SSL 一般用 993）"
    if isinstance(exc, ConnectionRefusedError):
        return "连接被拒绝，检查服务器地址和端口"
    if isinstance(exc, socket.gaierror):
        return "服务器地址无法解析，检查域名拼写"
    if (
        "authenticationfailed" in low
        or "invalid credentials" in low
        or "login failed" in low
        or ("auth" in low and "fail" in low)
    ):
        return "账号或授权码错误（QQ/163/Gmail 等要填授权码/应用专用密码，不是登录密码）"
    if "unsafe login" in low:
        return "邮箱拒绝登录：请确认已开启 IMAP 服务并使用授权码"
    if "select" in low or "examine" in low or "folder" in low or "mailbox" in low:
        return "打不开文件夹：" + raw
    return raw


# ---------------------------------------------------------------- IMAP 基础操作

def _quote(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _text(data: Any) -> str:
    if not data:
        return ""
    parts: list[str] = []
    for item in data:
        if isinstance(item, (bytes, bytearray)):
            parts.append(bytes(item).decode("utf-8", "replace"))
        elif isinstance(item, str):
            parts.append(item)
        elif isinstance(item, tuple) and item and isinstance(item[0], (bytes, bytearray)):
            parts.append(bytes(item[0]).decode("utf-8", "replace"))
    return " ".join(parts)


def _extract_raw(data: Any) -> bytes | None:
    """从 UID FETCH 的返回里取邮件原始字节（tuple 的第二个元素是 literal）。"""
    if not data:
        return None
    for item in data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
            return bytes(item[1])
    return None


def _send_id(conn: imaplib.IMAP4) -> None:
    # 163/126/yeah 不先发 ID 会在 SELECT 时报 "Unsafe Login"；QQ 也要求先发 ID
    try:
        conn.xatom(
            "ID",
            '("name" "mailcode" "version" "1.0" "vendor" "mailcode" "support-email" "mailcode@localhost")',
        )
    except Exception:
        pass


def close_quiet(conn: Any) -> None:
    if conn is None:
        return
    try:
        conn.logout()
    except Exception:
        try:
            conn.shutdown()
        except Exception:
            pass


def connect(acc: dict[str, Any], timeout: float = 20.0) -> imaplib.IMAP4:
    host = acc["host"]
    port = int(acc["port"])
    security = (acc.get("security") or "ssl").lower()
    if security == "ssl":
        conn: imaplib.IMAP4 = imaplib.IMAP4_SSL(
            host, port, ssl_context=ssl.create_default_context(), timeout=timeout
        )
    else:
        conn = imaplib.IMAP4(host, port, timeout=timeout)
        if security == "starttls":
            conn.starttls(ssl_context=ssl.create_default_context())
    try:
        conn.login(acc.get("username") or acc["email"], acc["password"])
        _send_id(conn)
    except Exception:
        close_quiet(conn)
        raise
    return conn


def _select(conn: imaplib.IMAP4, folder: str) -> str:
    """只读打开文件夹，返回 UIDVALIDITY 字符串。"""
    typ, data = conn.select(_quote(folder or "INBOX"), readonly=True)
    if typ != "OK":
        raise ImapError(f"打不开文件夹 {folder}: {_text(data)}")
    uv = conn.untagged_responses.get("UIDVALIDITY") or []
    validity = ""
    if uv:
        first = uv[0]
        validity = (
            bytes(first).decode("ascii", "ignore") if isinstance(first, (bytes, bytearray)) else str(first)
        )
    return validity.strip()


def test_connection(
    host: str, port: int, security: str, username: str, password: str, folder: str = "INBOX"
) -> str:
    """登录并打开文件夹验证可用性；失败直接抛异常。"""
    acc = {
        "host": host, "port": port, "security": security,
        "username": username, "email": username, "password": password,
    }
    conn = connect(acc, timeout=15)
    try:
        return _select(conn, folder or "INBOX")
    finally:
        close_quiet(conn)


# ---------------------------------------------------------------- 同步核心

def sync_once(conn: imaplib.IMAP4, acc: dict[str, Any]) -> int:
    """增量拉取一次，返回新入库的邮件数。"""
    mailbox_id = int(acc["mailbox_id"])
    validity = _select(conn, acc.get("folder") or "INBOX")
    last_uid = int(acc.get("last_uid") or 0)
    stored_validity = str(acc.get("uidvalidity") or "")

    if validity and stored_validity and validity != stored_validity:
        # UIDVALIDITY 变了说明邮箱 UID 体系重置：清缓存，从头回填
        db.clear_imap_messages(mailbox_id)
        last_uid = 0
        db.update_imap_state(acc["id"], last_uid=0, uidvalidity=validity)
    elif validity and validity != stored_validity:
        db.update_imap_state(acc["id"], uidvalidity=validity)
    validity = validity or stored_validity or "0"

    if last_uid > 0:
        typ, data = conn.uid("search", None, f"UID {last_uid + 1}:*")
        if typ != "OK":
            raise ImapError("搜索新邮件失败: " + _text(data))
        uids = sorted(int(x) for x in _text(data).split() if x.isdigit())
        targets = [u for u in uids if u > last_uid]
    else:
        typ, data = conn.uid("search", None, "ALL")
        if typ != "OK":
            raise ImapError("搜索邮件失败: " + _text(data))
        uids = sorted(int(x) for x in _text(data).split() if x.isdigit())
        backfill = max(1, min(int(acc.get("backfill") or 1), 100))
        targets = uids[-backfill:]

    stored = 0
    newest = last_uid
    for uid in targets:
        typ, data = conn.uid("fetch", str(uid), "(BODY.PEEK[])")
        newest = max(newest, uid)
        if typ != "OK":
            log.warning("imap fetch uid=%s failed: %s", uid, _text(data))
            continue
        raw = _extract_raw(data)
        if not raw:
            continue
        parsed = parse_message(raw)
        new_id = db.insert_message(
            mailbox_id=mailbox_id,
            dedupe_key=f"imap:{validity}:{uid}",
            sender=parsed["sender"],
            sender_name=parsed["sender_name"],
            subject=parsed["subject"],
            body_text=parsed["body_text"],
            body_html=parsed["body_html"],
            code=parsed["code"],
            codes=parsed["codes"],
            link=parsed["link"],
            links=parsed["links"],
            size=parsed["size"],
        )
        if new_id is not None:
            stored += 1
            log.info(
                "imap stored id=%s account=%s uid=%s subject=%r code=%s",
                new_id, acc["id"], uid, parsed["subject"][:60], parsed["code"],
            )

    # 收件箱只收最新邮件：保留最新 keep_latest 封（默认 1），旧的直接清掉
    keep = acc.get("keep_latest")
    keep = 1 if keep is None else int(keep)
    if keep > 0:
        db.trim_mailbox_messages(mailbox_id, keep)

    db.update_imap_state(
        acc["id"], last_uid=newest, uidvalidity=validity, sync_at=time.time(), ok=True
    )
    return stored


# ---------------------------------------------------------------- 后台线程管理

def _account_loop(acc_id: int, stop: threading.Event) -> None:
    conn: imaplib.IMAP4 | None = None
    failures = 0
    while not stop.is_set():
        acc = db.get_imap_account(acc_id)
        if not acc or not acc["enabled"]:
            break
        try:
            if conn is None:
                conn = connect(acc)
            stored = sync_once(conn, acc)
            failures = 0
            if stored:
                log.info("imap account=%s (%s) 同步到 %s 封新邮件", acc_id, acc["email"], stored)
        except Exception as exc:  # noqa: BLE001
            failures += 1
            msg = friendly_error(exc)
            log.warning("imap account=%s 同步失败(%s): %s", acc_id, type(exc).__name__, exc)
            db.update_imap_state(acc_id, sync_at=time.time(), ok=False, error=msg)
            close_quiet(conn)
            conn = None
            stop.wait(min(60.0, 3.0 * failures))
            continue
        stop.wait(max(2.0, float(acc.get("poll_interval") or 5)))
    close_quiet(conn)


def start_worker(acc_id: int) -> None:
    with _workers_lock:
        old = _workers.pop(acc_id, None)
        if old is not None:
            old[0].set()
        stop = threading.Event()
        t = threading.Thread(target=_account_loop, args=(acc_id, stop), name=f"imap-{acc_id}", daemon=True)
        _workers[acc_id] = (stop, t)
    t.start()


def stop_worker(acc_id: int, wait: float = 2.0) -> None:
    with _workers_lock:
        old = _workers.pop(acc_id, None)
    if old is not None:
        old[0].set()
        old[1].join(timeout=wait)


def stop_all() -> None:
    with _workers_lock:
        ids = list(_workers.keys())
    for acc_id in ids:
        stop_worker(acc_id, wait=1.0)


def start_all() -> None:
    for acc in db.list_imap_accounts():
        if acc["enabled"]:
            start_worker(acc["id"])
