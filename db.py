"""SQLite 存储层（线程安全，WAL 模式）。"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any

import config

_local = threading.local()
_write_lock = threading.RLock()
# 收信通知：长轮询接口靠它即时唤醒
COND = threading.Condition()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS mailboxes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    address     TEXT NOT NULL UNIQUE,
    token       TEXT NOT NULL UNIQUE,
    created_at  REAL NOT NULL,
    expires_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id  INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    dedupe_key  TEXT NOT NULL,
    sender      TEXT,
    sender_name TEXT,
    subject     TEXT,
    body_text   TEXT,
    body_html   TEXT,
    code        TEXT,
    codes       TEXT,
    link        TEXT,
    links       TEXT,
    size        INTEGER DEFAULT 0,
    created_at  REAL NOT NULL,
    UNIQUE(mailbox_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox ON messages(mailbox_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_mailboxes_expires ON mailboxes(expires_at);
CREATE TABLE IF NOT EXISTS share_links (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    slug         TEXT NOT NULL UNIQUE,
    mailbox_id   INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    label        TEXT DEFAULT '',
    expires_at   REAL NOT NULL DEFAULT 0,
    views        INTEGER NOT NULL DEFAULT 0,
    last_view_at REAL NOT NULL DEFAULT 0,
    created_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_share_links_mailbox ON share_links(mailbox_id);
CREATE TABLE IF NOT EXISTS imap_accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    mailbox_id    INTEGER NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    name          TEXT DEFAULT '',
    email         TEXT NOT NULL UNIQUE,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL DEFAULT 993,
    security      TEXT NOT NULL DEFAULT 'ssl',
    username      TEXT NOT NULL,
    password      TEXT NOT NULL,
    folder        TEXT NOT NULL DEFAULT 'INBOX',
    poll_interval INTEGER NOT NULL DEFAULT 5,
    backfill      INTEGER NOT NULL DEFAULT 1,
    keep_latest   INTEGER NOT NULL DEFAULT 1,
    enabled       INTEGER NOT NULL DEFAULT 1,
    last_uid      INTEGER NOT NULL DEFAULT 0,
    uidvalidity   TEXT DEFAULT '',
    last_sync_at  REAL DEFAULT 0,
    last_ok_at    REAL DEFAULT 0,
    last_error    TEXT DEFAULT '',
    created_at    REAL NOT NULL
);
"""


def _conn() -> sqlite3.Connection:
    c = getattr(_local, "conn", None)
    if c is None:
        os.makedirs(os.path.dirname(config.DB_PATH), exist_ok=True)
        c = sqlite3.connect(config.DB_PATH, timeout=30, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA busy_timeout=30000")
        _local.conn = c
    return c


def init_db() -> None:
    with _write_lock:
        c = _conn()
        c.executescript(_SCHEMA)
        _migrate(c)
        c.commit()


def _migrate(c: sqlite3.Connection) -> None:
    """老库平滑升级：缺列就补；已下线的邮箱池列顺手清掉。"""
    cols = {r["name"] for r in c.execute("PRAGMA table_info(imap_accounts)")}
    if "keep_latest" not in cols:
        c.execute("ALTER TABLE imap_accounts ADD COLUMN keep_latest INTEGER NOT NULL DEFAULT 1")
    for old in ("in_pool", "last_claimed_at", "claim_count"):
        if old in cols:
            try:
                c.execute(f"ALTER TABLE imap_accounts DROP COLUMN {old}")
            except sqlite3.OperationalError:
                pass


def _row(r: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(r) if r is not None else None


# ---------------------------------------------------------------- mailboxes

def create_mailbox(address: str, token: str, ttl: int) -> dict[str, Any]:
    """新建邮箱。若同地址还留着过期记录（清理线程尚未扫到），先清掉再建，避免 UNIQUE 冲突。"""
    now = time.time()
    expires = now + ttl
    with _write_lock:
        c = _conn()
        old = c.execute("SELECT id FROM mailboxes WHERE address=?", (address,)).fetchone()
        if old:
            c.execute("DELETE FROM messages WHERE mailbox_id=?", (old["id"],))
            c.execute("DELETE FROM mailboxes WHERE id=?", (old["id"],))
        cur = c.execute(
            "INSERT INTO mailboxes(address, token, created_at, expires_at) VALUES(?,?,?,?)",
            (address, token, now, expires),
        )
        c.commit()
    return {"id": cur.lastrowid, "address": address, "token": token,
            "created_at": now, "expires_at": expires}


def get_mailbox_by_token(token: str) -> dict[str, Any] | None:
    return _row(_conn().execute("SELECT * FROM mailboxes WHERE token=?", (token,)).fetchone())


def get_mailbox_by_address(address: str) -> dict[str, Any] | None:
    return _row(_conn().execute("SELECT * FROM mailboxes WHERE address=?", (address,)).fetchone())


def get_mailbox_by_id(mailbox_id: int) -> dict[str, Any] | None:
    return _row(_conn().execute("SELECT * FROM mailboxes WHERE id=?", (mailbox_id,)).fetchone())


def extend_mailbox(mailbox_id: int, ttl: int) -> float:
    """把邮箱有效期至少延长到 now+ttl（只延长不缩短）。"""
    new_exp = time.time() + ttl
    with _write_lock:
        c = _conn()
        c.execute(
            "UPDATE mailboxes SET expires_at=MAX(expires_at, ?) WHERE id=?", (new_exp, mailbox_id)
        )
        c.commit()
        row = c.execute("SELECT expires_at FROM mailboxes WHERE id=?", (mailbox_id,)).fetchone()
    return float(row["expires_at"]) if row else new_exp


def ensure_mailbox(address: str, token_factory, ttl: int) -> dict[str, Any] | None:
    """收信时调用：邮箱不存在就自动建（catch-all），过期就重建。"""
    now = time.time()
    with _write_lock:
        c = _conn()
        mb = _row(c.execute("SELECT * FROM mailboxes WHERE address=?", (address,)).fetchone())
        if mb and mb["expires_at"] > now:
            return mb
        if mb:
            c.execute("DELETE FROM mailboxes WHERE id=?", (mb["id"],))
        token = token_factory()
        expires = now + ttl
        cur = c.execute(
            "INSERT INTO mailboxes(address, token, created_at, expires_at) VALUES(?,?,?,?)",
            (address, token, now, expires),
        )
        c.commit()
    return {"id": cur.lastrowid, "address": address, "token": token,
            "created_at": now, "expires_at": expires}


def delete_mailbox(mailbox_id: int) -> None:
    with _write_lock:
        c = _conn()
        c.execute("DELETE FROM messages WHERE mailbox_id=?", (mailbox_id,))
        c.execute("DELETE FROM mailboxes WHERE id=?", (mailbox_id,))
        c.commit()


def purge_expired() -> int:
    now = time.time()
    with _write_lock:
        c = _conn()
        ids = [r["id"] for r in c.execute("SELECT id FROM mailboxes WHERE expires_at<=?", (now,))]
        if ids:
            q = ",".join("?" * len(ids))
            c.execute(f"DELETE FROM messages WHERE mailbox_id IN ({q})", ids)
            c.execute(f"DELETE FROM mailboxes WHERE id IN ({q})", ids)
            c.commit()
    return len(ids)


# ---------------------------------------------------------------- messages

def insert_message(
    mailbox_id: int,
    dedupe_key: str,
    sender: str,
    sender_name: str,
    subject: str,
    body_text: str,
    body_html: str,
    code: str | None,
    codes: list[str],
    link: str | None,
    links: list[str],
    size: int,
) -> int | None:
    """写入一封邮件；重复（dedupe_key 相同）返回 None。"""
    now = time.time()
    with _write_lock:
        c = _conn()
        try:
            cur = c.execute(
                "INSERT INTO messages(mailbox_id, dedupe_key, sender, sender_name, subject,"
                " body_text, body_html, code, codes, link, links, size, created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    mailbox_id, dedupe_key, sender, sender_name, subject, body_text, body_html,
                    code, json.dumps(codes, ensure_ascii=False), link,
                    json.dumps(links, ensure_ascii=False), size, now,
                ),
            )
            # 超出上限时丢最旧的
            c.execute(
                "DELETE FROM messages WHERE mailbox_id=? AND id NOT IN"
                " (SELECT id FROM messages WHERE mailbox_id=? ORDER BY id DESC LIMIT ?)",
                (mailbox_id, mailbox_id, config.MAX_MESSAGES_PER_MAILBOX),
            )
            c.commit()
        except sqlite3.IntegrityError:
            # 重复邮件：必须回滚，否则该连接会一直持有写事务锁
            c.rollback()
            return None
    with COND:
        COND.notify_all()
    return cur.lastrowid


def _msg_summary(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d["codes"] = json.loads(d.get("codes") or "[]")
    d["links"] = json.loads(d.get("links") or "[]")
    body = (d.get("body_text") or "").strip()
    d["preview"] = " ".join(body.split())[:160]
    d.pop("body_text", None)
    d.pop("body_html", None)
    return d


def list_messages(mailbox_id: int, since_id: int = 0, limit: int = 50) -> list[dict[str, Any]]:
    rows = _conn().execute(
        "SELECT id, mailbox_id, sender, sender_name, subject, code, codes, link, links, size,"
        " created_at, body_text FROM messages WHERE mailbox_id=? AND id>?"
        " ORDER BY id DESC LIMIT ?",
        (mailbox_id, since_id, limit),
    ).fetchall()
    return [_msg_summary(r) for r in rows]


def get_message(mailbox_id: int, message_id: int) -> dict[str, Any] | None:
    r = _conn().execute(
        "SELECT * FROM messages WHERE mailbox_id=? AND id=?", (mailbox_id, message_id)
    ).fetchone()
    if r is None:
        return None
    d = dict(r)
    d["codes"] = json.loads(d.get("codes") or "[]")
    d["links"] = json.loads(d.get("links") or "[]")
    return d


def latest_code(mailbox_id: int, since_id: int = 0) -> dict[str, Any] | None:
    r = _conn().execute(
        "SELECT id, sender, sender_name, subject, code, codes, link, links, created_at"
        " FROM messages WHERE mailbox_id=? AND id>? AND code IS NOT NULL AND code<>''"
        " ORDER BY id DESC LIMIT 1",
        (mailbox_id, since_id),
    ).fetchone()
    if r is None:
        return None
    d = dict(r)
    d["codes"] = json.loads(d.get("codes") or "[]")
    d["links"] = json.loads(d.get("links") or "[]")
    return d


def count_messages(mailbox_id: int) -> int:
    r = _conn().execute("SELECT COUNT(*) AS n FROM messages WHERE mailbox_id=?", (mailbox_id,)).fetchone()
    return int(r["n"]) if r else 0


# ---------------------------------------------------------------- imap accounts

_IMAP_WRITABLE = {
    "name", "host", "port", "security", "username", "password", "folder",
    "poll_interval", "backfill", "keep_latest", "enabled",
}


def create_imap_account(
    mailbox_id: int, name: str, email: str, host: str, port: int, security: str,
    username: str, password: str, folder: str, poll_interval: int, backfill: int,
    keep_latest: int = 1,
) -> dict[str, Any]:
    now = time.time()
    with _write_lock:
        c = _conn()
        cur = c.execute(
            "INSERT INTO imap_accounts(mailbox_id, name, email, host, port, security, username,"
            " password, folder, poll_interval, backfill, keep_latest, enabled, created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?)",
            (mailbox_id, name, email, host, port, security, username, password, folder,
             poll_interval, backfill, keep_latest, now),
        )
        c.commit()
        row = c.execute("SELECT * FROM imap_accounts WHERE id=?", (cur.lastrowid,)).fetchone()
    return dict(row)


def get_imap_account(acc_id: int) -> dict[str, Any] | None:
    return _row(_conn().execute("SELECT * FROM imap_accounts WHERE id=?", (acc_id,)).fetchone())


def get_imap_account_by_email(email: str) -> dict[str, Any] | None:
    return _row(_conn().execute("SELECT * FROM imap_accounts WHERE email=?", (email,)).fetchone())


def get_imap_account_by_mailbox(mailbox_id: int) -> dict[str, Any] | None:
    return _row(
        _conn().execute("SELECT * FROM imap_accounts WHERE mailbox_id=?", (mailbox_id,)).fetchone()
    )


def list_imap_accounts() -> list[dict[str, Any]]:
    rows = _conn().execute("SELECT * FROM imap_accounts ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def update_imap_account(acc_id: int, fields: dict[str, Any]) -> dict[str, Any] | None:
    clean = {k: v for k, v in fields.items() if k in _IMAP_WRITABLE}
    with _write_lock:
        c = _conn()
        if clean:
            sets = ", ".join(f"{k}=?" for k in clean)
            c.execute(f"UPDATE imap_accounts SET {sets} WHERE id=?", (*clean.values(), acc_id))
            c.commit()
        row = c.execute("SELECT * FROM imap_accounts WHERE id=?", (acc_id,)).fetchone()
    return dict(row) if row else None


def delete_imap_account(acc_id: int) -> bool:
    """删除绑定账号，同时清掉它对应的邮箱与缓存邮件（外键级联）。"""
    acc = get_imap_account(acc_id)
    if not acc:
        return False
    delete_mailbox(acc["mailbox_id"])
    return True


def update_imap_state(
    acc_id: int, *, last_uid: int | None = None, uidvalidity: str | None = None,
    sync_at: float | None = None, ok: bool | None = None, error: str | None = None,
) -> None:
    sets: list[str] = []
    args: list[Any] = []
    if last_uid is not None:
        sets.append("last_uid=?")
        args.append(int(last_uid))
    if uidvalidity is not None:
        sets.append("uidvalidity=?")
        args.append(str(uidvalidity))
    if sync_at is not None:
        sets.append("last_sync_at=?")
        args.append(float(sync_at))
    if ok is True:
        sets.append("last_ok_at=?")
        args.append(time.time())
        sets.append("last_error=''")
    elif ok is False:
        sets.append("last_error=?")
        args.append(str(error or "同步失败")[:500])
    if not sets:
        return
    with _write_lock:
        c = _conn()
        c.execute(f"UPDATE imap_accounts SET {', '.join(sets)} WHERE id=?", (*args, acc_id))
        c.commit()


def clear_imap_messages(mailbox_id: int) -> int:
    """清空某邮箱里通过 IMAP 同步来的缓存邮件。"""
    with _write_lock:
        c = _conn()
        cur = c.execute(
            "DELETE FROM messages WHERE mailbox_id=? AND dedupe_key LIKE 'imap:%'", (mailbox_id,)
        )
        c.commit()
    return cur.rowcount


def trim_mailbox_messages(mailbox_id: int, keep: int) -> int:
    """只保留该邮箱最新的 keep 封邮件，其余删掉（收件箱只收最新邮件）。"""
    keep = max(0, int(keep))
    if keep <= 0:
        return 0
    with _write_lock:
        c = _conn()
        cur = c.execute(
            "DELETE FROM messages WHERE mailbox_id=? AND id NOT IN"
            " (SELECT id FROM messages WHERE mailbox_id=? ORDER BY id DESC LIMIT ?)",
            (mailbox_id, mailbox_id, keep),
        )
        c.commit()
    return cur.rowcount


# ---------------------------------------------------------------- share links

def create_share_link(mailbox_id: int, slug: str, label: str, expires_at: float) -> dict[str, Any]:
    now = time.time()
    with _write_lock:
        c = _conn()
        cur = c.execute(
            "INSERT INTO share_links(slug, mailbox_id, label, expires_at, created_at) VALUES(?,?,?,?,?)",
            (slug, mailbox_id, label, float(expires_at or 0), now),
        )
        c.commit()
        row = c.execute("SELECT * FROM share_links WHERE id=?", (cur.lastrowid,)).fetchone()
    return dict(row)


def get_share_link(slug: str) -> dict[str, Any] | None:
    return _row(_conn().execute("SELECT * FROM share_links WHERE slug=?", (slug,)).fetchone())


def get_share_link_by_id(link_id: int) -> dict[str, Any] | None:
    return _row(_conn().execute("SELECT * FROM share_links WHERE id=?", (link_id,)).fetchone())


def list_share_links(mailbox_id: int) -> list[dict[str, Any]]:
    rows = _conn().execute(
        "SELECT * FROM share_links WHERE mailbox_id=? ORDER BY id DESC", (mailbox_id,)
    ).fetchall()
    return [dict(r) for r in rows]


def delete_share_link(mailbox_id: int, link_id: int) -> bool:
    with _write_lock:
        c = _conn()
        cur = c.execute("DELETE FROM share_links WHERE id=? AND mailbox_id=?", (link_id, mailbox_id))
        c.commit()
    return cur.rowcount > 0


def touch_share_link(link_id: int) -> None:
    with _write_lock:
        c = _conn()
        c.execute("UPDATE share_links SET views=views+1, last_view_at=? WHERE id=?", (time.time(), link_id))
        c.commit()
