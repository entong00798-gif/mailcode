"""内收 SMTP 服务：全域名 catch-all 收信 → 解析 → 抽验证码 → 入库。"""
from __future__ import annotations

import asyncio
import email
import hashlib
import logging
import re
import secrets
import time
from email import policy
from email.utils import parseaddr

from aiosmtpd.controller import Controller

import config
import db
import extract

log = logging.getLogger("mailcode.smtp")

# 收信侧允许的 local part（含 + 标签）
_INBOUND_LOCAL_RE = re.compile(r"^[a-z0-9][a-z0-9._+\-]{0,63}$")


def _decode_part(part) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            return ""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_message(raw: bytes) -> dict:
    """把原始 RFC822 邮件解析成结构化字段 + 验证码。"""
    msg = email.message_from_bytes(raw, policy=policy.default)
    subject = str(msg.get("Subject") or "").strip()
    from_header = str(msg.get("From") or "")
    sender_name, sender_addr = parseaddr(from_header)
    message_id = str(msg.get("Message-ID") or "").strip()

    plain_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            ctype = part.get_content_type()
            if ctype == "text/plain":
                plain_parts.append(_decode_part(part))
            elif ctype == "text/html":
                html_parts.append(_decode_part(part))
    else:
        ctype = msg.get_content_type()
        if ctype == "text/html":
            html_parts.append(_decode_part(msg))
        else:
            plain_parts.append(_decode_part(msg))

    plain_text = "\n".join(p.strip() for p in plain_parts if p and p.strip())
    body_html = "\n".join(h for h in html_parts if h)

    ex = extract.extract(subject, plain_text, body_html)
    if not plain_text and ex["html_text"]:
        plain_text = ex["html_text"]

    return {
        "subject": subject,
        "from_header": from_header,
        "sender_name": sender_name.strip(),
        "sender": sender_addr.strip().lower() or from_header.strip(),
        "message_id": message_id,
        "body_text": plain_text[:200_000],
        "body_html": body_html[:500_000],
        "code": ex["code"],
        "codes": ex["codes"],
        "link": ex["link"],
        "links": ex["links"],
        "size": len(raw),
    }


def _token() -> str:
    return secrets.token_urlsafe(24)


def process_incoming(mail_from: str, rcpt_tos: list[str], raw: bytes) -> int:
    """同步处理一封入站邮件，返回实际入库的份数。"""
    parsed = parse_message(raw)
    stored = 0
    for addr in rcpt_tos:
        addr = addr.strip().lower()
        local, _, domain = addr.rpartition("@")
        if domain not in config.DOMAIN_SET or not _INBOUND_LOCAL_RE.match(local):
            continue
        mb = db.ensure_mailbox(addr, _token, config.DEFAULT_TTL)
        if not mb:
            continue
        dedupe = parsed["message_id"] or hashlib.sha1(
            raw + b"|" + addr.encode("utf-8", "replace")
        ).hexdigest()
        new_id = db.insert_message(
            mailbox_id=mb["id"],
            dedupe_key=dedupe,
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
                "stored id=%s to=%s from=%s subject=%r code=%s",
                new_id, addr, parsed["sender"], parsed["subject"][:60], parsed["code"],
            )
        else:
            log.info("duplicate skipped to=%s msgid=%s", addr, parsed["message_id"] or "-")
    return stored


class MailHandler:
    """aiosmtpd 回调。"""

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        addr = address.strip().lower().strip("<>")
        _, _, domain = addr.rpartition("@")
        if domain not in config.DOMAIN_SET:
            return "550 5.1.1 Recipient domain not served here"
        envelope.rcpt_tos.append(addr)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        raw = envelope.content
        if isinstance(raw, str):
            raw = raw.encode("utf-8", "replace")
        if len(raw) > config.MAX_MESSAGE_BYTES:
            return "552 5.3.4 Message size exceeds fixed maximum message size"
        rcpts = [str(r).strip().lower() for r in envelope.rcpt_tos]
        if not rcpts:
            return "554 5.5.1 No valid recipients"
        try:
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(
                None, process_incoming, str(envelope.mail_from or ""), rcpts, raw
            )
        except Exception:
            log.exception("failed to process incoming message from=%s to=%s", envelope.mail_from, rcpts)
            return "451 4.3.0 Temporary processing failure, try again later"
        return "250 OK: message accepted"


def build_controller() -> Controller:
    # hostname="" 表示监听全部网卡；aiosmtpd 启动自检会自动连 localhost，
    # 避免 Windows 下直连 0.0.0.0 触发 WinError 10049。
    host = config.SMTP_HOST
    if host in ("0.0.0.0", "::", "*"):
        host = ""
    return Controller(
        MailHandler(),
        hostname=host,
        port=config.SMTP_PORT,
        server_hostname=config.SMTP_HOSTNAME,
        ident=config.SMTP_HOSTNAME,
    )
