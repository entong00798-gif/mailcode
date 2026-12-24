"""本地联调：往本机 SMTP 发几封模拟验证邮件。

用法:
    python send_test.py <收件地址> [smtp_host] [smtp_port]
"""
from __future__ import annotations

import smtplib
import sys
import time
from email.message import EmailMessage
from email.utils import make_msgid

SAMPLES = [
    (
        "【Example】您的注册验证码",
        "尊敬的用户：\n\n您正在注册 Example 账号，验证码为 482913，5 分钟内有效。\n请勿将验证码泄露给他人。\n\n— Example 团队",
        "<div style='font-family:sans-serif'><p>尊敬的用户：</p><p>您正在注册 Example 账号，验证码为 <b style='font-size:22px'>482913</b>，5 分钟内有效。</p></div>",
    ),
    (
        "Your Example verification code",
        "Hi there,\n\nYour verification code is K7M2QX. It expires in 10 minutes.\n\nIf you didn't request this, ignore this email.",
        None,
    ),
    (
        "Confirm your email address",
        "Welcome! Please confirm your email by clicking the link below:\n\nhttps://example.com/verify?token=abc123def456\n\nThanks,\nExample Team",
        "<p>Welcome! <a href='https://example.com/verify?token=abc123def456'>Confirm your email</a></p>",
    ),
]


def build(subject: str, text: str, html: str | None, to: str, idx: int) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = "Example 通知 <no-reply@example.com>"
    msg["To"] = to
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain="example.com")
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


def main() -> None:
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    to = sys.argv[1]
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 2525
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        for i, (subject, text, html) in enumerate(SAMPLES):
            smtp.send_message(build(subject, text, html, to, i))
            print(f"[{i + 1}/{len(SAMPLES)}] sent: {subject} -> {to}")
            time.sleep(0.3)


if __name__ == "__main__":
    main()
