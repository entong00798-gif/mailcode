"""一键启动：SMTP 收信服务 + HTTP API/前端。"""
from __future__ import annotations

import logging
import sys

import uvicorn

import config
import db
from api import app
from smtp_server import build_controller


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )
    # aiosmtpd 自带的 mail.log 每个连接都刷屏，压到 WARNING
    logging.getLogger("mail.log").setLevel(logging.WARNING)
    log = logging.getLogger("mailcode")
    db.init_db()

    controller = None
    if config.SMTP_ENABLED:
        controller = build_controller()
        controller.start()
        log.info("SMTP 收信已启动  %s:%s  域名=%s", config.SMTP_HOST, config.SMTP_PORT, ",".join(config.DOMAINS))
    else:
        log.info("SMTP 收信已关闭（MAILCODE_SMTP_ENABLED=0），只跑 HTTP + /api/ingest")
    log.info("HTTP 服务已启动  http://127.0.0.1:%s/  (API 文档 /docs)", config.HTTP_PORT)
    log.info("数据库: %s", config.DB_PATH)
    try:
        uvicorn.run(app, host=config.HTTP_HOST, port=config.HTTP_PORT, log_level="warning")
    finally:
        if controller is not None:
            controller.stop()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        # 自检：配置 + 验证码抽取
        import extract
        samples = [
            ("您的验证码", "尊敬的用户，您的验证码为 482913，5 分钟内有效。", ""),
            ("Your code", "Your verification code is A1B2C3. It expires in 10 minutes.", ""),
            ("登录提醒", "<div>验证码：<b>7391</b>，请勿泄露</div>", "<div>验证码：<b>7391</b>，请勿泄露</div>"),
            ("Verify", "Click https://example.com/verify?token=abc123 to confirm your email. Code: 204815", ""),
        ]
        for subj, txt, html in samples:
            print(subj, "->", extract.extract(subj, txt, html)["code"], extract.extract(subj, txt, html)["link"])
        sys.exit(0)
    main()
