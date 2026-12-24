# MailCode 容器镜像（适合 Altair / Railway / Fly.io 等只能暴露 HTTP 的 PaaS）
# 这些平台收不到 25 端口的公网邮件，所以这里关闭内置 SMTP，只跑 HTTP + /api/ingest，
# 邮件由 Cloudflare Email Routing + deploy/cloudflare-worker.js 转发进来。
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# 端口不写死：config.py 按 MAILCODE_HTTP_PORT > 平台注入的 PORT > 8000 取值
ENV MAILCODE_HTTP_HOST=0.0.0.0 \
    MAILCODE_SMTP_ENABLED=0 \
    MAILCODE_DB=/data/mailcode.db \
    MAILCODE_DOMAINS=mail.example.com,gmail.com

# 平台若提供持久卷，把它挂到 /data，SQLite 数据才不会随容器重建丢失
VOLUME ["/data"]

EXPOSE 8000

CMD ["python", "run.py"]
