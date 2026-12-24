// Cloudflare Email Worker：把 catch-all 收到的邮件原样转发给 MailCode 的 /api/ingest
//
// 部署步骤（Cloudflare Dashboard）：
//   1. 域名接入 Cloudflare → 左侧 Email Routing → 启用（自动写入 MX 记录）
//   2. Email Routing → Email Workers → Create Worker，粘贴本文件全部内容并 Deploy
//   3. 该 Worker → Settings → Variables and Secrets，添加：
//        INGEST_URL      = https://你的-mailcode-公网地址/api/ingest
//        INGEST_KEY      = 与 MailCode 的 MAILCODE_INGEST_KEY 完全相同（类型选 Secret）
//        ALLOWED_DOMAINS = mail.example.com（多个用英文逗号分隔；留空表示不限制）
//   4. Email Routing → Routing rules → Catch-all address → Edit
//        Action: Send to a Worker → 选刚建的 Worker → Save
//
// 之后任何发往 任意前缀@你的域名 的邮件都会被 POST 给 MailCode，
// MailCode 按收件地址自动建/复用邮箱并抽取验证码，顾客的接码链接立刻能刷到。

function toBase64(buf) {
  const bytes = new Uint8Array(buf);
  const chunk = 0x8000;
  let bin = "";
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export default {
  async email(message, env, ctx) {
    const to = String(message.to || "").trim().toLowerCase();
    const domain = to.split("@").pop();

    const allowed = String(env.ALLOWED_DOMAINS || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (allowed.length && !allowed.includes(domain)) {
      message.setReject("Recipient domain not served here");
      return;
    }

    // 原封不动取 RFC822 字节，base64 后交给 MailCode 自己解析（保留编码/附件/HTML）
    const raw = await new Response(message.raw).arrayBuffer();
    const payload = {
      to: to,
      mail_from: String(message.from || ""),
      raw_b64: toBase64(raw),
    };

    const resp = await fetch(env.INGEST_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-ingest-key": env.INGEST_KEY || "",
      },
      body: JSON.stringify(payload),
    });

    if (!resp.ok) {
      const text = (await resp.text()).slice(0, 200);
      // 抛错让 Cloudflare 把这次投递记为失败，发件方 MTA 会重试
      throw new Error("MailCode ingest failed: " + resp.status + " " + text);
    }
  },
};
