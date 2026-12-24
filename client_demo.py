"""程序化接码示例：创建邮箱 → 长轮询等验证码 → 打印。

用法:
    python client_demo.py [http://127.0.0.1:8000]
"""
from __future__ import annotations

import json
import sys
import urllib.request

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")


def _call(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.loads(r.read())


def main() -> None:
    mb = _call("POST", "/api/mailboxes", {"ttl": 900})
    print("邮箱地址:", mb["address"])
    print("token   :", mb["token"])
    print("有效期  :", mb["ttl"], "秒")
    print("等待验证码（最多 30 秒，可 Ctrl+C 退出）...")
    res = _call("GET", f"/api/mailboxes/{mb['token']}/code?wait=30")
    if res.get("found"):
        print("收到验证码:", res["code"])
        print("来自:", res.get("sender_name") or res.get("sender"), "| 主题:", res.get("subject"))
        if res.get("link"):
            print("验证链接:", res["link"])
    else:
        print("30 秒内没有收到带验证码的邮件")


if __name__ == "__main__":
    main()
