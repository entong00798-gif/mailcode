"""验证码 / 验证链接抽取。"""
from __future__ import annotations

import html as _html
import re

_SCRIPT = re.compile(r"(?is)<(script|style|head|noscript)[^>]*>.*?</\1>")
_TAG_BREAK = re.compile(
    r"(?i)<(?:br\s*/?|/p|/div|/tr|/li|/h[1-6]|/table|/section|/article|/blockquote|/pre)>"
)
_TAG = re.compile(r"(?s)<[^>]+>")
_WS = re.compile(r"[ \t\r\f\v\u00a0\u200b\u3000]+")
_NL = re.compile(r"\n\s*\n+")


def html_to_text(h: str) -> str:
    """HTML 转纯文本（保留段落换行）。"""
    if not h:
        return ""
    h = _SCRIPT.sub(" ", h)
    h = _TAG_BREAK.sub("\n", h)
    h = _TAG.sub(" ", h)
    t = _html.unescape(h)
    t = _WS.sub(" ", t)
    t = _NL.sub("\n", t)
    return t.strip()


_HREF = re.compile(r"""(?is)<a\b[^>]*?href\s*=\s*["']([^"']+)["']""")
_URL = re.compile(r"""https?://[^\s<>"'）)\]】,;]+""")
_LINK_HINT = re.compile(
    r"(?i)(verify|verification|confirm|confirmation|activation|activate|validate|"
    r"token|auth|signup|sign[-_]?up|register|unlock|reset|magic|email|account|link)"
)


def extract_links(html_src: str, plain_text: str) -> list[str]:
    """抽取验证/激活类链接，命中关键词的排前面。"""
    urls: list[str] = []
    for m in _HREF.finditer(html_src or ""):
        urls.append(_html.unescape(m.group(1)))
    for m in _URL.finditer(plain_text or ""):
        urls.append(m.group(0))
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        u = u.strip().rstrip(".,;:!?)]}\"'")
        if not u.lower().startswith(("http://", "https://")):
            continue
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
    hinted = [u for u in out if _LINK_HINT.search(u)]
    return hinted + [u for u in out if u not in hinted]


# (权重, 正则)。捕获组 1 为候选验证码。
_PATTERNS: list[tuple[float, bool, re.Pattern[str]]] = [
    # 中文关键词在前：验证码：123456 / 验证码为 123456 / 动态码是 A1B2C3
    (
        0.96,
        True,
        re.compile(
            r"(?:验证码|校验码|确认码|动态码|安全码|激活码|认证码|登录码|短信码|一次性密码)"
            r"\s*(?:为|是|:|：)?\s*((?:\d{3}[-–— ]\d{3})|[A-Za-z0-9]{4,8})(?![A-Za-z0-9])"
        ),
    ),
    # 中文关键词在后：123456 是您的验证码
    (
        0.96,
        True,
        re.compile(
            r"(?<![A-Za-z0-9])((?:\d{3}[-–— ]\d{3})|[A-Za-z0-9]{4,8})\s*(?:是|为)\s*(?:您的|你的)?\s*"
            r"(?:验证码|校验码|确认码|动态码|安全码|激活码|认证码|登录码)"
        ),
    ),
    # 英文关键词在前：code: 123456 / verification code is 123456 / OTP 654321
    (
        0.94,
        True,
        re.compile(
            r"(?:verification\s+code|verify\s+code|confirmation\s+code|security\s+code|"
            r"login\s+code|one[-\s]?time\s+(?:code|password|passcode|pin)|otp|passcode|"
            r"pin\s+code|auth(?:entication)?\s+code|code)"
            r"\s*(?:is|was|:|=|-|：)?\s*((?:\d{3}[-–— ]\d{3})|[A-Za-z0-9]{4,8})(?![A-Za-z0-9])",
            re.I,
        ),
    ),
    # 英文关键词在后：123456 is your verification code
    (
        0.92,
        True,
        re.compile(
            r"(?<![A-Za-z0-9])([A-Za-z0-9]{4,8})\s+(?:is\s+)?(?:your|the)\s+"
            r"(?:[A-Za-z]+\s+){0,3}?(?:code|otp|passcode|pin|password)\b",
            re.I,
        ),
    ),
    # 中文关键词附近 24 字符内的纯数字：验证码已发送至您的邮箱 123456
    (
        0.90,
        True,
        re.compile(
            r"(?:验证码|校验码|确认码|动态码|安全码|激活码|认证码)[^\n]{0,24}?"
            r"(?<![A-Za-z0-9])(\d{3}[-–— ]\d{3}|\d{4,8})(?![A-Za-z0-9])"
        ),
    ),
    # 兜底：带连字符的 6 位数字（如 994-009 / WhatsApp 格式）
    (0.66, False, re.compile(r"(?<![\d])(\d{3}[-–—]\d{3})(?![\d])")),
    # 兜底：独立 6 位数字
    (0.62, False, re.compile(r"(?<![\d])(\d{6})(?![\d])")),
    # 兜底：独立的大写字母+数字混合串（如 A1B2C3 / K7M2QX）
    (
        0.55,
        False,
        re.compile(r"(?<![A-Za-z0-9])((?=[A-Z0-9]*[A-Z])(?=[A-Z0-9]*\d)[A-Z0-9]{5,8})(?![A-Za-z0-9])"),
    ),
]

_YEAR = re.compile(r"^(?:19|20)\d{2}$")
# 带分隔符的 6 位验证码（WhatsApp 风格 994-009 / 123 456），统一去掉分隔符
_SPLIT6 = re.compile(r"^\d{3}[-–— ]\d{3}$")
_BAD_TOKENS = {
    "HTTP", "HTTPS", "EMAIL", "LOGIN", "CLICK", "HERE", "CODE", "YOUR", "THIS",
    "LINK", "USER", "PASS", "SIGNUP", "VERIFY", "ACCOUNT", "WELCOME", "PLEASE",
    "TEAM", "SUPPORT", "SECURE", "SECURITY", "NOTICE", "ALERT", "OFFER", "ORDER",
}


def _acceptable(code: str, keyword_based: bool) -> bool:
    if not (4 <= len(code) <= 8):
        return False
    if not any(ch.isdigit() for ch in code):
        return False
    if code.isdigit() and _YEAR.match(code):
        return False
    if not keyword_based:
        # 无关键词上下文时，4 位纯数字误报太高，直接丢掉
        if code.isdigit() and len(code) == 4:
            return False
        if code.isalpha():
            return False
    if code.upper() in _BAD_TOKENS:
        return False
    return True


def extract_codes(*texts: str) -> list[str]:
    """从若干文本片段里抽取验证码，按可信度从高到低返回（最多 5 个）。"""
    best: dict[str, tuple[float, int]] = {}
    for text in texts:
        if not text:
            continue
        for score, keyword_based, pat in _PATTERNS:
            for m in pat.finditer(text):
                code = m.group(1).strip()
                if _SPLIT6.match(code):
                    code = re.sub(r"[-–— ]", "", code)
                if not _acceptable(code, keyword_based):
                    continue
                prev = best.get(code)
                if prev is None or score > prev[0]:
                    best[code] = (score, m.start())
    ordered = sorted(best.items(), key=lambda kv: (-kv[1][0], kv[1][1]))
    return [c for c, _ in ordered[:5]]


def extract(subject: str, plain_text: str, html_src: str = "") -> dict:
    """一次性返回 codes / link / 用于展示的纯文本。"""
    html_text = html_to_text(html_src) if html_src else ""
    codes = extract_codes(subject or "", plain_text or "", html_text)
    links = extract_links(html_src or "", plain_text or "")
    return {
        "codes": codes,
        "code": codes[0] if codes else None,
        "links": links[:5],
        "link": links[0] if links else None,
        "html_text": html_text,
    }
