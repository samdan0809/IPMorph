"""Telegram Bot 推送插件。"""

import html
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"
TOKEN_RE = re.compile(r"^[0-9]{5,}:[A-Za-z0-9_-]{10,}$")
CHAT_ID_RE = re.compile(r"^(@[A-Za-z][A-Za-z0-9_]{3,}|-?[0-9]{1,20})$")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def build_title(ctx, config):
    title = str(config.get("title") or "").strip()
    if title:
        return truncate(title, 120)
    old_ip = str(ctx.get("old_ip") or "").strip()
    ip = str(ctx.get("ip") or "").strip()
    if old_ip and old_ip != ip:
        return "公网 IP 变化：" + old_ip + " → " + ip
    return "公网 IP 变更通知：" + (ip or "未知")


def build_content(ctx):
    old_ip = str(ctx.get("old_ip") or "").strip()
    ip = str(ctx.get("ip") or "").strip()
    lines = []
    if old_ip and old_ip != ip:
        lines.append("旧 IP：" + old_ip)
    lines.append("当前 IP：" + (ip or "未知"))
    lines.append("时间：" + str(ctx.get("timestamp") or ""))
    provider = str(ctx.get("provider") or "").strip()
    if provider:
        lines.append("探测接口：" + provider)
    trigger = str(ctx.get("trigger") or "").strip()
    trigger_names = {"monitor": "定时监听", "install": "安装后自动触发", "manual": "手动运行"}
    if trigger:
        lines.append("触发方式：" + trigger_names.get(trigger, trigger))
    return "\n".join(lines)


def http_request(req):
    try:
        with urlopen(req, timeout=12) as resp:
            status = resp.getcode()
            raw = resp.read(128 * 1024)
            return int(status or 0), raw.decode("utf-8", errors="replace")
    except HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(64 * 1024)
        except Exception:
            raw = b""
        return int(exc.code or 0), raw.decode("utf-8", errors="replace")
    except URLError as exc:
        raise RuntimeError("无法连接 Telegram API（国内网络可能无法直连 api.telegram.org）：" + truncate(str(exc.reason), 140))
    except Exception as exc:
        raise RuntimeError("请求 Telegram API 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_json(text):
    try:
        data = json.loads(text)
    except Exception:
        raise RuntimeError("Telegram API 返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("Telegram API 返回格式异常")
    return data


def escape_html(text):
    return html.escape(str(text or ""), quote=False)


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        token = str(config.get("bot_token") or "").strip()
        if not token:
            raise ValueError("缺少必填配置：Bot Token")
        if not TOKEN_RE.match(token):
            raise ValueError("Bot Token 格式不正确（应形如 123456789:AA...）")
        chat_id = str(config.get("chat_id") or "").strip()
        if not chat_id:
            raise ValueError("缺少必填配置：Chat ID / 频道用户名")
        if not CHAT_ID_RE.match(chat_id):
            raise ValueError("Chat ID 格式不正确（应为数字 ID、-100 开头的群组 ID 或 @频道用户名）")
        parse_mode = str(config.get("parse_mode") or "HTML").strip()
        if parse_mode not in ("HTML", "纯文本"):
            raise ValueError("不支持的消息格式：" + parse_mode)
        title = build_title(ctx, config)
        content = build_content(ctx)
        if parse_mode == "HTML":
            text = "<b>" + escape_html(title) + "</b>\n" + escape_html(content)
        else:
            text = title + "\n" + content
        text = truncate(text, 4000)
        payload = {
            "chat_id": chat_id,
            "text": text,
            "disable_web_page_preview": True,
        }
        if parse_mode == "HTML":
            payload["parse_mode"] = "HTML"
        if bool(config.get("disable_notification")):
            payload["disable_notification"] = True
        thread = str(config.get("message_thread_id") or "").strip()
        if thread:
            if not thread.isdigit() or int(thread) < 1:
                raise ValueError("话题 ID 必须是正整数")
            payload["message_thread_id"] = int(thread)
        url = "https://api.telegram.org/bot" + token + "/sendMessage"
        req = Request(
            url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            method="POST",
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        )
        status, body = http_request(req)
        if status != 200:
            raise RuntimeError("Telegram API 返回 HTTP " + str(status) + "：" + truncate(body, 160))
        data = parse_json(body)
        if data.get("ok") is not True:
            raise RuntimeError("Telegram 推送失败：" + truncate(data.get("description") or "未知错误", 160))
        log("Telegram 推送成功")
        return {"ok": True, "message": "Telegram 推送成功", "data": {"title": title, "chat_id": chat_id}}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
