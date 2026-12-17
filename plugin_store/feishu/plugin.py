"""飞书（Lark）群自定义机器人推送插件。"""

import base64
import hashlib
import hmac
import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"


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
        raise RuntimeError("无法连接飞书接口：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("请求飞书接口异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_json(text):
    try:
        data = json.loads(text)
    except Exception:
        raise RuntimeError("飞书接口返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("飞书接口返回格式异常")
    return data


def validate_webhook(raw):
    url = str(raw or "").strip()
    if not url:
        raise ValueError("缺少必填配置：机器人 Webhook")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("机器人 Webhook 地址格式不正确")
    if not (host == "feishu.cn" or host.endswith(".feishu.cn") or host == "larksuite.com" or host.endswith(".larksuite.com")):
        raise ValueError("机器人 Webhook 必须是飞书或 Lark 域名（*.feishu.cn / *.larksuite.com）")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("机器人 Webhook 端口不正确")
    if port not in (None, 80, 443):
        raise ValueError("机器人 Webhook 仅支持 80/443 端口")
    return url


def sign_payload(payload, secret):
    timestamp = str(int(time.time()))
    string_to_sign = timestamp + "\n" + secret
    digest = hmac.new(string_to_sign.encode("utf-8"), b"", hashlib.sha256).digest()
    payload["timestamp"] = timestamp
    payload["sign"] = base64.b64encode(digest).decode("ascii")
    return payload


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        url = validate_webhook(config.get("webhook"))
        secret = str(config.get("secret") or "").strip()
        msg_type = str(config.get("msg_type") or "interactive").strip().lower()
        if msg_type not in ("interactive", "text"):
            raise ValueError("不支持的消息类型：" + msg_type)
        title = build_title(ctx, config)
        content = build_content(ctx)
        if msg_type == "interactive":
            payload = {
                "msg_type": "interactive",
                "card": {
                    "config": {"wide_screen_mode": True},
                    "header": {"title": {"tag": "plain_text", "content": title}, "template": "blue"},
                    "elements": [{"tag": "div", "text": {"tag": "lark_md", "content": content}}],
                },
            }
        else:
            payload = {"msg_type": "text", "content": {"text": title + "\n" + content}}
        if secret:
            payload = sign_payload(payload, secret)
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
        status, text = http_request(req)
        if status != 200:
            raise RuntimeError("飞书接口返回 HTTP " + str(status) + "：" + truncate(text, 160))
        data = parse_json(text)
        code = data.get("code")
        if code is None:
            code = data.get("StatusCode")
        if code != 0:
            message = data.get("msg") or data.get("StatusMessage") or ""
            raise RuntimeError("飞书推送失败（code=" + str(code) + "）：" + truncate(message, 160))
        log("飞书推送成功")
        return {"ok": True, "message": "飞书推送成功", "data": {"title": title}}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
