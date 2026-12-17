"""Discord Webhook 推送插件。"""

import json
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
            raw = resp.read(64 * 1024)
            return int(status or 0), raw.decode("utf-8", errors="replace")
    except HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(64 * 1024)
        except Exception:
            raw = b""
        return int(exc.code or 0), raw.decode("utf-8", errors="replace")
    except URLError as exc:
        raise RuntimeError("无法连接 Discord Webhook：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("请求 Discord Webhook 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def validate_webhook(raw):
    url = str(raw or "").strip()
    if not url:
        raise ValueError("缺少必填配置：Webhook URL")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("Webhook URL 格式不正确")
    if not (host == "discord.com" or host.endswith(".discord.com") or host == "discordapp.com" or host.endswith(".discordapp.com")):
        raise ValueError("Webhook URL 必须是 Discord 域名（discord.com / discordapp.com）")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Webhook URL 端口不正确")
    if port not in (None, 80, 443):
        raise ValueError("Webhook URL 仅支持 80/443 端口")
    if not parsed.path.startswith("/api/webhooks/"):
        raise ValueError("Webhook URL 路径不正确（应形如 /api/webhooks/{id}/{token}）")
    return url


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        url = validate_webhook(config.get("webhook"))
        title = build_title(ctx, config)
        content = build_content(ctx)
        use_embed = bool(config.get("use_embed", True))
        payload = {}
        username = str(config.get("username") or "").strip()
        if username:
            payload["username"] = truncate(username, 80)
        if use_embed:
            payload["embeds"] = [{"title": truncate(title, 256), "description": truncate(content, 4000), "color": 3447003}]
        else:
            payload["content"] = truncate(title + "\n" + content, 1900)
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
        if status < 200 or status >= 300:
            detail = ""
            if text:
                try:
                    data = json.loads(text)
                    if isinstance(data, dict):
                        detail = str(data.get("message") or data.get("content") or "")
                except Exception:
                    detail = text
            raise RuntimeError("Discord Webhook 返回 HTTP " + str(status) + ("：" + truncate(detail, 160) if detail else ""))
        log("Discord 推送成功")
        return {"ok": True, "message": "Discord 推送成功", "data": {"title": title}}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
