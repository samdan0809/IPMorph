"""企业微信群自定义机器人推送插件。"""

import json
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def truncate_bytes(text, limit):
    text = str(text or "")
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    return raw[: max(0, limit - 3)].decode("utf-8", errors="ignore") + "..."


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
        raise RuntimeError("无法连接企业微信接口：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("请求企业微信接口异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_json(text):
    try:
        data = json.loads(text)
    except Exception:
        raise RuntimeError("企业微信接口返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("企业微信接口返回格式异常")
    return data


def validate_webhook(raw):
    url = str(raw or "").strip()
    if not url:
        raise ValueError("缺少必填配置：机器人 Webhook")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("机器人 Webhook 地址格式不正确")
    if host != "qyapi.weixin.qq.com":
        raise ValueError("机器人 Webhook 必须是 qyapi.weixin.qq.com 域名")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("机器人 Webhook 端口不正确")
    if port not in (None, 80, 443):
        raise ValueError("机器人 Webhook 仅支持 80/443 端口")
    key = parse_qs(parsed.query).get("key") or []
    if not key or not key[0].strip():
        raise ValueError("机器人 Webhook 缺少 key 参数")
    return url


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        url = validate_webhook(config.get("webhook"))
        msg_type = str(config.get("msg_type") or "markdown").strip().lower()
        if msg_type not in ("markdown", "text"):
            raise ValueError("不支持的消息类型：" + msg_type)
        title = build_title(ctx, config)
        content = build_content(ctx)
        if msg_type == "markdown":
            text = truncate_bytes("### " + title + "\n" + content, 4096)
            payload = {"msgtype": "markdown", "markdown": {"content": text}}
        else:
            text = truncate_bytes(title + "\n" + content, 2048)
            payload = {"msgtype": "text", "text": {"content": text}}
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
            raise RuntimeError("企业微信接口返回 HTTP " + str(status) + "：" + truncate(body, 160))
        data = parse_json(body)
        if data.get("errcode") != 0:
            raise RuntimeError("企业微信推送失败（errcode=" + str(data.get("errcode")) + "）：" + truncate(data.get("errmsg") or "", 160))
        log("企业微信推送成功")
        return {"ok": True, "message": "企业微信推送成功", "data": {"title": title}}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
