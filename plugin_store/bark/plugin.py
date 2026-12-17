"""Bark 推送插件：IP 变化时向 iOS 设备推送通知。"""

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"
KEY_RE = re.compile(r"^[A-Za-z0-9._-]{4,128}$")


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
        raise RuntimeError("无法连接 Bark 服务器：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("请求 Bark 服务器异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_json(text):
    try:
        data = json.loads(text)
    except Exception:
        raise RuntimeError("Bark 服务器返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("Bark 服务器返回格式异常")
    return data


def build_url(server):
    raw = str(server or "").strip() or "https://api.day.app"
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Bark 服务器地址格式不正确")
    if parsed.username or parsed.password:
        raise ValueError("Bark 服务器地址不应包含用户名或密码")
    if parsed.query or parsed.fragment:
        raise ValueError("Bark 服务器地址不应包含查询参数或片段")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Bark 服务器端口不正确")
    if port not in (None, 80, 443):
        raise ValueError("Bark 服务器仅支持 80/443 端口")
    path = parsed.path.rstrip("/")
    return parsed.scheme + "://" + parsed.netloc + path + "/push"


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        key = str(config.get("device_key") or "").strip()
        if not key:
            raise ValueError("缺少必填配置：Device Key")
        if not KEY_RE.match(key):
            raise ValueError("Device Key 格式不正确")
        url = build_url(config.get("server"))
        title = build_title(ctx, config)
        content = build_content(ctx)
        payload = {"device_key": key, "title": title, "body": content}
        group = str(config.get("group") or "").strip()
        if group:
            payload["group"] = truncate(group, 60)
        sound = str(config.get("sound") or "").strip()
        if sound:
            payload["sound"] = truncate(sound, 60)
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
            raise RuntimeError("Bark 服务器返回 HTTP " + str(status) + "：" + truncate(text, 160))
        data = parse_json(text)
        code = data.get("code")
        if code != 200:
            raise RuntimeError("Bark 推送失败（code=" + str(code) + "）：" + truncate(data.get("message") or "", 160))
        log("Bark 推送成功")
        return {"ok": True, "message": "Bark 推送成功", "data": {"title": title}}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
