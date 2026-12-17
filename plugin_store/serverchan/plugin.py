"""Server酱推送插件：IP 变化时向微信推送消息。"""

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"
KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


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
            raw = resp.read(512 * 1024)
            return int(status or 0), raw.decode("utf-8", errors="replace")
    except HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(64 * 1024)
        except Exception:
            raw = b""
        return int(exc.code or 0), raw.decode("utf-8", errors="replace")
    except URLError as exc:
        raise RuntimeError("无法连接 Server酱 接口：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("请求 Server酱 接口异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_json(text):
    try:
        data = json.loads(text)
    except Exception:
        raise RuntimeError("Server酱 接口返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("Server酱 接口返回格式异常")
    return data


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        key = str(config.get("sendkey") or "").strip()
        if not key:
            raise ValueError("缺少必填配置：SendKey")
        if not KEY_RE.match(key):
            raise ValueError("SendKey 格式不正确")
        match = re.match(r"^sctp(\d+)t", key)
        if match:
            url = "https://" + match.group(1) + ".push.ft07.com/send/" + key + ".send"
        else:
            url = "https://sctapi.ftqq.com/" + key + ".send"
        title = build_title(ctx, config)
        content = build_content(ctx)
        body = urlencode({"title": title, "desp": content}).encode("utf-8")
        req = Request(
            url,
            data=body,
            method="POST",
            headers={
                "User-Agent": USER_AGENT,
                "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                "Accept": "application/json",
                "Accept-Encoding": "identity",
            },
        )
        status, text = http_request(req)
        if status != 200:
            raise RuntimeError("Server酱 接口返回 HTTP " + str(status) + "：" + truncate(text, 160))
        data = parse_json(text)
        code = data.get("code")
        if code != 0:
            message = data.get("message") or data.get("msg") or ""
            raise RuntimeError("Server酱 推送失败（code=" + str(code) + "）：" + truncate(message, 160))
        log("Server酱 推送成功")
        return {"ok": True, "message": "Server酱 推送成功", "data": {"title": title}}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
