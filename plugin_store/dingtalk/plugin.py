"""钉钉群自定义机器人推送插件。"""

import base64
import hashlib
import hmac
import json
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"
MOBILE_RE = re.compile(r"^\+?[0-9]{5,20}$")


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
        raise RuntimeError("无法连接钉钉接口：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("请求钉钉接口异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_json(text):
    try:
        data = json.loads(text)
    except Exception:
        raise RuntimeError("钉钉接口返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("钉钉接口返回格式异常")
    return data


def validate_webhook(raw):
    url = str(raw or "").strip()
    if not url:
        raise ValueError("缺少必填配置：机器人 Webhook")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or not host:
        raise ValueError("机器人 Webhook 地址格式不正确")
    if not (host == "oapi.dingtalk.com" or host.endswith(".dingtalk.com")):
        raise ValueError("机器人 Webhook 必须是钉钉域名（*.dingtalk.com）")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("机器人 Webhook 端口不正确")
    if port not in (None, 80, 443):
        raise ValueError("机器人 Webhook 仅支持 80/443 端口")
    token = parse_qs(parsed.query).get("access_token") or []
    if not token or not token[0].strip():
        raise ValueError("机器人 Webhook 缺少 access_token 参数")
    return url


def sign_url(url, secret):
    timestamp = str(int(time.time() * 1000))
    string_to_sign = timestamp + "\n" + secret
    digest = hmac.new(secret.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
    sign = base64.b64encode(digest).decode("ascii")
    sep = "&" if "?" in url else "?"
    return url + sep + urlencode({"timestamp": timestamp, "sign": sign})


def parse_mobiles(raw):
    mobiles = []
    for part in re.split(r"[,，;；\s]+", str(raw or "").strip()):
        if not part:
            continue
        if not MOBILE_RE.match(part):
            raise ValueError("手机号格式不正确：" + truncate(part, 20))
        if part not in mobiles:
            mobiles.append(part)
    if len(mobiles) > 20:
        raise ValueError("@ 的手机号过多（最多 20 个）")
    return mobiles


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        url = validate_webhook(config.get("webhook"))
        secret = str(config.get("secret") or "").strip()
        msg_type = str(config.get("msg_type") or "markdown").strip().lower()
        if msg_type not in ("markdown", "text"):
            raise ValueError("不支持的消息类型：" + msg_type)
        title = build_title(ctx, config)
        content = build_content(ctx)
        if msg_type == "markdown":
            payload = {"msgtype": "markdown", "markdown": {"title": title, "text": "### " + title + "\n\n" + content}}
        else:
            payload = {"msgtype": "text", "text": {"content": title + "\n" + content}}
        mobiles = parse_mobiles(config.get("at_mobiles"))
        if mobiles:
            payload["at"] = {"atMobiles": mobiles, "isAtAll": False}
        if secret:
            url = sign_url(url, secret)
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
            raise RuntimeError("钉钉接口返回 HTTP " + str(status) + "：" + truncate(text, 160))
        data = parse_json(text)
        if data.get("errcode") != 0:
            hint = ""
            if data.get("errcode") == 310000:
                hint = "（请检查加签密钥，或让标题包含机器人自定义关键词）"
            raise RuntimeError("钉钉推送失败（errcode=" + str(data.get("errcode")) + "）：" + truncate(data.get("errmsg") or "", 160) + hint)
        log("钉钉推送成功")
        return {"ok": True, "message": "钉钉推送成功", "data": {"title": title}}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
