"""ChangeIP.com DDNS 动态更新插件。

协议：GET https://nic.changeip.com/nic/update?hostname=<主机名>&myip=<IP>
认证：HTTP Basic（ChangeIP 账号/密码）。
返回：200 Successful Update 表示更新成功；也兼容 good / nochg 风格返回码。
"""

import base64
import ipaddress
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DDNS_ENDPOINT = "https://nic.changeip.com/nic/update"
API_TIMEOUT = 12
USER_AGENT = "IPMorph-ChangeIP/1.0.0"
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def basic_auth(username, password):
    raw = (username + ":" + password).encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def validate_config(config):
    required = [
        ("username", "用户名"),
        ("password", "密码"),
        ("hostname", "主机名"),
    ]
    missing = []
    for key, label in required:
        val = config.get(key)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(label)
    if missing:
        raise ValueError("缺少必填配置：" + "、".join(missing))
    username = str(config.get("username")).strip()
    if ":" in username or any(ord(ch) < 32 for ch in username):
        raise ValueError("ChangeIP 用户名格式不正确（不能包含冒号或控制字符）")
    password = str(config.get("password"))
    hostname = str(config.get("hostname")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(hostname):
        raise ValueError("主机名格式不正确（如 home.changeip.com）：" + hostname[:80])
    return {"username": username, "password": password, "hostname": hostname}


def validate_ip(ctx):
    ip = str(ctx.get("ip") or "").strip()
    if not ip:
        raise ValueError("未获取到当前公网 IP，无法更新 DNS 记录")
    try:
        ip_obj = ipaddress.IPv4Address(ip)
    except ValueError:
        raise ValueError("当前 IP 不是合法的 IPv4 地址：" + ip[:40])
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or not ip_obj.is_global:
        raise ValueError("当前 IP 不是公网 IPv4 地址，拒绝更新 DNS 记录：" + ip)
    return ip


def http_get(req):
    try:
        with urlopen(req, timeout=API_TIMEOUT) as resp:
            status = int(resp.getcode() or 0)
            text = resp.read(64 * 1024).decode("utf-8", errors="replace")
            return status, text
    except HTTPError as exc:
        status = int(exc.code or 0)
        text = ""
        try:
            text = exc.read(32 * 1024).decode("utf-8", errors="replace")
        except Exception:
            text = ""
        return status, text
    except URLError as exc:
        raise RuntimeError("无法连接 ChangeIP：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求 ChangeIP 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_response(status, text):
    body = text.strip()
    low = body.lower()
    if status in (401, 403):
        raise RuntimeError("ChangeIP 鉴权失败（HTTP " + str(status) + "）：请检查用户名与密码")
    if status >= 500:
        raise RuntimeError("ChangeIP 服务端错误（HTTP " + str(status) + "）：" + truncate(body or "空响应", 160))
    if "badauth" in low or "unauthorized" in low or "authentication failed" in low:
        raise RuntimeError("ChangeIP 鉴权失败：用户名或密码错误")
    if "nohost" in low or "invalid hostname" in low or "422" in low:
        raise RuntimeError("ChangeIP 主机名不正确或不存在：" + truncate(body, 160))
    if "402" in low or "premium" in low:
        raise RuntimeError("ChangeIP 更新失败（402）：该域名需要 Premium DNS 服务，请检查主机名是否包含 www 前缀")
    if "abuse" in low:
        raise RuntimeError("ChangeIP 账号或主机名因滥用被禁用")
    if status == 200 and (
        "200" in low
        or "good" in low
        or "nochg" in low
        or "success" in low
        or "updated" in low
        or "no update" in low
        or "not changed" in low
        or "no change" in low
    ):
        unchanged = "nochg" in low or "no update" in low or "not changed" in low or "no change" in low
        return ("unchanged" if unchanged else "updated"), body
    if status == 200 and not body:
        raise RuntimeError("ChangeIP 返回空响应")
    raise RuntimeError("ChangeIP 更新失败（HTTP " + str(status) + "）：" + truncate(body or "空响应", 160))


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        ip = validate_ip(ctx)
        config = ctx.get("config") if isinstance(ctx.get("config"), dict) else {}
        cfg = validate_config(config)
        hostname = cfg["hostname"]
        query = urlencode({"hostname": hostname, "myip": ip})
        req = Request(
            DDNS_ENDPOINT + "?" + query,
            method="GET",
            headers={
                "User-Agent": USER_AGENT,
                "Authorization": basic_auth(cfg["username"], cfg["password"]),
                "Accept": "*/*",
                "Accept-Encoding": "identity",
            },
        )
        log("开始更新 ChangeIP 动态域名 " + hostname + " -> " + ip)
        status, text = http_get(req)
        action, body = parse_response(status, text)
        if action == "updated":
            message = "ChangeIP 更新成功：" + hostname + " → " + ip
        else:
            message = "ChangeIP IP 未变化：" + hostname + " 已指向 " + ip + "，无需更新"
        log(message)
        return {
            "ok": True,
            "message": message,
            "data": {
                "hostname": hostname,
                "ip": ip,
                "action": action,
                "response": truncate(body, 200),
            },
        }
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
