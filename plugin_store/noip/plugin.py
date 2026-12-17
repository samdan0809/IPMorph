"""No-IP（no-ip.com）动态更新插件。

协议：GET https://dynupdate.no-ip.com/nic/update?hostname=<主机名>&myip=<IP>
认证：HTTP Basic（登录邮箱/DDNS Key 用户名 + 密码/DDNS Key 密码）。
No-IP 要求 User-Agent 带有可识别的程序与联系方式，否则可能被限流或封禁。
返回：good <ip> / nochg <ip> 成功；nohost、badauth、badagent、!donator、abuse、911 为错误。
"""

import base64
import ipaddress
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DDNS_ENDPOINT = "https://dynupdate.no-ip.com/nic/update"
API_TIMEOUT = 12
DEFAULT_CONTACT = "https://github.com/samdan0809/IPMorph"
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
ERROR_HINTS = {
    "nohost": "主机名不存在或不属于该账号，请检查主机名与账号",
    "badauth": "鉴权失败：用户名/邮箱或密码/DDNS Key 错误",
    "badagent": "客户端被禁用或 User-Agent 不符合 No-IP 规范",
    "!donator": "该功能需要付费/高级服务（!donator）",
    "abuse": "账号因违规或频繁更新被限制（abuse）",
    "911": "No-IP 服务端故障或维护（911），请至少 30 分钟后再试",
}


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def basic_auth(username, password):
    raw = (username + ":" + password).encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def build_user_agent(contact_email):
    contact = str(contact_email or "").strip() or DEFAULT_CONTACT
    return "IPMorph IPMorph/1.0.0 " + contact


def validate_config(config):
    required = [
        ("username", "用户名 / DDNS Key 用户名"),
        ("password", "密码 / DDNS Key 密码"),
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
        raise ValueError("No-IP 用户名格式不正确（不能包含冒号或控制字符）")
    password = str(config.get("password"))
    hostname = str(config.get("hostname")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(hostname):
        raise ValueError("主机名格式不正确（如 yourhost.ddns.net）：" + hostname[:80])
    email = str(config.get("contact_email") or "").strip()
    if email and not EMAIL_RE.match(email):
        raise ValueError("联系邮箱格式不正确")
    return {
        "username": username,
        "password": password,
        "hostname": hostname,
        "contact_email": email,
    }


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
        raise RuntimeError("无法连接 No-IP：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求 No-IP 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_response(status, text):
    body = text.strip()
    if status in (401, 403):
        raise RuntimeError("No-IP 鉴权失败（HTTP " + str(status) + "）：请检查用户名与密码/DDNS Key")
    if status >= 500:
        raise RuntimeError("No-IP 服务端错误（HTTP " + str(status) + "）：" + truncate(body or "空响应", 160))
    if status != 200:
        raise RuntimeError("No-IP 返回 HTTP " + str(status) + "：" + truncate(body or "空响应", 160))
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError("No-IP 返回空响应")
    parts = lines[0].split()
    code = parts[0].lower()
    detail = " ".join(parts[1:]).strip()
    if code == "good":
        return "good", detail
    if code == "nochg":
        return "nochg", detail
    hint = ERROR_HINTS.get(code)
    if hint:
        raise RuntimeError(
            "No-IP 更新失败（" + code + "）：" + hint + ("（" + truncate(detail, 120) + "）" if detail else "")
        )
    raise RuntimeError("No-IP 更新失败，返回：" + truncate(body, 160))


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
                "User-Agent": build_user_agent(cfg["contact_email"]),
                "Authorization": basic_auth(cfg["username"], cfg["password"]),
                "Accept": "*/*",
                "Accept-Encoding": "identity",
            },
        )
        log("开始更新 No-IP 动态域名 " + hostname + " -> " + ip)
        status, text = http_get(req)
        result, detail = parse_response(status, text)
        if result == "good":
            message = "No-IP 更新成功：" + hostname + " → " + (detail or ip)
            action = "update"
        else:
            message = "No-IP IP 未变化：" + hostname + " 已指向 " + (detail or ip) + "，无需更新"
            action = "unchanged"
        log(message)
        return {
            "ok": True,
            "message": message,
            "data": {
                "hostname": hostname,
                "ip": ip,
                "result": result,
                "action": action,
                "response": truncate(text.strip(), 200),
            },
        }
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
