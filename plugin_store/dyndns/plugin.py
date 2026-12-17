"""DynDNS（Dyn.com）动态更新插件。

协议：GET https://members.dyndns.org/nic/update?hostname=<主机名>&myip=<IP>
      （或 /v3/update，取决于账号要求）
认证：HTTP Basic（用户名 + 密码 / Updater Client Key）。
返回：good / nochg 表示成功，其余返回码（badauth、nohost、notfqdn、abuse、badagent、dnserr、911 等）为错误。
"""

import base64
import ipaddress
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API_HOST = "https://members.dyndns.org"
API_TIMEOUT = 12
USER_AGENT_BASE = "IPMorph-DynDNS/1.0.0"
ALLOWED_PATHS = ("/nic/update", "/v3/update")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
ERROR_HINTS = {
    "badauth": "鉴权失败：用户名或密码/Updater Client Key 错误",
    "nohost": "主机名不存在或不属于该账号",
    "notfqdn": "主机名不是合法的完整域名（FQDN）",
    "numhost": "一次更新的主机名数量过多",
    "abuse": "主机名因更新过于频繁或违规被禁用",
    "badagent": "客户端请求被拒绝（User-Agent 或请求方式不符合要求）",
    "dnserr": "DynDNS 服务端 DNS 错误，请稍后重试",
    "911": "DynDNS 服务端维护或故障（911），请稍后重试",
    "!donator": "该功能需要付费/高级服务（!donator）",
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
    email = str(contact_email or "").strip()
    if email:
        return USER_AGENT_BASE + " (" + email + ")"
    return USER_AGENT_BASE


def validate_config(config):
    required = [
        ("username", "Dyn 用户名"),
        ("password", "密码 / Updater Client Key"),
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
        raise ValueError("Dyn 用户名格式不正确（不能包含冒号或控制字符）")
    password = str(config.get("password"))
    hostname = str(config.get("hostname")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(hostname):
        raise ValueError("主机名格式不正确（如 home.dyndns.org）：" + hostname[:80])
    api_path = str(config.get("api_path") or "/nic/update").strip() or "/nic/update"
    if api_path not in ALLOWED_PATHS:
        raise ValueError("更新接口路径不正确（可选 /nic/update 或 /v3/update）")
    email = str(config.get("contact_email") or "").strip()
    if email and not EMAIL_RE.match(email):
        raise ValueError("联系邮箱格式不正确")
    return {
        "username": username,
        "password": password,
        "hostname": hostname,
        "api_path": api_path,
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
        raise RuntimeError("无法连接 DynDNS：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求 DynDNS 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_response(status, text):
    body = text.strip()
    if status in (401, 403):
        raise RuntimeError("DynDNS 鉴权失败（HTTP " + str(status) + "）：请检查用户名与密码/Updater Client Key")
    if status != 200:
        raise RuntimeError("DynDNS 返回 HTTP " + str(status) + "：" + truncate(body or "空响应", 160))
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError("DynDNS 返回空响应")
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
            "DynDNS 更新失败（" + code + "）：" + hint + ("（" + truncate(detail, 120) + "）" if detail else "")
        )
    raise RuntimeError("DynDNS 更新失败，返回：" + truncate(body, 160))


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        ip = validate_ip(ctx)
        config = ctx.get("config") if isinstance(ctx.get("config"), dict) else {}
        cfg = validate_config(config)
        hostname = cfg["hostname"]
        query = urlencode({"hostname": hostname, "myip": ip})
        req = Request(
            API_HOST + cfg["api_path"] + "?" + query,
            method="GET",
            headers={
                "User-Agent": build_user_agent(cfg["contact_email"]),
                "Authorization": basic_auth(cfg["username"], cfg["password"]),
                "Accept": "*/*",
                "Accept-Encoding": "identity",
            },
        )
        log("开始更新 DynDNS 动态域名 " + hostname + " -> " + ip)
        status, text = http_get(req)
        result, detail = parse_response(status, text)
        if result == "good":
            message = "DynDNS 更新成功：" + hostname + " → " + (detail or ip)
            action = "update"
        else:
            message = "DynDNS IP 未变化：" + hostname + " 已指向 " + (detail or ip) + "，无需更新"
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
