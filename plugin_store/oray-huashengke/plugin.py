"""花生壳（贝锐 Oray）DDNS 动态更新插件。

协议：GET https://ddns.oray.com/ph/update?hostname=<域名>&myip=<IP>
认证：HTTP Basic（花生壳账号/密码），User-Agent 必须为 Oray。
返回：good <ip> 更新成功；nochg <ip> IP 未变化；其余为错误码。
"""

import base64
import ipaddress
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DDNS_ENDPOINT = "https://ddns.oray.com/ph/update"
API_TIMEOUT = 12
USER_AGENT = "Oray"
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
ERROR_HINTS = {
    "notfqdn": "域名格式不正确或该域名未激活花生壳动态域名服务",
    "nohost": "域名不存在或未激活花生壳服务",
    "abuse": "账号或域名因频繁请求/违规被限制",
    "badauth": "花生壳账号或密码错误（鉴权失败）",
    "!donator": "该功能需要付费/高级服务",
    "numhost": "一次更新的域名数量超出限制",
    "911": "花生壳服务端系统错误，请稍后重试",
}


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
        ("username", "花生壳账号"),
        ("password", "花生壳密码"),
        ("hostname", "花生壳域名"),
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
        raise ValueError("花生壳账号格式不正确（不能包含冒号或控制字符）")
    password = str(config.get("password"))
    hostname = str(config.get("hostname")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(hostname):
        raise ValueError("花生壳域名格式不正确（如 test.oray.com）：" + hostname[:80])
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
        raise RuntimeError("无法连接花生壳 DDNS 接口：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求花生壳 DDNS 接口异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_response(status, text):
    body = text.strip()
    if status in (401, 403):
        raise RuntimeError("花生壳鉴权失败（HTTP " + str(status) + "），请检查花生壳账号与密码")
    if status != 200:
        raise RuntimeError("花生壳 DDNS 接口返回 HTTP " + str(status) + "：" + truncate(body or "空响应", 160))
    if not body:
        raise RuntimeError("花生壳 DDNS 接口返回空响应")
    parts = body.split()
    code = parts[0].lower()
    detail = " ".join(parts[1:]).strip()
    if code == "good":
        return "good", detail
    if code == "nochg":
        return "nochg", detail
    hint = ERROR_HINTS.get(code)
    if hint:
        raise RuntimeError("花生壳 DDNS 更新失败（" + code + "）：" + hint + ("（" + detail + "）" if detail else ""))
    raise RuntimeError("花生壳 DDNS 更新失败，返回：" + truncate(body, 160))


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
        log("开始更新花生壳域名 " + hostname + " -> " + ip)
        status, text = http_get(req)
        result, detail = parse_response(status, text)
        if result == "good":
            message = "花生壳 DDNS 更新成功：" + hostname + " → " + (detail or ip)
            log(message)
            action = "update"
        else:
            message = "花生壳 DDNS IP 未变化：" + hostname + " 已指向 " + (detail or ip) + "，无需更新"
            log(message)
            action = "unchanged"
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
