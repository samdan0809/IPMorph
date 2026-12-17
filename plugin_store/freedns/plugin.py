"""FreeDNS（afraid.org）动态更新插件。

支持两种更新地址（均从 FreeDNS 控制台复制，自带 Token）：
- Version 2：https://sync.afraid.org/u/<token>/，可追加 ?myip=<IP>
- Version 1：https://freedns.afraid.org/dynamic/update.php?<token>，可追加 &address=<IP>
返回文本包含 Updated 表示更新成功，包含 has not changed / no change 表示 IP 未变化。
"""

import ipaddress
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

API_TIMEOUT = 12
USER_AGENT = "IPMorph-FreeDNS/1.0.0"
SYNC_TOKEN_RE = re.compile(r"^/u/[A-Za-z0-9_-]{8,128}/?$")
IP_PARAM_VALUES = ("auto", "myip", "address", "none")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def validate_config(config):
    raw = str(config.get("update_url") or "").strip()
    if not raw:
        raise ValueError("缺少必填配置：FreeDNS 更新地址（含 Token）")
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ValueError("FreeDNS 更新地址格式不正确（需以 https:// 或 http:// 开头）")
    if parts.username or parts.password:
        raise ValueError("FreeDNS 更新地址中请不要包含用户名或密码")
    host = (parts.hostname or "").lower().rstrip(".")
    if host == "afraid.org" or not host.endswith(".afraid.org"):
        raise ValueError("FreeDNS 更新地址域名不正确（仅支持 afraid.org 域名，如 sync.afraid.org 或 freedns.afraid.org）")
    if parts.port not in (None, 80, 443):
        raise ValueError("FreeDNS 更新地址仅支持 80/443 端口")
    if host.startswith("v6."):
        raise ValueError("暂不支持 IPv6 更新地址（v6.sync.afraid.org），请使用 IPv4 更新地址")
    path = parts.path or ""
    query = parts.query or ""
    if host == "sync.afraid.org" or host.endswith(".sync.afraid.org"):
        if not SYNC_TOKEN_RE.match(path):
            raise ValueError("FreeDNS v2 更新地址路径不正确（应形如 https://sync.afraid.org/u/<token>/）")
    elif "update.php" in path:
        if not query.strip():
            raise ValueError("FreeDNS v1 更新地址缺少 Token（应形如 https://freedns.afraid.org/dynamic/update.php?<token>）")
    else:
        raise ValueError(
            "FreeDNS 更新地址路径不正确（应为 https://sync.afraid.org/u/<token>/ 或 https://freedns.afraid.org/dynamic/update.php?<token>）"
        )
    ip_param = str(config.get("ip_param") or "auto").strip().lower()
    if ip_param not in IP_PARAM_VALUES:
        raise ValueError("IP 传参方式不正确（可选 auto / myip / address / none）")
    return {
        "scheme": parts.scheme,
        "netloc": host,
        "host": host,
        "path": path,
        "query": query,
        "ip_param": ip_param,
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


def build_update_url(cfg, ip):
    mode = cfg["ip_param"]
    if mode == "auto":
        if cfg["host"] == "sync.afraid.org" or cfg["host"].endswith(".sync.afraid.org"):
            param = "myip"
        elif "update.php" in cfg["path"]:
            param = "address"
        else:
            param = ""
    elif mode == "none":
        param = ""
    else:
        param = mode
    query = cfg["query"]
    if param:
        pattern = r"(?:^|&)" + re.escape(param) + r"=[^&]*"
        query = re.sub(pattern, "", query)
        query = query.strip("&")
        piece = param + "=" + quote(ip, safe="")
        if query:
            query = query + "&" + piece
        else:
            query = piece
    url = cfg["scheme"] + "://" + cfg["netloc"] + cfg["path"]
    if query:
        url = url + "?" + query
    return url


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
        raise RuntimeError("无法连接 FreeDNS：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求 FreeDNS 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_response(status, text):
    body = text.strip()
    low = body.lower()
    if status in (401, 403):
        raise RuntimeError("FreeDNS 鉴权失败（HTTP " + str(status) + "）：更新地址或 Token 可能无效")
    if status != 200:
        raise RuntimeError("FreeDNS 返回 HTTP " + str(status) + "：" + truncate(body or "空响应", 160))
    if not body:
        raise RuntimeError("FreeDNS 返回空响应")
    if (
        "has not changed" in low
        or "not changed" in low
        or "no change" in low
        or "no ip change" in low
        or "unchanged" in low
        or "nochg" in low
    ):
        return "unchanged", body
    if (
        low.startswith("error")
        or "error" in low
        or "invalid" in low
        or "not found" in low
        or "unable" in low
        or "fail" in low
        or "denied" in low
    ):
        raise RuntimeError("FreeDNS 更新失败：" + truncate(body, 200))
    if "updated" in low or "success" in low or "good" in low:
        return "updated", body
    raise RuntimeError("FreeDNS 返回了无法识别的响应：" + truncate(body, 160))


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        ip = validate_ip(ctx)
        config = ctx.get("config") if isinstance(ctx.get("config"), dict) else {}
        cfg = validate_config(config)
        url = build_update_url(cfg, ip)
        req = Request(
            url,
            method="GET",
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
            },
        )
        log("开始更新 FreeDNS 动态域名 -> " + ip)
        status, text = http_get(req)
        action, body = parse_response(status, text)
        if action == "updated":
            message = "FreeDNS 更新成功：" + truncate(body, 160)
        else:
            message = "FreeDNS IP 未变化，无需更新：" + truncate(body, 160)
        log(message)
        return {
            "ok": True,
            "message": message,
            "data": {
                "ip": ip,
                "update_host": cfg["host"],
                "action": action,
                "response": truncate(body, 300),
            },
        }
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
