"""DNSPod 经典 Token API 动态更新插件。

通过 https://dnsapi.cn/ 的 Record.List / Record.Modify / Record.Create 接口同步 A 记录：
- 记录不存在：Record.Create 新增
- 记录存在但 IP 不同：Record.Modify 更新
- 记录已指向当前 IP：跳过（幂等）
仅依赖 Python 标准库。
"""

import ipaddress
import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API_BASE = "https://dnsapi.cn/"
API_TIMEOUT = 12
USER_AGENT_BASE = "IPMorph-DNSPod/1.0.0"
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SUB_RE = re.compile(r"^(?:@|\*|[a-z0-9_](?:[a-z0-9_.-]{0,98}[a-z0-9_])?)$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")
AUTH_CODES = ("-1", "3", "7", "85", "86")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def build_user_agent(contact_email):
    email = str(contact_email or "").strip()
    if email:
        return USER_AGENT_BASE + " (" + email + ")"
    return USER_AGENT_BASE


def normalize_sub(value):
    sub = str(value or "").strip().lower()
    if sub in ("", "@"):
        return "@"
    return sub


def validate_config(config):
    required = [
        ("token_id", "Token ID"),
        ("token", "Token"),
        ("domain", "主域名"),
        ("sub_domain", "主机记录"),
    ]
    missing = []
    for key, label in required:
        val = config.get(key)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(label)
    if missing:
        raise ValueError("缺少必填配置：" + "、".join(missing))
    token_id = str(config.get("token_id")).strip()
    if not re.match(r"^[0-9]{1,20}$", token_id):
        raise ValueError("Token ID 格式不正确（应为纯数字）")
    token = str(config.get("token")).strip()
    if not re.match(r"^[A-Za-z0-9_-]{8,128}$", token):
        raise ValueError("Token 格式不正确")
    domain = str(config.get("domain")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError("主域名格式不正确（如 example.com）：" + domain[:80])
    sub = normalize_sub(config.get("sub_domain"))
    if not SUB_RE.match(sub) or ".." in sub:
        raise ValueError("主机记录格式不正确（如 www 或 @）：" + sub[:80])
    record_line = str(config.get("record_line") or "默认").strip() or "默认"
    if len(record_line) > 40:
        raise ValueError("解析线路过长（最多 40 个字符）")
    ttl_raw = config.get("ttl")
    if ttl_raw is None or ttl_raw == "":
        ttl = 600
    else:
        if isinstance(ttl_raw, bool):
            raise ValueError("TTL 必须是整数秒")
        if isinstance(ttl_raw, float) and not ttl_raw.is_integer():
            raise ValueError("TTL 必须是整数秒")
        try:
            ttl = int(ttl_raw)
        except (TypeError, ValueError):
            raise ValueError("TTL 必须是整数秒")
    if ttl < 1 or ttl > 86400:
        raise ValueError("TTL 需在 1 ~ 86400 秒之间")
    email = str(config.get("contact_email") or "").strip()
    if email and not EMAIL_RE.match(email):
        raise ValueError("联系邮箱格式不正确")
    return {
        "token_id": token_id,
        "token": token,
        "domain": domain,
        "sub_domain": sub,
        "record_line": record_line,
        "ttl": ttl,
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


def call_api(action, params, cfg):
    form = {"login_token": cfg["token_id"] + "," + cfg["token"], "format": "json"}
    for key, value in params.items():
        if value is not None:
            form[key] = value
    req = Request(
        API_BASE + action,
        data=urlencode(form).encode("utf-8"),
        method="POST",
        headers={
            "User-Agent": build_user_agent(cfg.get("contact_email")),
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
    )
    status = 0
    body = ""
    try:
        with urlopen(req, timeout=API_TIMEOUT) as resp:
            status = int(resp.getcode() or 0)
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except HTTPError as exc:
        status = int(exc.code or 0)
        try:
            body = exc.read(128 * 1024).decode("utf-8", errors="replace")
        except Exception:
            body = ""
    except URLError as exc:
        raise RuntimeError("无法连接 DNSPod API：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求 DNSPod API 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))

    try:
        payload = json.loads(body)
    except Exception:
        if status != 200:
            raise RuntimeError("DNSPod API " + action + " 请求失败（HTTP " + str(status) + "）：" + truncate(body, 160))
        raise RuntimeError("DNSPod API " + action + " 返回了无法解析的响应")
    if not isinstance(payload, dict):
        raise RuntimeError("DNSPod API " + action + " 返回格式异常")
    state = payload.get("status") if isinstance(payload.get("status"), dict) else {}
    code = str(state.get("code") if state.get("code") is not None else "")
    message = str(state.get("message") or "")
    if code == "1":
        return payload
    if not code:
        if status in (401, 403):
            raise RuntimeError("DNSPod 鉴权失败（HTTP " + str(status) + "），请检查 Token ID 与 Token")
        raise RuntimeError(
            "DNSPod API " + action + " 请求失败（HTTP " + str(status or "?") + "）：" + truncate(body, 160)
        )
    if code in AUTH_CODES or "login" in message.lower() or "登录" in message:
        raise RuntimeError(
            "DNSPod 鉴权失败（" + code + "）：" + truncate(message or "请检查 Token ID/Token 与域名权限", 160)
        )
    raise RuntimeError("DNSPod API " + action + " 失败（" + code + "）：" + truncate(message, 160))


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        ip = validate_ip(ctx)
        config = ctx.get("config") if isinstance(ctx.get("config"), dict) else {}
        cfg = validate_config(config)
        domain = cfg["domain"]
        sub = cfg["sub_domain"]
        fqdn = domain if sub == "@" else sub + "." + domain
        log("开始同步 DNSPod 记录 " + fqdn + " -> " + ip)
        listing = call_api(
            "Record.List",
            {"domain": domain, "sub_domain": sub, "record_type": "A"},
            cfg,
        )
        records = listing.get("records")
        if not isinstance(records, list):
            records = []
        matched = []
        for item in records:
            if not isinstance(item, dict):
                continue
            if str(item.get("type") or "").upper() != "A":
                continue
            if str(item.get("name") or "").strip().lower() != sub:
                continue
            matched.append(item)
        chosen = None
        for item in matched:
            if str(item.get("status") or "enable").lower() == "enable":
                chosen = item
                break
        if chosen is None and matched:
            chosen = matched[0]

        if chosen is not None:
            old_ip = str(chosen.get("value") or "").strip()
            record_id = str(chosen.get("id") or "").strip()
            if not record_id:
                raise RuntimeError("DNSPod 返回的记录缺少记录 ID，无法更新")
            if old_ip == ip:
                message = "DNSPod 记录 " + fqdn + " 已指向 " + ip + "，无需更新"
                log(message)
                return {
                    "ok": True,
                    "message": message,
                    "data": {
                        "domain": domain,
                        "sub_domain": sub,
                        "fqdn": fqdn,
                        "ip": ip,
                        "record_id": record_id,
                        "action": "unchanged",
                    },
                }
            line = str(chosen.get("line") or cfg["record_line"]).strip() or cfg["record_line"]
            line_id = str(chosen.get("line_id") or "").strip()
            modify_params = {
                "domain": domain,
                "record_id": record_id,
                "sub_domain": sub,
                "record_type": "A",
                "record_line": line,
                "value": ip,
                "ttl": cfg["ttl"],
            }
            if line_id.isdigit():
                modify_params["record_line_id"] = line_id
            modified = call_api("Record.Modify", modify_params, cfg)
            record = modified.get("record") if isinstance(modified.get("record"), dict) else {}
            result_id = str(record.get("id") or record_id)
            message = "DNSPod 记录 " + fqdn + " 已更新：" + (old_ip or "空") + " → " + ip
            log(message)
            return {
                "ok": True,
                "message": message,
                "data": {
                    "domain": domain,
                    "sub_domain": sub,
                    "fqdn": fqdn,
                    "ip": ip,
                    "old_ip": old_ip,
                    "record_id": result_id,
                    "action": "update",
                },
            }

        created = call_api(
            "Record.Create",
            {
                "domain": domain,
                "sub_domain": sub,
                "record_type": "A",
                "record_line": cfg["record_line"],
                "value": ip,
                "ttl": cfg["ttl"],
            },
            cfg,
        )
        record = created.get("record") if isinstance(created.get("record"), dict) else {}
        record_id = str(record.get("id") or "")
        message = "DNSPod 记录 " + fqdn + " 已创建并指向 " + ip
        log(message)
        return {
            "ok": True,
            "message": message,
            "data": {
                "domain": domain,
                "sub_domain": sub,
                "fqdn": fqdn,
                "ip": ip,
                "record_id": record_id,
                "action": "create",
            },
        }
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
