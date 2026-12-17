"""华为云公网 DNS 动态更新插件。

流程：
1. GET /v2/zones?type=public&name=<domain>. 查找域名对应的公网 Zone
2. GET /v2.1/zones/{zone_id}/recordsets?name=<fqdn>.&type=A 查找 A 记录集
3. 已指向当前 IP 则跳过；否则 PUT 更新记录集，记录集不存在时 POST 创建
请求使用华为云 AK/SK 签名（SDK-HMAC-SHA256），仅依赖 Python 标准库。
"""

import hashlib
import hmac
import ipaddress
import json
import re
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

API_TIMEOUT = 12
USER_AGENT = "IPMorph-HuaweiDNS/1.0.0"
CONTENT_TYPE = "application/json; charset=utf-8"
REGION_RE = re.compile(r"^[a-z0-9-]{2,40}$")
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SUB_RE = re.compile(r"^(?:@|\*|[a-z0-9_](?:[a-z0-9_.-]{0,98}[a-z0-9_])?)$")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def percent_encode(value):
    return quote(str(value), safe="-_.~")


def canonical_uri(path):
    if not path:
        return "/"
    parts = []
    for segment in path.split("/"):
        parts.append(percent_encode(segment))
    result = "/".join(parts)
    if not result.startswith("/"):
        result = "/" + result
    return result


def canonical_query(params):
    if not params:
        return ""
    pairs = []
    for key in sorted(params.keys()):
        pairs.append(percent_encode(key) + "=" + percent_encode(params[key]))
    return "&".join(pairs)


def build_authorization(method, host, path, query, body, access_key, secret_key, sdk_date):
    """按华为云 API 网关 AK/SK 签名规范生成 Authorization 头与 Content-Type。"""
    payload = body or ""
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    headers = {"host": host, "x-sdk-date": sdk_date}
    content_type = ""
    if payload:
        content_type = CONTENT_TYPE
        headers["content-type"] = content_type
    signed_keys = sorted(headers.keys())
    canonical_headers = "".join(k + ":" + str(headers[k]).strip() + "\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri(path),
            canonical_query(query),
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )
    string_to_sign = (
        "SDK-HMAC-SHA256\n"
        + sdk_date
        + "\n"
        + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    )
    signature = hmac.new(secret_key.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    authorization = (
        "SDK-HMAC-SHA256 Access=" + access_key
        + ", SignedHeaders=" + signed_headers
        + ", Signature=" + signature
    )
    return authorization, content_type


def parse_error(action, status, body):
    code = ""
    message = ""
    parsed = None
    try:
        parsed = json.loads(body)
    except Exception:
        parsed = None
    if isinstance(parsed, dict):
        code = str(parsed.get("error_code") or parsed.get("code") or "")
        message = str(parsed.get("error_msg") or parsed.get("message") or "")
    detail = ("(" + truncate(code, 80) + ") " if code else "") + truncate(message or body, 180)
    if status in (401, 403) or code.startswith("APIGW.030") or code in ("DNS.0101", "DNS.0102", "DNS.0103"):
        raise RuntimeError(
            "华为云鉴权失败（" + (code or "HTTP " + str(status)) + "）：" + truncate(message or body, 160)
            + "，请检查 AccessKey/SecretKey 与区域配置"
        )
    raise RuntimeError(
        "华为云 DNS API " + action + " 请求失败（HTTP " + str(status) + "）：" + detail.strip()
    )


def call_api(method, path, query, payload_obj, cfg):
    action = path
    body = ""
    if payload_obj is not None:
        body = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":"))
    host = "dns." + cfg["region"] + ".myhuaweicloud.com"
    sdk_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    authorization, content_type = build_authorization(
        method, host, path, query, body, cfg["access_key"], cfg["secret_key"], sdk_date
    )
    url = "https://" + host + path
    qs = canonical_query(query)
    if qs:
        url = url + "?" + qs
    headers = {
        "Authorization": authorization,
        "X-Sdk-Date": sdk_date,
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Accept-Encoding": "identity",
    }
    if body:
        headers["Content-Type"] = content_type
    req = Request(
        url,
        data=body.encode("utf-8") if body else None,
        method=method,
        headers=headers,
    )
    status = 0
    raw = ""
    try:
        with urlopen(req, timeout=API_TIMEOUT) as resp:
            status = int(resp.getcode() or 200)
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
    except HTTPError as exc:
        status = int(exc.code or 0)
        try:
            raw = exc.read(256 * 1024).decode("utf-8", errors="replace")
        except Exception:
            raw = ""
    except URLError as exc:
        raise RuntimeError("无法连接华为云 DNS API：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求华为云 DNS API 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))

    if status < 200 or status >= 300:
        parse_error(action, status, raw)
    try:
        data = json.loads(raw)
    except Exception:
        raise RuntimeError("华为云 DNS API " + action + " 返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("华为云 DNS API " + action + " 返回格式异常")
    if data.get("error_code") and data.get("error_msg"):
        parse_error(action, 400, raw)
    return data


def normalize_sub(value):
    sub = str(value or "").strip().lower()
    if sub in ("", "@"):
        return "@"
    return sub


def validate_config(config):
    required = [
        ("access_key", "AccessKey"),
        ("secret_key", "SecretKey"),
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
    region = str(config.get("region") or "cn-north-4").strip() or "cn-north-4"
    if not REGION_RE.match(region):
        raise ValueError("区域 Region 格式不正确（如 cn-north-4）：" + region[:40])
    domain = str(config.get("domain")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError("主域名格式不正确（如 example.com）：" + domain[:80])
    sub = normalize_sub(config.get("sub_domain"))
    if not SUB_RE.match(sub) or ".." in sub:
        raise ValueError("主机记录格式不正确（如 www 或 @）：" + sub[:80])
    ttl_raw = config.get("ttl")
    if ttl_raw is None or ttl_raw == "":
        ttl = 300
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
    return {
        "access_key": str(config.get("access_key")).strip(),
        "secret_key": str(config.get("secret_key")).strip(),
        "region": region,
        "domain": domain,
        "sub_domain": sub,
        "ttl": ttl,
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


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        ip = validate_ip(ctx)
        config = ctx.get("config") if isinstance(ctx.get("config"), dict) else {}
        cfg = validate_config(config)
        domain = cfg["domain"]
        sub = cfg["sub_domain"]
        fqdn = domain if sub == "@" else sub + "." + domain
        zone_name = domain + "."
        record_name = fqdn + "."
        log("开始同步华为云 DNS 记录 " + record_name + " -> " + ip)

        zones_data = call_api(
            "GET",
            "/v2/zones",
            {"type": "public", "name": zone_name, "limit": 500},
            None,
            cfg,
        )
        zones = zones_data.get("zones")
        if not isinstance(zones, list):
            zones = []
        zone = None
        for item in zones:
            if not isinstance(item, dict):
                continue
            if str(item.get("name") or "").strip().lower() == zone_name:
                zone = item
                break
        if zone is None:
            raise RuntimeError(
                "未找到公网域名 " + domain + " 对应的华为云 DNS Zone，请确认域名已托管到华为云公网 DNS"
            )
        zone_id = str(zone.get("id") or "").strip()
        if not zone_id:
            raise RuntimeError("华为云 DNS 返回的 Zone 缺少 ID")
        zone_path = "/v2.1/zones/" + quote(zone_id, safe="-_.~")

        listed = call_api(
            "GET",
            zone_path + "/recordsets",
            {"name": record_name, "type": "A", "limit": 500},
            None,
            cfg,
        )
        recordsets = listed.get("recordsets")
        if not isinstance(recordsets, list):
            recordsets = []
        matched = []
        for item in recordsets:
            if not isinstance(item, dict):
                continue
            if str(item.get("type") or "").upper() != "A":
                continue
            if str(item.get("name") or "").strip().lower() != record_name:
                continue
            matched.append(item)
        chosen = None
        for item in matched:
            if str(item.get("status") or "ACTIVE").upper() in ("ACTIVE", "PENDING_UPDATE", "PENDING_CREATE"):
                chosen = item
                break
        if chosen is None and matched:
            chosen = matched[0]

        if chosen is not None:
            recordset_id = str(chosen.get("id") or "").strip()
            if not recordset_id:
                raise RuntimeError("华为云 DNS 返回的记录集缺少 ID，无法更新")
            values = chosen.get("records")
            old_ip = str(values[0]).strip() if isinstance(values, list) and values else ""
            if old_ip == ip:
                message = "华为云 DNS 记录 " + record_name + " 已指向 " + ip + "，无需更新"
                log(message)
                return {
                    "ok": True,
                    "message": message,
                    "data": {
                        "domain": domain,
                        "sub_domain": sub,
                        "fqdn": fqdn,
                        "zone_id": zone_id,
                        "record_id": recordset_id,
                        "ip": ip,
                        "action": "unchanged",
                    },
                }
            call_api(
                "PUT",
                zone_path + "/recordsets/" + quote(recordset_id, safe="-_.~"),
                {},
                {"name": record_name, "type": "A", "ttl": cfg["ttl"], "records": [ip]},
                cfg,
            )
            message = "华为云 DNS 记录 " + record_name + " 已更新：" + (old_ip or "空") + " → " + ip
            log(message)
            return {
                "ok": True,
                "message": message,
                "data": {
                    "domain": domain,
                    "sub_domain": sub,
                    "fqdn": fqdn,
                    "zone_id": zone_id,
                    "record_id": recordset_id,
                    "ip": ip,
                    "old_ip": old_ip,
                    "action": "update",
                },
            }

        created = call_api(
            "POST",
            zone_path + "/recordsets",
            {},
            {"name": record_name, "type": "A", "ttl": cfg["ttl"], "records": [ip]},
            cfg,
        )
        recordset_id = str(created.get("id") or "")
        message = "华为云 DNS 记录 " + record_name + " 已创建并指向 " + ip
        log(message)
        return {
            "ok": True,
            "message": message,
            "data": {
                "domain": domain,
                "sub_domain": sub,
                "fqdn": fqdn,
                "zone_id": zone_id,
                "record_id": recordset_id,
                "ip": ip,
                "action": "create",
            },
        }
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
