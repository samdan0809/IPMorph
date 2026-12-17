"""阿里云云解析 DNS 动态更新插件。

公网 IP 变化后，通过阿里云 DNS OpenAPI（RPC 签名 HMAC-SHA1）同步指定主机记录的 A 记录：
- 记录不存在：调用 AddDomainRecord 新增
- 记录存在但 IP 不同：调用 UpdateDomainRecord 更新
- 记录已指向当前 IP：直接返回，不调用写入接口（幂等）
仅依赖 Python 标准库。
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import urllib.error
import urllib.parse
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
import uuid

DNS_ENDPOINT = "https://alidns.aliyuncs.com/"
API_VERSION = "2015-01-09"
API_TIMEOUT = 12
USER_AGENT = "IPMorph-AliyunDNS/1.0"
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SUB_RE = re.compile(r"^(?:@|\*|[a-z0-9_](?:[a-z0-9_.-]{0,98}[a-z0-9_])?)$")
LINE_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def percent_encode(value):
    return urllib.parse.quote(str(value), safe="-_.~")


def build_signed_query(params, access_key_secret, method="GET"):
    """阿里云 RPC 签名：返回完整的规范化查询串（含 Signature）。"""
    keys = sorted(params.keys())
    canonical = "&".join(percent_encode(k) + "=" + percent_encode(params[k]) for k in keys)
    string_to_sign = method + "&" + percent_encode("/") + "&" + percent_encode(canonical)
    digest = hmac.new(
        (access_key_secret + "&").encode("utf-8"),
        string_to_sign.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    signature = base64.b64encode(digest).decode("ascii")
    return canonical + "&Signature=" + percent_encode(signature)


def build_common_params(action, api_cfg, nonce=None, timestamp=None):
    params = {
        "Action": action,
        "Version": API_VERSION,
        "Format": "JSON",
        "AccessKeyId": str(api_cfg.get("access_key_id") or "").strip(),
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": nonce or uuid.uuid4().hex,
        "Timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return params


def call_api(action, biz_params, api_cfg, log):
    params = build_common_params(action, api_cfg)
    for key, value in biz_params.items():
        if value is not None:
            params[key] = value
    query = build_signed_query(params, str(api_cfg.get("access_key_secret") or ""), "GET")
    url = DNS_ENDPOINT + "?" + query
    req = Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
    )
    try:
        with urlopen(req, timeout=API_TIMEOUT) as resp:
            raw = resp.read(512 * 1024)
    except HTTPError as exc:
        body = b""
        try:
            body = exc.read(256 * 1024)
        except Exception:
            body = b""
        code = ""
        message = ""
        try:
            payload = json.loads(body.decode("utf-8", errors="replace"))
            code = str(payload.get("Code") or "")
            message = str(payload.get("Message") or "")
        except Exception:
            message = body.decode("utf-8", errors="replace")[:200]
        detail = (" " + code if code else "") + (": " + message if message else "")
        if code == "InvalidAccessKeyId.NotFound" or code == "SignatureDoesNotMatch" or exc.code in (401, 403):
            raise RuntimeError(
                "阿里云鉴权失败（" + (code or "HTTP " + str(exc.code)) + "），请检查 AccessKey ID/Secret 与云解析权限"
            )
        raise RuntimeError(
            "阿里云 DNS API " + action + " 请求失败（HTTP " + str(exc.code) + "）" + truncate(detail, 240)
        )
    except URLError as exc:
        raise RuntimeError("无法连接阿里云 DNS API：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("调用阿里云 DNS API 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))

    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        raise RuntimeError("阿里云 DNS API " + action + " 返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("阿里云 DNS API " + action + " 返回格式异常")
    if data.get("Code") and data.get("Message"):
        code = str(data.get("Code"))
        message = str(data.get("Message"))
        if code == "InvalidAccessKeyId.NotFound" or code == "SignatureDoesNotMatch":
            raise RuntimeError("阿里云鉴权失败（" + code + "），请检查 AccessKey ID/Secret 与云解析权限")
        raise RuntimeError("阿里云 DNS API " + action + " 失败：" + code + ": " + truncate(message, 200))
    return data


def normalize_sub(value):
    sub = str(value or "").strip().lower()
    if sub in ("", "@"):
        return "@"
    return sub


def fqdn_for(domain, sub):
    if sub == "@":
        return domain
    return sub + "." + domain


def validate_config(config):
    required = [
        ("access_key_id", "AccessKey ID"),
        ("access_key_secret", "AccessKey Secret"),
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
    domain = str(config.get("domain")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError("主域名格式不正确（如 example.com）：" + domain[:80])
    sub = normalize_sub(config.get("sub_domain"))
    if not SUB_RE.match(sub) or ".." in sub:
        raise ValueError("主机记录格式不正确（如 www 或 @）：" + sub[:80])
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
    line = str(config.get("line") or "default").strip() or "default"
    if not LINE_RE.match(line):
        raise ValueError("解析线路格式不正确（如 default）：" + line[:40])
    return {
        "access_key_id": str(config.get("access_key_id")).strip(),
        "access_key_secret": str(config.get("access_key_secret")).strip(),
        "domain": domain,
        "sub_domain": sub,
        "ttl": ttl,
        "line": line,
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
        fqdn = fqdn_for(domain, sub)
        api_cfg = {
            "access_key_id": cfg["access_key_id"],
            "access_key_secret": cfg["access_key_secret"],
        }
        log("开始同步阿里云 DNS 记录 " + fqdn + " -> " + ip)
        data = call_api(
            "DescribeDomainRecords",
            {"DomainName": domain, "RRKeyWord": sub, "Type": "A", "PageSize": 500, "PageNumber": 1},
            api_cfg,
            log,
        )
        container = data.get("DomainRecords")
        records = container.get("Record") if isinstance(container, dict) else None
        if not isinstance(records, list):
            records = []
        matched = []
        for item in records:
            if not isinstance(item, dict):
                continue
            if str(item.get("Type") or "").upper() != "A":
                continue
            if str(item.get("RR") or "").lower() != sub:
                continue
            matched.append(item)
        chosen = None
        for item in matched:
            if str(item.get("Status") or "ENABLE").upper() == "ENABLE":
                chosen = item
                break
        if chosen is None and matched:
            chosen = matched[0]

        if chosen is not None:
            old_ip = str(chosen.get("Value") or "").strip()
            record_id = str(chosen.get("RecordId") or "").strip()
            if old_ip == ip:
                message = "阿里云 DNS 记录 " + fqdn + " 已指向 " + ip + "，无需更新"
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
            line = str(chosen.get("Line") or cfg["line"]).strip() or cfg["line"]
            call_api(
                "UpdateDomainRecord",
                {
                    "RecordId": record_id,
                    "RR": sub,
                    "Type": "A",
                    "Value": ip,
                    "TTL": cfg["ttl"],
                    "Line": line,
                },
                api_cfg,
                log,
            )
            message = "阿里云 DNS 记录 " + fqdn + " 已更新：" + (old_ip or "空") + " → " + ip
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
                    "record_id": record_id,
                    "action": "update",
                },
            }

        created = call_api(
            "AddDomainRecord",
            {
                "DomainName": domain,
                "RR": sub,
                "Type": "A",
                "Value": ip,
                "TTL": cfg["ttl"],
                "Line": cfg["line"],
            },
            api_cfg,
            log,
        )
        record_id = str(created.get("RecordId") or "")
        message = "阿里云 DNS 记录 " + fqdn + " 已创建并指向 " + ip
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
