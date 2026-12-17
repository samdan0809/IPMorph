"""腾讯云 DNSPod API 3.0 动态更新插件。

通过 dnspod.tencentcloudapi.com 的 DescribeRecordList / ModifyRecord / CreateRecord 接口同步 A 记录：
- 记录不存在：CreateRecord 新增
- 记录存在但 IP 不同：ModifyRecord 更新
- 记录已指向当前 IP：跳过（幂等）
请求使用腾讯云 API 3.0 的 TC3-HMAC-SHA256 签名，仅依赖 Python 标准库。
"""

import hashlib
import hmac
import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

API_HOST = "dnspod.tencentcloudapi.com"
API_ENDPOINT = "https://dnspod.tencentcloudapi.com/"
API_VERSION = "2021-03-23"
SERVICE = "dnspod"
API_TIMEOUT = 12
USER_AGENT = "IPMorph-TencentCloudDNSPod/1.0.0"
CONTENT_TYPE = "application/json; charset=utf-8"
EMPTY_RECORD_CODES = ("ResourceNotFound.NoDataOfRecord",)
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
SUB_RE = re.compile(r"^(?:@|\*|[a-z0-9_](?:[a-z0-9_.-]{0,98}[a-z0-9_])?)$")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hmac_sha256(key, message):
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def build_authorization(secret_id, secret_key, action, payload, timestamp):
    """按腾讯云 API 3.0 TC3-HMAC-SHA256 规范生成 Authorization 头。"""
    ts = int(timestamp)
    date = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    canonical_headers = (
        "content-type:" + CONTENT_TYPE + "\n"
        "host:" + API_HOST + "\n"
        "x-tc-action:" + action.lower() + "\n"
    )
    signed_headers = "content-type;host;x-tc-action"
    canonical_request = (
        "POST\n/\n\n"
        + canonical_headers
        + "\n"
        + signed_headers
        + "\n"
        + sha256_hex(payload)
    )
    credential_scope = date + "/" + SERVICE + "/tc3_request"
    string_to_sign = (
        "TC3-HMAC-SHA256\n"
        + str(ts)
        + "\n"
        + credential_scope
        + "\n"
        + sha256_hex(canonical_request)
    )
    secret_date = hmac_sha256(("TC3" + secret_key).encode("utf-8"), date)
    secret_service = hmac_sha256(secret_date, SERVICE)
    secret_signing = hmac_sha256(secret_service, "tc3_request")
    signature = hmac.new(secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return (
        "TC3-HMAC-SHA256 Credential=" + secret_id + "/" + credential_scope
        + ", SignedHeaders=" + signed_headers + ", Signature=" + signature
    )


def call_api(action, body, cfg, ignore_error_codes=()):
    timestamp = int(time.time())
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
    authorization = build_authorization(cfg["secret_id"], cfg["secret_key"], action, payload, timestamp)
    req = Request(
        API_ENDPOINT,
        data=payload.encode("utf-8"),
        method="POST",
        headers={
            "Authorization": authorization,
            "Content-Type": CONTENT_TYPE,
            "X-TC-Action": action,
            "X-TC-Timestamp": str(timestamp),
            "X-TC-Version": API_VERSION,
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
    )
    status = 0
    raw = ""
    try:
        with urlopen(req, timeout=API_TIMEOUT) as resp:
            status = int(resp.getcode() or 0)
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
    except HTTPError as exc:
        status = int(exc.code or 0)
        try:
            raw = exc.read(256 * 1024).decode("utf-8", errors="replace")
        except Exception:
            raw = ""
    except URLError as exc:
        raise RuntimeError("无法连接腾讯云 DNSPod API：" + truncate(exc.reason, 160))
    except Exception as exc:
        raise RuntimeError("请求腾讯云 DNSPod API 异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))

    try:
        data = json.loads(raw)
    except Exception:
        if status != 200:
            raise RuntimeError(
                "腾讯云 DNSPod API " + action + " 请求失败（HTTP " + str(status) + "）：" + truncate(raw, 160)
            )
        raise RuntimeError("腾讯云 DNSPod API " + action + " 返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("腾讯云 DNSPod API " + action + " 返回格式异常")
    resp = data.get("Response")
    if not isinstance(resp, dict):
        if status != 200:
            raise RuntimeError(
                "腾讯云 DNSPod API " + action + " 请求失败（HTTP " + str(status) + "）：" + truncate(raw, 160)
            )
        raise RuntimeError("腾讯云 DNSPod API " + action + " 返回格式异常")
    err = resp.get("Error")
    if isinstance(err, dict):
        code = str(err.get("Code") or "")
        message = str(err.get("Message") or "")
        if code and code in ignore_error_codes:
            return resp
        if code.startswith("AuthFailure.") or code in ("UnauthorizedOperation", "InvalidCredential"):
            raise RuntimeError(
                "腾讯云鉴权失败（" + code + "）：" + truncate(message, 160) + "，请检查 SecretId/SecretKey 及 DNSPod 权限"
            )
        raise RuntimeError(
            "腾讯云 DNSPod API " + action + " 失败（" + (code or "未知错误") + "）：" + truncate(message, 200)
        )
    if status != 200:
        raise RuntimeError(
            "腾讯云 DNSPod API " + action + " 请求失败（HTTP " + str(status) + "）：" + truncate(raw, 160)
        )
    return resp


def normalize_sub(value):
    sub = str(value or "").strip().lower()
    if sub in ("", "@"):
        return "@"
    return sub


def validate_config(config):
    required = [
        ("secret_id", "SecretId"),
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
    return {
        "secret_id": str(config.get("secret_id")).strip(),
        "secret_key": str(config.get("secret_key")).strip(),
        "domain": domain,
        "sub_domain": sub,
        "record_line": record_line,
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


def record_value(rec):
    value = rec.get("Value")
    if value is None:
        value = rec.get("RecordValue")
    return str(value or "").strip()


def record_name(rec):
    name = rec.get("Name")
    if name is None:
        name = rec.get("SubDomain")
    return str(name or "").strip().lower()


def record_type(rec):
    typ = rec.get("Type")
    if typ is None:
        typ = rec.get("RecordType")
    return str(typ or "").strip().upper()


def record_line(rec):
    line = rec.get("Line")
    if line is None:
        line = rec.get("RecordLine")
    return str(line or "").strip()


def record_line_id(rec):
    line_id = rec.get("LineId")
    if line_id is None:
        line_id = rec.get("RecordLineId")
    return str(line_id or "").strip()


def record_status(rec):
    return str(rec.get("Status") or "ENABLE").strip().upper()


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        ip = validate_ip(ctx)
        config = ctx.get("config") if isinstance(ctx.get("config"), dict) else {}
        cfg = validate_config(config)
        domain = cfg["domain"]
        sub = cfg["sub_domain"]
        fqdn = domain if sub == "@" else sub + "." + domain
        log("开始同步腾讯云 DNSPod 记录 " + fqdn + " -> " + ip)
        resp = call_api(
            "DescribeRecordList",
            {"Domain": domain, "SubDomain": sub, "RecordType": "A", "Limit": 100, "Offset": 0},
            cfg,
            EMPTY_RECORD_CODES,
        )
        records = resp.get("RecordList")
        if not isinstance(records, list):
            records = []
        matched = []
        for item in records:
            if not isinstance(item, dict):
                continue
            if record_type(item) != "A":
                continue
            if record_name(item) != sub:
                continue
            matched.append(item)
        chosen = None
        for item in matched:
            if record_status(item) != "DISABLE":
                chosen = item
                break
        if chosen is None and matched:
            chosen = matched[0]

        if chosen is not None:
            old_ip = record_value(chosen)
            record_id_raw = chosen.get("RecordId")
            record_id = str(record_id_raw if record_id_raw is not None else "").strip()
            if not record_id:
                raise RuntimeError("腾讯云 DNSPod 返回的记录缺少 RecordId，无法更新")
            if old_ip == ip:
                message = "腾讯云 DNSPod 记录 " + fqdn + " 已指向 " + ip + "，无需更新"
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
            existing_line = record_line(chosen) or cfg["record_line"]
            existing_line_id = record_line_id(chosen)
            modify_body = {
                "Domain": domain,
                "RecordId": int(record_id) if record_id.isdigit() else record_id,
                "SubDomain": sub,
                "RecordType": "A",
                "RecordLine": existing_line,
                "Value": ip,
                "TTL": cfg["ttl"],
            }
            if existing_line_id != "":
                modify_body["RecordLineId"] = existing_line_id
            modified = call_api("ModifyRecord", modify_body, cfg)
            result_id = str(modified.get("RecordId") or record_id)
            message = "腾讯云 DNSPod 记录 " + fqdn + " 已更新：" + (old_ip or "空") + " → " + ip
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
            "CreateRecord",
            {
                "Domain": domain,
                "SubDomain": sub,
                "RecordType": "A",
                "RecordLine": cfg["record_line"],
                "Value": ip,
                "TTL": cfg["ttl"],
            },
            cfg,
        )
        record_id = str(created.get("RecordId") or "")
        message = "腾讯云 DNSPod 记录 " + fqdn + " 已创建并指向 " + ip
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
