"""阿里云 ECS 安全组防火墙联动插件。

依据当前公网 IP 同步安全组入方向规则：
- 保留：描述、协议、端口、来源 IP/32 均匹配目标状态的规则
- 新增：目标端口缺失的放行规则（先新增，失败时不会删除旧规则）
- 清理：描述匹配但 IP/端口/协议已过期的旧规则

接口签名使用阿里云 RPC 签名（HMAC-SHA1），仅依赖标准库。
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

ECS_ENDPOINT = "https://ecs.aliyuncs.com/"
API_VERSION = "2014-05-26"
MAX_PORTS = 100
API_TIMEOUT = 15


def percent_encode(value):
    return urllib.parse.quote(str(value), safe="-_.~")


def build_signed_query(params, access_key_secret, method="GET"):
    """阿里云 RPC 签名：返回完整的规范化查询串（不含 Signature）。"""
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


def build_common_params(action, config, nonce=None, timestamp=None):
    secret = str(config.get("access_key_secret") or "").strip()
    params = {
        "Action": action,
        "Version": API_VERSION,
        "Format": "JSON",
        "AccessKeyId": str(config.get("access_key_id") or "").strip(),
        "SignatureMethod": "HMAC-SHA1",
        "SignatureType": "",
        "SignatureVersion": "1.0",
        "SignatureNonce": nonce or uuid.uuid4().hex,
        "Timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "RegionId": str(config.get("region_id") or "").strip(),
    }
    return params, secret


def call_ecs_api(action, biz_params, config, log):
    """调用阿里云 ECS OpenAPI，返回解析后的 JSON 字典。"""
    params, secret = build_common_params(action, config)
    for key, value in biz_params.items():
        if value is not None:
            params[key] = value
    query = build_signed_query(params, secret, "GET")
    url = ECS_ENDPOINT + "?" + query
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "IPMorph-AliyunFirewall/1.0",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=API_TIMEOUT) as resp:
            raw = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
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
        if code == "InvalidAccessKeyId.NotFound" or code == "SignatureDoesNotMatch":
            raise RuntimeError(
                "阿里云鉴权失败（" + (code or "HTTP " + str(exc.code)) + "），请检查 AccessKey ID/Secret 与地域配置"
            )
        raise RuntimeError(
            "阿里云 API " + action + " 请求失败（HTTP " + str(exc.code) + "）" + detail[:300]
        )
    except urllib.error.URLError as exc:
        raise RuntimeError("无法连接阿里云 API：" + str(exc.reason)[:200])
    except Exception as exc:
        raise RuntimeError("调用阿里云 API 异常：" + type(exc).__name__ + ": " + str(exc)[:200])

    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        raise RuntimeError("阿里云 API " + action + " 返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("阿里云 API " + action + " 返回格式异常")
    if data.get("Code") and data.get("Message"):
        raise RuntimeError("阿里云 API " + action + " 失败：" + str(data.get("Code")) + ": " + str(data.get("Message"))[:200])
    return data


def parse_ports(raw):
    text = str(raw or "").strip()
    if not text:
        raise ValueError("端口列表不能为空")
    ports = []
    for part in re.split(r"[,，;；\s]+", text):
        if not part:
            continue
        if not part.isdigit():
            raise ValueError("端口格式错误（仅支持单个端口，用逗号分隔）：" + part[:20])
        port = int(part)
        if port < 1 or port > 65535:
            raise ValueError("端口超出范围（1-65535）：" + part)
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ValueError("端口列表不能为空")
    if len(ports) > MAX_PORTS:
        raise ValueError("端口数量过多（最多 " + str(MAX_PORTS) + " 个）")
    return ports


def validate_config(config):
    required = [
        ("access_key_id", "AccessKey ID"),
        ("access_key_secret", "AccessKey Secret"),
        ("region_id", "地域 RegionId"),
        ("security_group_id", "安全组 ID"),
        ("ports", "放行端口"),
        ("rule_description", "规则描述"),
    ]
    missing = []
    for key, label in required:
        val = config.get(key)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(label)
    if missing:
        raise ValueError("缺少必填配置：" + "、".join(missing))
    protocol = str(config.get("protocol") or "tcp").strip().lower()
    if protocol not in ("tcp", "udp"):
        raise ValueError("协议仅支持 tcp 或 udp")
    region = str(config.get("region_id")).strip()
    if not re.match(r"^[a-z0-9-]{2,40}$", region):
        raise ValueError("地域 RegionId 格式不正确")
    sg = str(config.get("security_group_id")).strip()
    if not re.match(r"^sg-[A-Za-z0-9]{6,40}$", sg):
        raise ValueError("安全组 ID 格式不正确（应以 sg- 开头）")
    description = str(config.get("rule_description")).strip()
    if len(description) > 100:
        raise ValueError("规则描述过长（最多 100 个字符）")
    return {
        "access_key_id": str(config.get("access_key_id")).strip(),
        "access_key_secret": str(config.get("access_key_secret")).strip(),
        "region_id": region,
        "security_group_id": sg,
        "ports": parse_ports(config.get("ports")),
        "rule_description": description,
        "protocol": protocol,
    }


def normalize_cidr(rule):
    raw = str(rule.get("SourceCidrIp") or "").strip()
    if not raw:
        return ""
    if "/" not in raw:
        raw = raw + "/32"
    return raw


def plan_changes(rules, ip, ports, protocol, description):
    """根据现有规则计算需要新增/清理/保留的规则集合。"""
    target_cidr = ip + "/32"
    desired_ranges = set(str(p) + "/" + str(p) for p in ports)
    managed = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if str(rule.get("Description") or "") != description:
            continue
        direction = str(rule.get("Direction") or "ingress").lower()
        if direction != "ingress":
            continue
        managed.append(rule)

    kept = []
    stale = []
    kept_ranges = set()
    kept_cidrs = set()
    for rule in managed:
        port_range = str(rule.get("PortRange") or "")
        cidr = normalize_cidr(rule)
        rule_protocol = str(rule.get("IpProtocol") or "").lower()
        if (
            rule_protocol == protocol
            and port_range in desired_ranges
            and cidr == target_cidr
        ):
            kept.append(rule)
            kept_ranges.add(port_range)
            kept_cidrs.add(cidr)
        else:
            stale.append(rule)

    to_add = []
    for port in ports:
        port_range = str(port) + "/" + str(port)
        if port_range not in kept_ranges:
            to_add.append({"port": port, "port_range": port_range, "cidr": target_cidr})
    return kept, stale, to_add


def revoke_args(rule):
    return {
        "SecurityGroupId": str(rule.get("SecurityGroupId") or ""),
        "IpProtocol": str(rule.get("IpProtocol") or "tcp"),
        "PortRange": str(rule.get("PortRange") or ""),
        "SourceCidrIp": str(rule.get("SourceCidrIp") or ""),
    }


def run(ctx):
    log = ctx["log"]
    config = ctx["config"] if isinstance(ctx.get("config"), dict) else {}
    ip = str(ctx.get("ip") or "").strip()

    if not ip:
        return {"ok": False, "message": "未获取到当前公网 IP，无法更新防火墙规则"}
    try:
        ip_obj = ipaddress.IPv4Address(ip)
    except ValueError:
        return {"ok": False, "message": "当前 IP 不是合法的 IPv4 地址：" + ip[:40]}
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or not ip_obj.is_global:
        return {"ok": False, "message": "当前 IP 不是公网 IPv4 地址，拒绝写入安全组：" + ip}

    try:
        cfg = validate_config(config)
    except ValueError as exc:
        return {"ok": False, "message": str(exc)}

    sg = cfg["security_group_id"]
    region = cfg["region_id"]
    protocol = cfg["protocol"]
    ports = cfg["ports"]
    description = cfg["rule_description"]
    target_cidr = ip + "/32"

    api_cfg = {
        "access_key_id": cfg["access_key_id"],
        "access_key_secret": cfg["access_key_secret"],
        "region_id": region,
    }

    log("开始同步安全组 " + sg + "（" + region + "），目标 IP " + target_cidr + "，端口 " + ",".join(str(p) for p in ports))

    try:
        data = call_ecs_api(
            "DescribeSecurityGroupAttribute",
            {"SecurityGroupId": sg, "Direction": "ingress"},
            api_cfg,
            log,
        )
    except RuntimeError as exc:
        return {"ok": False, "message": str(exc)}

    permissions = data.get("Permissions")
    rules = []
    if isinstance(permissions, dict):
        raw_rules = permissions.get("Permission")
        if isinstance(raw_rules, list):
            rules = raw_rules

    kept, stale, to_add = plan_changes(rules, ip, ports, protocol, description)
    log("现有规则 " + str(len(rules)) + " 条，其中描述匹配 " + str(len(kept) + len(stale)) + " 条：需新增 " + str(len(to_add)) + " 条，需清理 " + str(len(stale)) + " 条，保留 " + str(len(kept)) + " 条")

    added = []
    add_errors = []
    for item in to_add:
        try:
            call_ecs_api(
                "AuthorizeSecurityGroup",
                {
                    "SecurityGroupId": sg,
                    "IpProtocol": protocol,
                    "PortRange": item["port_range"],
                    "SourceCidrIp": target_cidr,
                    "Description": description,
                },
                api_cfg,
                log,
            )
            added.append(item["port_range"])
            log("已放行端口 " + item["port_range"] + "（来源 " + target_cidr + "）")
        except RuntimeError as exc:
            add_errors.append(str(exc))
            log("放行端口 " + item["port_range"] + " 失败：" + str(exc))

    removed = []
    remove_errors = []
    if not add_errors:
        for rule in stale:
            args = revoke_args(rule)
            args["SecurityGroupId"] = sg
            try:
                call_ecs_api("RevokeSecurityGroup", args, api_cfg, log)
                removed.append(
                    str(rule.get("IpProtocol") or "") + " " + str(rule.get("PortRange") or "") + " " + normalize_cidr(rule)
                )
                log("已清理旧规则 " + str(rule.get("IpProtocol") or "") + " " + str(rule.get("PortRange") or "") + " 来源 " + normalize_cidr(rule))
            except RuntimeError as exc:
                remove_errors.append(str(exc))
                log("清理旧规则失败：" + str(exc))
    else:
        log("存在新增失败，为保留现有访问权限，本次不清理旧规则")

    state = {
        "last_applied_ip": ip,
        "last_ports": ports,
        "last_security_group_id": sg,
        "last_region_id": region,
        "last_protocol": protocol,
        "last_rule_description": description,
        "updated_at": ctx.get("timestamp"),
    }
    result_data = {
        "ip": ip,
        "security_group_id": sg,
        "region_id": region,
        "protocol": protocol,
        "ports": ports,
        "added": added,
        "removed": removed,
        "kept": [str(r.get("PortRange") or "") for r in kept],
    }

    errors = add_errors + remove_errors
    if errors:
        summary = "安全组 " + sg + " 同步未完全成功：新增 " + str(len(added)) + " 条，清理 " + str(len(removed)) + " 条；" + errors[0][:200]
        return {"ok": False, "message": summary, "data": result_data}

    if not added and not removed:
        summary = "规则已是最新状态：安全组 " + sg + " 已放行 " + target_cidr + " 的端口 " + ",".join(str(p) for p in ports) + "（" + protocol + "）"
    else:
        summary = (
            "安全组 " + sg + " 更新完成：新增 " + str(len(added)) + " 条，清理旧规则 " + str(len(removed)) + " 条，保留 " + str(len(kept))
            + " 条（" + protocol + " " + target_cidr + "，端口 " + ",".join(str(p) for p in ports) + "）"
        )
    return {"ok": True, "message": summary, "data": result_data, "state": state}
