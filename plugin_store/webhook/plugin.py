"""通用 Webhook 插件：IP 变化时向自定义 URL 发起 HTTP POST / GET 请求。

占位符：{event} {trigger} {changed} {ip} {old_ip} {provider} {time} {title} {content}
"""

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote_plus, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "transfer-encoding",
        "upgrade",
        "expect",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
    }
)
DEFAULT_QUERY_TEMPLATE = (
    "event={event}&trigger={trigger}&changed={changed}&ip={ip}&old_ip={old_ip}"
    "&provider={provider}&time={time}&title={title}&content={content}"
)
CONTENT_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")


def truncate(text, limit):
    text = str(text or "")
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."


def build_title(ctx, config):
    title = str(config.get("title") or "").strip()
    if title:
        return truncate(title, 120)
    old_ip = str(ctx.get("old_ip") or "").strip()
    ip = str(ctx.get("ip") or "").strip()
    if old_ip and old_ip != ip:
        return "公网 IP 变化：" + old_ip + " → " + ip
    return "公网 IP 变更通知：" + (ip or "未知")


def build_content(ctx):
    old_ip = str(ctx.get("old_ip") or "").strip()
    ip = str(ctx.get("ip") or "").strip()
    lines = []
    if old_ip and old_ip != ip:
        lines.append("旧 IP：" + old_ip)
    lines.append("当前 IP：" + (ip or "未知"))
    lines.append("时间：" + str(ctx.get("timestamp") or ""))
    provider = str(ctx.get("provider") or "").strip()
    if provider:
        lines.append("探测接口：" + provider)
    trigger = str(ctx.get("trigger") or "").strip()
    trigger_names = {"monitor": "定时监听", "install": "安装后自动触发", "manual": "手动运行"}
    if trigger:
        lines.append("触发方式：" + trigger_names.get(trigger, trigger))
    return "\n".join(lines)


def http_request(req):
    try:
        with urlopen(req, timeout=15) as resp:
            status = resp.getcode()
            raw = resp.read(64 * 1024)
            return int(status or 0), raw.decode("utf-8", errors="replace")
    except HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(64 * 1024)
        except Exception:
            raw = b""
        return int(exc.code or 0), raw.decode("utf-8", errors="replace")
    except URLError as exc:
        raise RuntimeError("Webhook 请求失败：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("Webhook 请求异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def validate_url(raw):
    url = str(raw or "").strip()
    if not url:
        raise ValueError("缺少必填配置：目标 URL")
    if any(ch.isspace() for ch in url):
        raise ValueError("目标 URL 不能包含空白字符")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("目标 URL 格式不正确（需以 http:// 或 https:// 开头）")
    if parsed.username or parsed.password:
        raise ValueError("目标 URL 不应包含用户名或密码，请改用自定义请求头")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("目标 URL 端口不正确")
    if port not in (None, 80, 443):
        raise ValueError("目标 URL 仅支持 80/443 端口（沙箱网络限制）")
    clean = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", parsed.query, ""))
    return clean, parsed


def build_values(ctx, title, content):
    old_ip = str(ctx.get("old_ip") or "").strip()
    return {
        "event": str(ctx.get("event") or ""),
        "trigger": str(ctx.get("trigger") or ""),
        "changed": "true" if bool(ctx.get("changed")) else "false",
        "ip": str(ctx.get("ip") or "").strip(),
        "old_ip": old_ip,
        "provider": str(ctx.get("provider") or "").strip(),
        "time": str(ctx.get("timestamp") or ""),
        "title": title,
        "content": content,
    }


def render(template, values, mode):
    out = str(template)
    for key, value in values.items():
        text = str(value)
        if mode == "json" and key != "changed":
            replacement = json.dumps(text, ensure_ascii=False)[1:-1]
        elif mode == "form":
            replacement = quote_plus(text)
        else:
            replacement = text
        out = out.replace("{" + key + "}", replacement)
    return out


def default_body(values, content_type):
    if content_type == "application/json":
        payload = {
            "event": values["event"],
            "trigger": values["trigger"],
            "changed": values["changed"] == "true",
            "ip": values["ip"],
            "old_ip": values["old_ip"],
            "provider": values["provider"],
            "time": values["time"],
            "title": values["title"],
            "content": values["content"],
        }
        return json.dumps(payload, ensure_ascii=False)
    if content_type == "application/x-www-form-urlencoded":
        fields = {}
        for key, value in values.items():
            fields[key] = value
        return urlencode(fields)
    return values["title"] + "\n" + values["content"]


def parse_headers(raw, values):
    headers = {}
    text = str(raw or "").strip()
    if not text:
        return headers
    try:
        custom = json.loads(text)
    except Exception:
        raise ValueError("自定义请求头不是合法的 JSON")
    if not isinstance(custom, dict):
        raise ValueError("自定义请求头必须是 JSON 对象")
    if len(custom) > 20:
        raise ValueError("自定义请求头过多（最多 20 个）")
    for name, value in custom.items():
        if not isinstance(name, str) or not HEADER_NAME_RE.match(name):
            raise ValueError("请求头名称不合法：" + truncate(str(name), 40))
        if name.lower() in FORBIDDEN_HEADERS:
            raise ValueError("请求头不允许设置：" + name)
        if not isinstance(value, str):
            raise ValueError("请求头 " + name + " 的值必须是字符串")
        if len(value) > 2000 or "\r" in value or "\n" in value:
            raise ValueError("请求头 " + name + " 的值不合法")
        headers[name] = render(value, values, "raw")
    return headers


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        url, parsed = validate_url(config.get("url"))
        method = str(config.get("method") or "POST").strip().upper()
        if method not in ("POST", "GET"):
            raise ValueError("不支持的请求方法：" + method)
        content_type = str(config.get("content_type") or "application/json").strip().lower()
        if content_type not in CONTENT_TYPES:
            raise ValueError("不支持的请求体类型：" + content_type)
        title = build_title(ctx, config)
        content = build_content(ctx)
        values = build_values(ctx, title, content)
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
        }
        custom_headers = parse_headers(config.get("headers"), values)
        has_content_type = False
        for name, value in custom_headers.items():
            headers[name] = value
            if name.lower() == "content-type":
                has_content_type = True

        if method == "GET":
            query_template = str(config.get("query_template") or "").strip() or DEFAULT_QUERY_TEMPLATE
            query = render(query_template, values, "form")
            full_query = parsed.query + "&" + query if parsed.query else query
            final_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", full_query, ""))
            req = Request(final_url, method="GET", headers=headers)
        else:
            template = str(config.get("body_template") or "").strip()
            if template:
                if content_type == "application/json":
                    body_text = render(template, values, "json")
                    try:
                        json.loads(body_text)
                    except Exception:
                        raise ValueError("请求体模板替换后不是合法的 JSON，请检查模板引号与占位符")
                elif content_type == "application/x-www-form-urlencoded":
                    body_text = render(template, values, "form")
                else:
                    body_text = render(template, values, "raw")
            else:
                body_text = default_body(values, content_type)
            if not has_content_type:
                headers["Content-Type"] = content_type + ("; charset=utf-8" if content_type != "application/x-www-form-urlencoded" else "")
            req = Request(url, data=body_text.encode("utf-8"), method="POST", headers=headers)
        status, text = http_request(req)
        if status < 200 or status >= 300:
            detail = ("：" + truncate(text, 160)) if text else ""
            error = "Webhook 请求失败（HTTP " + str(status) + "）" + detail
            return {"ok": False, "message": error, "error": error, "data": {"status": status, "method": method}}
        log("Webhook 请求成功（HTTP " + str(status) + "）")
        return {
            "ok": True,
            "message": "Webhook 请求成功（HTTP " + str(status) + "）",
            "data": {"status": status, "method": method, "response": truncate(text, 300)},
        }
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
