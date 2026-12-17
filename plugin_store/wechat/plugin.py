"""微信公众号模板消息推送插件。

说明：
- 通过 cgi-bin/token 获取 access_token，并在插件 state 中缓存复用；
- 通过 cgi-bin/message/template/send 下发模板消息；
- 模板字段可通过 data_template 配置映射到通知内容。
"""

import json
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

USER_AGENT = "IPMorph-Notifier/1.0"
DEFAULT_TEMPLATE = '{"first":"{title}","keyword1":"{ip}","keyword2":"{time}","remark":"{detail}"}'
FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
INVALID_TOKEN_CODES = (40001, 40014, 42001)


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
        with urlopen(req, timeout=12) as resp:
            status = resp.getcode()
            raw = resp.read(128 * 1024)
            return int(status or 0), raw.decode("utf-8", errors="replace")
    except HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(64 * 1024)
        except Exception:
            raw = b""
        return int(exc.code or 0), raw.decode("utf-8", errors="replace")
    except URLError as exc:
        raise RuntimeError("无法连接微信接口：" + truncate(str(exc.reason), 160))
    except Exception as exc:
        raise RuntimeError("请求微信接口异常：" + type(exc).__name__ + ": " + truncate(str(exc), 160))


def parse_json(text):
    try:
        data = json.loads(text)
    except Exception:
        raise RuntimeError("微信接口返回了无法解析的响应")
    if not isinstance(data, dict):
        raise RuntimeError("微信接口返回格式异常")
    return data


def fetch_access_token(appid, appsecret):
    query = urlencode({"grant_type": "client_credential", "appid": appid, "secret": appsecret})
    req = Request(
        "https://api.weixin.qq.com/cgi-bin/token?" + query,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
    )
    status, text = http_request(req)
    if status != 200:
        raise RuntimeError("获取微信 access_token 失败（HTTP " + str(status) + "）")
    data = parse_json(text)
    token = data.get("access_token")
    if not token:
        raise RuntimeError(
            "获取微信 access_token 失败（errcode=" + str(data.get("errcode")) + "）：" + truncate(data.get("errmsg") or "", 160)
        )
    expires_in = data.get("expires_in")
    try:
        seconds = int(expires_in)
    except (TypeError, ValueError):
        seconds = 7200
    if seconds < 60:
        seconds = 60
    return str(token), int(time.time()) + seconds


def render_data(config, ctx, title, content):
    raw = str(config.get("data_template") or "").strip() or DEFAULT_TEMPLATE
    try:
        mapping = json.loads(raw)
    except Exception:
        raise ValueError("模板字段映射不是合法的 JSON")
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("模板字段映射必须是非空 JSON 对象")
    if len(mapping) > 30:
        raise ValueError("模板字段映射字段过多（最多 30 个）")
    values = {
        "{title}": title,
        "{ip}": str(ctx.get("ip") or ""),
        "{old_ip}": str(ctx.get("old_ip") or ""),
        "{time}": str(ctx.get("timestamp") or ""),
        "{event}": str(ctx.get("event") or ""),
        "{trigger}": str(ctx.get("trigger") or ""),
        "{provider}": str(ctx.get("provider") or ""),
        "{detail}": content,
    }
    result = {}
    for key, spec in mapping.items():
        if not isinstance(key, str) or not FIELD_NAME_RE.match(key):
            raise ValueError("模板字段名不合法：" + truncate(str(key), 30))
        color = None
        if isinstance(spec, dict):
            value = spec.get("value")
            if value is None:
                value = ""
            raw_color = spec.get("color")
            if isinstance(raw_color, str) and COLOR_RE.match(raw_color.strip()):
                color = raw_color.strip()
        else:
            value = spec
        if not isinstance(value, (str, int, float)) or isinstance(value, bool):
            raise ValueError("模板字段 " + key + " 的值必须是字符串")
        rendered = str(value)
        for token, replacement in values.items():
            rendered = rendered.replace(token, replacement)
        field = {"value": truncate(rendered, 500)}
        if color:
            field["color"] = color
        result[key] = field
    return result


def send_template(token, payload):
    url = "https://api.weixin.qq.com/cgi-bin/message/template/send?access_token=" + quote(token, safe="")
    req = Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        method="POST",
        headers={
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
    )
    status, text = http_request(req)
    if status != 200:
        raise RuntimeError("微信模板消息接口返回 HTTP " + str(status))
    return parse_json(text)


def run(ctx):
    log = ctx.get("log") or (lambda message: None)
    try:
        config = ctx.get("config") or {}
        appid = str(config.get("appid") or "").strip()
        appsecret = str(config.get("appsecret") or "").strip()
        openid = str(config.get("openid") or "").strip()
        template_id = str(config.get("template_id") or "").strip()
        missing = []
        if not appid:
            missing.append("AppID")
        if not appsecret:
            missing.append("AppSecret")
        if not openid:
            missing.append("接收者 OpenID")
        if not template_id:
            missing.append("模板 ID")
        if missing:
            raise ValueError("缺少必填配置：" + "、".join(missing))
        if any(ch.isspace() for ch in appid) or len(appid) > 64:
            raise ValueError("AppID 格式不正确")
        if any(ch.isspace() for ch in appsecret) or len(appsecret) > 128:
            raise ValueError("AppSecret 格式不正确")
        if any(ch.isspace() for ch in openid) or len(openid) > 128:
            raise ValueError("接收者 OpenID 格式不正确")
        if any(ch.isspace() for ch in template_id) or len(template_id) > 128:
            raise ValueError("模板 ID 格式不正确")
        jump_url = str(config.get("url") or "").strip()
        if jump_url:
            if not (jump_url.startswith("http://") or jump_url.startswith("https://")) or len(jump_url) > 1024:
                raise ValueError("点击跳转链接必须以 http:// 或 https:// 开头且不超过 1024 字符")
        title = build_title(ctx, config)
        content = build_content(ctx)
        data = render_data(config, ctx, title, content)
        payload = {"touser": openid, "template_id": template_id, "data": data}
        if jump_url:
            payload["url"] = jump_url

        state = ctx.get("state") if isinstance(ctx.get("state"), dict) else {}
        token = str(state.get("access_token") or "")
        expires_at = state.get("token_expires_at")
        now = time.time()
        cached = False
        if token and isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool) and now < expires_at - 120:
            cached = True
        else:
            token, expires_at = fetch_access_token(appid, appsecret)

        resp = send_template(token, payload)
        code = resp.get("errcode", 0)
        if code in INVALID_TOKEN_CODES:
            log("微信 access_token 已失效，重新获取后重试")
            token, expires_at = fetch_access_token(appid, appsecret)
            resp = send_template(token, payload)
            code = resp.get("errcode", 0)
        new_state = {"access_token": token, "token_expires_at": expires_at}
        if code != 0:
            message = "微信推送失败（errcode=" + str(code) + "）：" + truncate(resp.get("errmsg") or "", 160)
            if code == 43004:
                message += "（接收者尚未关注该公众号）"
            elif code == 40003:
                message += "（请检查接收者 OpenID 是否正确）"
            elif code == 40037:
                message += "（请检查模板 ID 是否正确）"
            return {"ok": False, "message": message, "error": message, "state": new_state}
        log("微信推送成功" + ("（复用缓存 token）" if cached else ""))
        result_data = {"title": title}
        if resp.get("msgid") is not None:
            result_data["msgid"] = resp.get("msgid")
        return {"ok": True, "message": "微信推送成功", "data": result_data, "state": new_state}
    except (ValueError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc), "error": str(exc)}
