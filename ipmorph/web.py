"""Web 管理界面与 JSON API（仅使用标准库 ThreadingHTTPServer）。"""

from __future__ import annotations

import base64
import hmac
import json
import re
import time
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .auth import SESSION_TTL
from .config import ConfigError
from .ip_providers import public_providers
from .sandbox import PluginBusy, PluginNotFound, PluginValidationError

MAX_BODY_BYTES = 6 * 1024 * 1024

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}

PLUGIN_ROUTE_RE = re.compile(r"^/api/plugins/([a-z0-9][a-z0-9_-]{1,47})(?:/(config|enable|disable|run|runs))?$")


class HttpError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        server_version = "IPMorph"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        # 不向 stderr 打印访问日志，避免与终端横幅混杂；关键动作由业务日志记录
        def log_message(self, fmt, *args):  # noqa: A003
            return

        def do_GET(self):  # noqa: N802
            self._handle("GET")

        def do_POST(self):  # noqa: N802
            self._handle("POST")

        def do_PUT(self):  # noqa: N802
            self._handle("PUT")

        def do_DELETE(self):  # noqa: N802
            self._handle("DELETE")

        def do_PATCH(self):  # noqa: N802
            self._handle("PATCH")

        def do_HEAD(self):  # noqa: N802
            self._handle("HEAD")

        def do_OPTIONS(self):  # noqa: N802
            self._handle("OPTIONS")

        # --------------------------------------------------------------
        def _handle(self, method: str) -> None:
            self._raw_body = b""
            try:
                parsed = urlsplit(self.path)
                path = parsed.path
                query = parse_qs(parsed.query)
                if method in ("POST", "PUT", "DELETE", "PATCH"):
                    self._read_raw_body()
                if path == "/healthz" and method in ("GET", "HEAD"):
                    # 容器健康检查：无需鉴权，不泄露任何业务信息
                    self._send(200, b"ok\n", "text/plain; charset=utf-8")
                    return
                if path.startswith("/api/"):
                    status, payload, headers = self._api(method, path, query)
                    self._send_json(status, payload, headers)
                elif method == "GET":
                    self._serve_static(path)
                else:
                    raise HttpError(405, "不支持的请求方法")
            except HttpError as exc:
                self._send_json(exc.status, {"ok": False, "error": exc.message})
            except PluginNotFound as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
            except PluginBusy as exc:
                self._send_json(409, {"ok": False, "error": str(exc)})
            except (PluginValidationError, ConfigError) as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            except Exception:  # noqa: BLE001
                app.log.error("web", f"处理请求 {method} {self.path} 异常: {traceback.format_exc(limit=8)}")
                try:
                    self._send_json(500, {"ok": False, "error": "服务器内部错误，请查看运行日志"})
                except Exception:
                    self.close_connection = True

        def _read_raw_body(self) -> None:
            raw_len = self.headers.get("Content-Length") or "0"
            try:
                length = int(raw_len)
            except ValueError:
                length = 0
            if length < 0:
                length = 0
            if length > MAX_BODY_BYTES:
                # 在合理范围内丢弃请求体，避免客户端尚未发完就被 RST 而读不到 413 响应
                drain = min(length, MAX_BODY_BYTES + 2 * 1024 * 1024)
                remaining = drain
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                self.close_connection = True
                raise HttpError(413, "请求体过大（ZIP 插件包最大 3MB）")
            self._raw_body = self.rfile.read(length) if length else b""

        def _json_body(self) -> dict:
            if not self._raw_body:
                return {}
            try:
                data = json.loads(self._raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise HttpError(400, "请求体不是合法的 JSON") from exc
            if not isinstance(data, dict):
                raise HttpError(400, "请求体必须是 JSON 对象")
            return data

        def _cookie_token(self) -> str | None:
            raw = self.headers.get("Cookie")
            if not raw:
                return None
            try:
                jar = SimpleCookie()
                jar.load(raw)
                morsel = jar.get("ipmorph_session")
                return morsel.value if morsel else None
            except Exception:  # noqa: BLE001
                return None

        def _session(self):
            token = self._cookie_token()
            session = app.auth.get_session(token)
            return token, session

        # --------------------------------------------------------------
        # 响应输出
        # --------------------------------------------------------------
        def _send(self, status: int, body: bytes, content_type: str, headers: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
            self.send_header("Cache-Control", "no-store")
            if self.close_connection:
                self.send_header("Connection", "close")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _send_json(self, status: int, payload: dict, headers: dict | None = None) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send(status, body, "application/json; charset=utf-8", headers)

        def _serve_static(self, path: str) -> None:
            entry = STATIC_FILES.get(path)
            if not entry:
                self._send(404, b"Not Found", "text/plain; charset=utf-8")
                return
            filename, content_type = entry
            file_path = app.paths.web_dir / filename
            try:
                body = file_path.read_bytes()
            except OSError:
                self._send(404, b"Not Found", "text/plain; charset=utf-8")
                return
            self._send(200, body, content_type)

        # --------------------------------------------------------------
        # API 路由
        # --------------------------------------------------------------
        def _api(self, method: str, path: str, query: dict):
            if path == "/api/session" and method == "GET":
                _token, session = self._session()
                return 200, {
                    "ok": True,
                    "authenticated": bool(session),
                    "csrf_token": session["csrf"] if session else None,
                }, {}

            if path == "/api/login" and method == "POST":
                return self._login()

            token, session = self._session()
            if session is None:
                raise HttpError(401, "未登录或会话已过期")
            if method in ("POST", "PUT", "DELETE", "PATCH"):
                header_token = self.headers.get("X-CSRF-Token") or ""
                if not hmac.compare_digest(header_token, session["csrf"]):
                    raise HttpError(403, "CSRF 校验失败，请刷新页面后重试")

            if path == "/api/logout" and method == "POST":
                app.auth.destroy_session(token)
                cookie = "ipmorph_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                return 200, {"ok": True}, {"Set-Cookie": cookie}

            if path == "/api/overview" and method == "GET":
                return self._overview()

            if path == "/api/monitor" and method == "PUT":
                data = self._json_body()
                updates = {}
                for key in ("enabled", "interval_seconds", "timeout_seconds", "providers"):
                    if key in data:
                        updates[key] = data[key]
                if not updates:
                    raise HttpError(400, "没有可更新的监听配置")
                app.config.update_monitor(updates)
                app.monitor.reload()
                app.log.info(
                    "web",
                    "监听配置已更新：间隔 "
                    f"{app.config.monitor()['interval_seconds']} 秒，"
                    f"{'启用' if app.config.monitor()['enabled'] else '暂停'}",
                )
                return 200, {
                    "ok": True,
                    "monitor": app.monitor.status(),
                    "next_check_at": app.monitor.next_check_at,
                }, {}

            if path == "/api/monitor/check" and method == "POST":
                result = app.monitor.check_now(trigger="manual", dispatch=True)
                return 200, {
                    "ok": bool(result.get("ok")),
                    "ip": result.get("ip"),
                    "old_ip": result.get("old_ip"),
                    "changed": bool(result.get("changed")),
                    "provider": result.get("provider"),
                    "duration_ms": result.get("duration_ms"),
                    "error": result.get("error"),
                    "result": result,
                }, {}

            if path == "/api/plugins" and method == "GET":
                return 200, {"ok": True, "plugins": app.plugins.list_plugins()}, {}

            if path == "/api/store" and method == "GET":
                return 200, {
                    "ok": True,
                    "store": app.plugins.store_plugins(),
                    "market": app.market_sync.status(),
                }, {}

            if path == "/api/store/sync" and method == "POST":
                if not app.market_sync.status().get("enabled"):
                    raise HttpError(400, "插件市场自动同步已禁用（IPMORPH_MARKET_SYNC=0）")
                result = app.market_sync.sync()
                if not result.get("ok"):
                    raise HttpError(502, "同步插件市场失败：" + str(result.get("error") or "未知错误"))
                app.log.info(
                    "web",
                    f"已手动同步插件市场：新增 {len(result.get('added') or [])} 个，"
                    f"更新 {len(result.get('updated') or [])} 个",
                )
                return 200, {
                    "ok": True,
                    "result": result,
                    "store": app.plugins.store_plugins(),
                    "market": app.market_sync.status(),
                }, {}

            if path == "/api/plugins/install" and method == "POST":
                data = self._json_body()
                config_values = data.get("config")
                if config_values is not None and not isinstance(config_values, dict):
                    raise HttpError(400, "config 必须是 JSON 对象")
                if data.get("store_id"):
                    res = app.plugins.install_from_store(str(data["store_id"]), config_values)
                elif data.get("zip_base64"):
                    try:
                        raw = base64.b64decode(str(data["zip_base64"]), validate=True)
                    except Exception as exc:  # noqa: BLE001
                        raise HttpError(400, "上传的 ZIP 内容不是有效的 Base64") from exc
                    filename = str(data.get("zip_filename") or "plugin.zip")[:120]
                    res = app.plugins.install_from_zip(filename, raw, config_values)
                else:
                    raise HttpError(400, "请提供 store_id 或 zip_base64")
                run = res.get("run") or {}
                app.log.info(
                    "web",
                    f"已安装插件 {res['plugin']['id']}，安装后自动触发："
                    f"{'成功' if run.get('ok') else '失败'}（{run.get('message') or run.get('error') or ''}）"[:300],
                )
                return 200, {"ok": True, "plugin": res["plugin"], "run": res["run"]}, {}

            match = PLUGIN_ROUTE_RE.match(path)
            if match:
                pid = match.group(1)
                action = match.group(2)
                if action is None and method == "DELETE":
                    app.plugins.uninstall(pid)
                    app.log.info("web", f"已卸载插件 {pid}")
                    return 200, {"ok": True}, {}
                if action == "config" and method == "PUT":
                    data = self._json_body()
                    values = data.get("config")
                    if not isinstance(values, dict):
                        raise HttpError(400, "config 必须是 JSON 对象")
                    plugin = app.plugins.update_config(pid, values)
                    app.log.info("web", f"已更新插件配置 {pid}")
                    return 200, {"ok": True, "plugin": plugin}, {}
                if action == "enable" and method == "POST":
                    return 200, {"ok": True, "plugin": app.plugins.set_enabled(pid, True)}, {}
                if action == "disable" and method == "POST":
                    return 200, {"ok": True, "plugin": app.plugins.set_enabled(pid, False)}, {}
                if action == "run" and method == "POST":
                    run = app.plugins.run_plugin(pid, trigger="manual")
                    return 200, {"ok": True, "run": run}, {}
                if action == "runs" and method == "GET":
                    app.plugins.describe(pid)
                    limit_raw = (query.get("limit") or ["15"])[0]
                    try:
                        limit = int(limit_raw)
                    except ValueError:
                        limit = 15
                    return 200, {"ok": True, "runs": app.plugins.get_runs(pid, limit=limit)}, {}

            if path == "/api/logs" and method == "GET":
                limit_raw = (query.get("limit") or ["200"])[0]
                try:
                    limit = int(limit_raw)
                except ValueError:
                    limit = 200
                source = (query.get("source") or [None])[0]
                level = (query.get("level") or [None])[0]
                return 200, {
                    "ok": True,
                    "logs": app.log.recent(limit=limit, source=source, level=level),
                }, {}

            raise HttpError(404, "接口不存在")

        def _login(self):
            data = self._json_body()
            password = data.get("password")
            if not isinstance(password, str) or not password:
                raise HttpError(400, "请输入管理员密码")
            client = self.client_address[0] if self.client_address else "unknown"
            remaining = app.auth.lock_remaining(client)
            if remaining > 0:
                raise HttpError(429, f"登录失败次数过多，请 {int(remaining) + 1} 秒后重试")
            if not app.auth.verify(password):
                app.auth.record_failure(client)
                app.log.warning("web", f"管理端登录失败（来源 {client}）")
                raise HttpError(401, "管理员密码错误")
            app.auth.clear_failures(client)
            token, csrf = app.auth.create_session()
            app.log.info("web", f"管理端登录成功（来源 {client}）")
            cookie = f"ipmorph_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"
            return 200, {"ok": True, "csrf_token": csrf}, {"Set-Cookie": cookie}

        def _overview(self):
            state = app.monitor.state()
            summary = []
            for plugin in app.plugins.list_plugins():
                last = plugin.get("last_run") or None
                summary.append(
                    {
                        "id": plugin["id"],
                        "name": plugin["name"],
                        "version": plugin["version"],
                        "description": plugin["description"],
                        "enabled": plugin["enabled"],
                        "configured": plugin["configured"],
                        "last_run": {
                            "ok": last.get("ok"),
                            "message": last.get("message"),
                            "time": last.get("time"),
                            "trigger": last.get("trigger"),
                            "duration_ms": last.get("duration_ms"),
                        }
                        if last
                        else None,
                    }
                )
            return 200, {
                "ok": True,
                "version": __version__,
                "ip": state.get("current_ip"),
                "state": state,
                "monitor": app.monitor.status(),
                "next_check_at": app.monitor.next_check_at,
                "providers": public_providers(),
                "plugins": summary,
                "recent_logs": app.log.recent(limit=8),
                "server_time": time.time(),
            }, {}

    return Handler


def create_http_server(host: str, port: int, app) -> ThreadingHTTPServer:
    handler = make_handler(app)

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    return Server((host, port), handler)
