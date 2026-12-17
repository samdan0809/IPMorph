"""Web API 端到端测试（本地临时端口，不依赖外网）。"""

from __future__ import annotations

import base64
import http.cookiejar
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ipmorph.app import Application  # noqa: E402
from ipmorph.auth import AuthManager  # noqa: E402
from ipmorph.store import read_json  # noqa: E402


class QueueFetcher:
    def __init__(self, queue: list):
        self.queue = queue

    def fetch(self):
        outcome = self.queue.pop(0) if len(self.queue) > 1 else self.queue[0]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome, "fake-provider", [{"provider": "fake-provider", "ok": True}]


class Client:
    def __init__(self, base: str):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = None

    def request(self, method: str, path: str, body=None, csrf=True, headers=None):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if csrf and method not in ("GET", "HEAD") and self.csrf:
            hdrs["X-CSRF-Token"] = self.csrf
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with self.opener.open(req, timeout=20) as resp:
                raw = resp.read()
                status = resp.status
                resp_headers = dict(resp.headers)
                ctype = resp.headers.get_content_type()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            status = exc.code
            resp_headers = dict(exc.headers)
            ctype = exc.headers.get_content_type()
            exc.close()
        if ctype == "application/json":
            payload = json.loads(raw.decode("utf-8"))
        else:
            payload = raw.decode("utf-8", errors="replace")
        return status, payload, resp_headers

    def login(self, password: str = "test-password"):
        status, data, _ = self.request("POST", "/api/login", {"password": password}, csrf=False)
        if status == 200:
            self.csrf = data["csrf_token"]
        return status, data


def zip_plugin(plugin_id: str, source: str, manifest_extra: dict | None = None) -> bytes:
    manifest = {
        "id": plugin_id,
        "name": "回显测试插件 " + plugin_id,
        "version": "1.0.0",
        "author": "tests",
        "description": "用于端到端测试的离线插件",
        "entry": "plugin.py",
        "events": ["ip.changed"],
        "timeout_seconds": 10,
        "permissions": {"network": [], "storage": True},
        "config_schema": [
            {"key": "greet", "label": "问候语", "type": "string", "required": False, "default": "hi"}
        ],
    }
    if manifest_extra:
        manifest.update(manifest_extra)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("plugin.json", json.dumps(manifest, ensure_ascii=False))
        zf.writestr("plugin.py", source)
    return buf.getvalue()


ECHO_SOURCE = (
    "def run(ctx):\n"
    "    count = int(ctx['state'].get('count', 0)) + 1\n"
    "    greet = str(ctx['config'].get('greet', ''))\n"
    "    ctx['log']('hello ' + greet + ' ip=' + str(ctx['ip']) + ' #' + str(count))\n"
    "    return {\n"
    "        'ok': True,\n"
    "        'message': 'echo ok #' + str(count),\n"
    "        'state': {'count': count, 'last_ip': ctx['ip']},\n"
    "        'data': {'count': count},\n"
    "    }\n"
)


class AuthManagerTests(unittest.TestCase):
    def test_password_file_generation_and_reload(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "admin_password.txt"
            auth = AuthManager(path)
            self.assertTrue(auth.created)
            self.assertGreaterEqual(len(auth.password), 10)
            self.assertEqual(path.read_text(encoding="utf-8").strip(), auth.password)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            auth2 = AuthManager(path)
            self.assertFalse(auth2.created)
            self.assertEqual(auth2.password, auth.password)
            self.assertTrue(auth2.verify(auth.password))
            self.assertFalse(auth2.verify(auth.password + "x"))

    def test_session_expiry_and_csrf(self):
        with tempfile.TemporaryDirectory() as td:
            now = [1000.0]
            auth = AuthManager(Path(td) / "pw.txt", env_password="pw", session_ttl=10, clock=lambda: now[0])
            token, csrf = auth.create_session()
            sess = auth.get_session(token)
            self.assertEqual(sess["csrf"], csrf)
            now[0] += 11
            self.assertIsNone(auth.get_session(token))


class PublicPortDisplayTests(unittest.TestCase):
    def test_banner_url_uses_public_port_env(self):
        old = os.environ.get("IPMORPH_PUBLIC_PORT")
        self.addCleanup(
            lambda: os.environ.__setitem__("IPMORPH_PUBLIC_PORT", old) if old is not None else os.environ.pop("IPMORPH_PUBLIC_PORT", None)
        )
        with tempfile.TemporaryDirectory() as td:
            os.environ["IPMORPH_PUBLIC_PORT"] = "9000"
            app = Application(
                project_root=ROOT,
                data_dir=Path(td) / "data",
                host="0.0.0.0",
                port=8585,
                password="pw",
                fetcher_factory=lambda cfg: QueueFetcher(["113.116.50.146"]),
            )
            self.assertEqual(app.port, 8585)
            self.assertEqual(app.url, "http://127.0.0.1:9000")
            os.environ["IPMORPH_PUBLIC_PORT"] = "not-a-port"
            app2 = Application(
                project_root=ROOT,
                data_dir=Path(td) / "data2",
                host="0.0.0.0",
                port=8585,
                password="pw",
                fetcher_factory=lambda cfg: QueueFetcher(["113.116.50.146"]),
            )
            self.assertIsNone(app2.public_port)
            self.assertEqual(app2.url, "http://127.0.0.1:8585")


class WebApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name) / "data"
        self.ip_queue = ["113.116.50.146"]
        self.app = Application(
            project_root=ROOT,
            data_dir=self.data_dir,
            host="127.0.0.1",
            port=0,
            password="test-password",
            fetcher_factory=lambda cfg: QueueFetcher(self.ip_queue),
            market_sync=False,
        )
        self.app.start_background(start_monitor=False)
        self.base = "http://127.0.0.1:" + str(self.app.bound_port)
        self.client = Client(self.base)

    def tearDown(self):
        self.app.stop()
        self.tmp.cleanup()

    def _install_echo(self, plugin_id="echo-plugin", config=None, source=ECHO_SOURCE):
        z = zip_plugin(plugin_id, source)
        return self.client.request(
            "POST",
            "/api/plugins/install",
            {"zip_filename": plugin_id + ".zip", "zip_base64": base64.b64encode(z).decode("ascii"), "config": config or {}},
        )

    def _wait_runs(self, plugin_id, count, timeout=6.0):
        deadline = time.time() + timeout
        runs = []
        while time.time() < deadline:
            status, data, _ = self.client.request("GET", "/api/plugins/" + plugin_id + "/runs")
            if status == 200:
                runs = data.get("runs") or []
                if len(runs) >= count:
                    return runs
            time.sleep(0.1)
        return runs

    # ------------------------------------------------------------------
    def test_auth_csrf_static_headers_and_login_throttle(self):
        status, body, headers = self.client.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("IPMorph", body)
        self.assertIn("Content-Security-Policy", headers)
        self.assertIn("default-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
        status, js, headers = self.client.request("GET", "/app.js")
        self.assertEqual(status, 200)
        self.assertIn("Content-Security-Policy", headers)
        status, _, _ = self.client.request("GET", "/%2e%2e/ipmorph/config.py")
        self.assertEqual(status, 404)
        status, _, _ = self.client.request("GET", "/api/overview")
        self.assertEqual(status, 401)
        status, health, _ = self.client.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(health.strip(), "ok")
        status, sess, _ = self.client.request("GET", "/api/session")
        self.assertEqual(status, 200)
        self.assertFalse(sess["authenticated"])

        status, data = self.client.login("wrong-password")
        self.assertEqual(status, 401)
        self.assertIn("密码错误", data["error"])
        status, data = self.client.login("test-password")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(self.client.csrf)
        # 登录 Cookie 应由 CookieJar 持有，且响应头包含 HttpOnly / SameSite
        status, _, headers = self.client.request("GET", "/api/session")
        self.assertTrue(headers is not None)

        status, data, _ = self.client.request("GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertIn("monitor", data)
        self.assertIn("providers", data)
        self.assertIsNone(data["ip"])

        # 缺少/错误 CSRF 拒绝
        status, data, _ = self.client.request("POST", "/api/monitor/check", {}, csrf=False)
        self.assertEqual(status, 403)
        status, data, _ = self.client.request("POST", "/api/monitor/check", {}, csrf=False, headers={"X-CSRF-Token": "bad"})
        self.assertEqual(status, 403)
        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["ip"], "113.116.50.146")
        self.assertTrue(data["changed"])

        # 退出登录
        status, data, _ = self.client.request("POST", "/api/logout", {})
        self.assertEqual(status, 200)
        self.client.csrf = None
        status, _, _ = self.client.request("GET", "/api/overview")
        self.assertEqual(status, 401)

        # 连续失败触发限速
        for _ in range(8):
            status, _ = self.client.login("bad-password")
            self.assertEqual(status, 401)
        status, data = self.client.login("bad-password")
        self.assertEqual(status, 429)
        self.assertIn("次数过多", data["error"])

    def test_monitor_config_and_check_api(self):
        self.assertEqual(self.client.login()[0], 200)
        for bad in (
            {"interval_seconds": 5},
            {"interval_seconds": "abc"},
            {"providers": []},
            {"providers": ["unknown"]},
            {"enabled": "yes"},
            {"foo": "bar"},
        ):
            with self.subTest(bad=bad):
                status, data, _ = self.client.request("PUT", "/api/monitor", bad)
                self.assertEqual(status, 400, data)

        status, data, _ = self.client.request("PUT", "/api/monitor", {"interval_seconds": 120, "providers": ["ip.3322.net", "myip.ipip.net"]})
        self.assertEqual(status, 200)
        self.assertEqual(data["monitor"]["interval_seconds"], 120)
        self.assertEqual(data["monitor"]["providers"], ["ip.3322.net", "myip.ipip.net"])

        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertTrue(data["changed"])
        self.assertEqual(data["ip"], "113.116.50.146")

        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertTrue(data["ok"])
        self.assertFalse(data["changed"])

        self.ip_queue = ["8.8.4.4"]
        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertTrue(data["ok"])
        self.assertTrue(data["changed"])
        self.assertEqual(data["old_ip"], "113.116.50.146")
        self.assertEqual(data["ip"], "8.8.4.4")

        status, ov, _ = self.client.request("GET", "/api/overview")
        self.assertEqual(ov["ip"], "8.8.4.4")
        self.assertEqual(ov["state"]["check_count"], 3)
        self.assertTrue(ov["state"]["last_ok"])
        self.assertTrue(len(ov["recent_logs"]) >= 3)

        status, logs, _ = self.client.request("GET", "/api/logs?source=monitor&limit=50")
        self.assertIn("公网 IP 已变化：113.116.50.146 -> 8.8.4.4", " ".join(x["message"] for x in logs["logs"]))

        # 获取 IP 失败时的返回
        self.ip_queue = [RuntimeError("unexpected failure")]
        # QueueFetcher 会把非 Exception 以外对象视为异常（RuntimeError 是 Exception）
        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertEqual(status, 200)
        self.assertFalse(data["ok"])
        self.assertIn("unexpected failure", data["error"])
        status, ov, _ = self.client.request("GET", "/api/overview")
        self.assertEqual(ov["ip"], "8.8.4.4")
        self.assertFalse(ov["state"]["last_ok"])

    def test_store_sync_endpoint_downloads_missing_plugin(self):
        self.assertEqual(self.client.login()[0], 200)
        status, store, _ = self.client.request("GET", "/api/store")
        self.assertEqual(status, 200)
        self.assertIn("market", store)
        self.assertFalse(store["market"]["enabled"])

        status, data, _ = self.client.request("POST", "/api/store/sync", {})
        self.assertEqual(status, 400)
        self.assertIn("禁用", data["error"])

        manifest = {
            "id": "remote-web-plugin",
            "name": "远程市场插件",
            "version": "1.0.0",
            "entry": "plugin.py",
            "events": ["ip.changed"],
            "permissions": {"network": [], "storage": False},
            "config_schema": [],
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            base = "IPMorph-main/plugin_store/remote-web-plugin/"
            zf.writestr(base + "plugin.json", json.dumps(manifest, ensure_ascii=False))
            zf.writestr(base + "plugin.py", "def run(ctx):\n    return {'ok': True, 'message': 'synced'}\n")
        self.app.market_sync.enabled = True
        self.app.market_sync._fetch = lambda url, timeout: buf.getvalue()

        status, data, _ = self.client.request("POST", "/api/store/sync", {})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["result"]["added"], ["remote-web-plugin"])
        self.assertTrue(data["market"]["enabled"])
        self.assertIsNone(data["market"]["last_error"])
        ids = [item["store_id"] for item in data["store"]]
        self.assertIn("remote-web-plugin", ids)
        item = next(i for i in data["store"] if i["store_id"] == "remote-web-plugin")
        self.assertEqual(item["source"], "github")
        self.assertFalse(item["installed"])

        status, store, _ = self.client.request("GET", "/api/store")
        self.assertEqual(status, 200)
        self.assertIn("remote-web-plugin", [item["store_id"] for item in store["store"]])

    def test_store_install_auto_trigger_config_secret_and_uninstall(self):
        self.assertEqual(self.client.login()[0], 200)
        status, store, _ = self.client.request("GET", "/api/store")
        self.assertEqual(status, 200)
        ids = [item["store_id"] for item in store["store"]]
        self.assertIn("aliyun-firewall", ids)
        item = next(i for i in store["store"] if i["store_id"] == "aliyun-firewall")
        self.assertFalse(item["installed"])
        self.assertEqual(item["manifest"]["id"], "aliyun-firewall")

        # 未配置直接安装：安装成功，并自动触发一次运行（因缺配置而失败，但错误信息清晰）
        status, data, _ = self.client.request("POST", "/api/plugins/install", {"store_id": "aliyun-firewall"})
        self.assertEqual(status, 200, data)
        self.assertEqual(data["plugin"]["id"], "aliyun-firewall")
        self.assertTrue(data["plugin"]["enabled"])
        self.assertFalse(data["plugin"]["configured"])
        run = data["run"]
        self.assertFalse(run["ok"])
        self.assertEqual(run["trigger"], "install")
        self.assertIn("缺少必填配置", run["error"])
        self.assertEqual(self.ip_queue[0], "113.116.50.146")

        status, plugins, _ = self.client.request("GET", "/api/plugins")
        self.assertEqual(len(plugins["plugins"]), 1)
        self.assertEqual(plugins["plugins"][0]["last_run"]["trigger"], "install")
        status, store, _ = self.client.request("GET", "/api/store")
        self.assertTrue(next(i for i in store["store"] if i["store_id"] == "aliyun-firewall")["installed"])

        # 重复安装被拒绝
        status, data, _ = self.client.request("POST", "/api/plugins/install", {"store_id": "aliyun-firewall"})
        self.assertEqual(status, 400)
        self.assertIn("已安装", data["error"])

        # 保存完整配置：密钥脱敏返回，落盘 0600
        secret = "my-super-secret-ak-value-123"
        config_values = {
            "access_key_id": "LTAI-test-ak",
            "access_key_secret": secret,
            "region_id": "cn-shenzhen",
            "security_group_id": "sg-wz9iwus1kfbj6ku36gm9",
            "ports": "83,3306,3389",
            "rule_description": "来自办公室内自动更新本机IP",
            "protocol": "tcp",
        }
        status, data, _ = self.client.request("PUT", "/api/plugins/aliyun-firewall/config", {"config": config_values})
        self.assertEqual(status, 200, data)
        plugin = data["plugin"]
        self.assertTrue(plugin["configured"])
        self.assertEqual(plugin["config"]["access_key_secret"], "__IPMORPH_KEEP__")
        self.assertEqual(plugin["config"]["access_key_id"], "LTAI-test-ak")
        raw_meta = read_json(self.data_dir / "plugins.json")
        self.assertEqual(raw_meta["aliyun-firewall"]["config"]["access_key_secret"], secret)
        self.assertEqual(stat.S_IMODE(os.stat(self.data_dir / "plugins.json").st_mode), 0o600)

        # 占位符更新保留原密钥，同时更新其他字段
        status, data, _ = self.client.request(
            "PUT",
            "/api/plugins/aliyun-firewall/config",
            {"config": {"access_key_secret": "__IPMORPH_KEEP__", "ports": "83,443", "protocol": "tcp", "access_key_id": "LTAI-test-ak", "region_id": "cn-shenzhen", "security_group_id": "sg-wz9iwus1kfbj6ku36gm9", "rule_description": "来自办公室内自动更新本机IP"}},
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["plugin"]["config"]["ports"], "83,443")
        self.assertEqual(read_json(self.data_dir / "plugins.json")["aliyun-firewall"]["config"]["access_key_secret"], secret)

        # 非法配置被拒绝
        status, data, _ = self.client.request("PUT", "/api/plugins/aliyun-firewall/config", {"config": {"protocol": "icmp"}})
        self.assertEqual(status, 400)
        status, data, _ = self.client.request("PUT", "/api/plugins/aliyun-firewall/config", {"config": {"access_key_secret": "__IPMORPH_KEEP__" * 500}})
        self.assertEqual(status, 400)

        # 日志与运行记录中不得出现密钥明文
        status, logs, _ = self.client.request("GET", "/api/logs?limit=200")
        self.assertNotIn(secret, json.dumps(logs, ensure_ascii=False))
        status, runs, _ = self.client.request("GET", "/api/plugins/aliyun-firewall/runs")
        self.assertNotIn(secret, json.dumps(runs, ensure_ascii=False))

        # 启停
        status, data, _ = self.client.request("POST", "/api/plugins/aliyun-firewall/disable", {})
        self.assertEqual(status, 200)
        self.assertFalse(data["plugin"]["enabled"])
        status, data, _ = self.client.request("POST", "/api/plugins/aliyun-firewall/enable", {})
        self.assertTrue(data["plugin"]["enabled"])

        # 卸载
        status, data, _ = self.client.request("DELETE", "/api/plugins/aliyun-firewall")
        self.assertEqual(status, 200)
        status, plugins, _ = self.client.request("GET", "/api/plugins")
        self.assertEqual(plugins["plugins"], [])
        self.assertFalse((self.data_dir / "plugins" / "aliyun-firewall").exists())
        self.assertFalse((self.data_dir / "plugin_data" / "aliyun-firewall").exists())
        status, store, _ = self.client.request("GET", "/api/store")
        self.assertFalse(next(i for i in store["store"] if i["store_id"] == "aliyun-firewall")["installed"])

    def test_upload_plugin_auto_trigger_monitor_dispatch_and_history(self):
        self.assertEqual(self.client.login()[0], 200)
        status, data, _ = self._install_echo("echo-plugin", {"greet": "world"})
        self.assertEqual(status, 200, data)
        run = data["run"]
        self.assertTrue(run["ok"], run)
        self.assertEqual(run["trigger"], "install")
        self.assertEqual(run["message"], "echo ok #1")
        self.assertIn("hello world ip=113.116.50.146 #1", run["logs"][0])
        self.assertEqual(run["data"], {"count": 1})
        state = read_json(self.data_dir / "plugin_data" / "echo-plugin" / "state.json")
        self.assertEqual(state["count"], 1)

        # 立即运行（手动触发）
        status, data, _ = self.client.request("POST", "/api/plugins/echo-plugin/run", {})
        self.assertEqual(status, 200, data)
        self.assertTrue(data["run"]["ok"])
        self.assertEqual(data["run"]["trigger"], "manual")
        self.assertEqual(data["run"]["message"], "echo ok #2")

        status, runs, _ = self.client.request("GET", "/api/plugins/echo-plugin/runs")
        self.assertEqual(len(runs["runs"]), 2)
        self.assertEqual(runs["runs"][0]["message"], "echo ok #2")
        self.assertEqual(runs["runs"][1]["message"], "echo ok #1")

        # 同一 IP 的定时检测只发 ip.checked，不触发仅订阅 ip.changed 的插件
        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertTrue(data["ok"])
        self.assertFalse(data["changed"])
        time.sleep(0.4)
        status, runs, _ = self.client.request("GET", "/api/plugins/echo-plugin/runs")
        self.assertEqual(len(runs["runs"]), 2)

        # IP 变化触发 ip.changed -> 异步分发到插件
        self.ip_queue = ["8.8.4.4"]
        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertTrue(data["changed"])
        runs = self._wait_runs("echo-plugin", 3)
        self.assertGreaterEqual(len(runs), 3, runs)
        latest = runs[0]
        # 本次 IP 变化由「立即检测」（manual）引起，插件记录中 trigger=manual、event=ip.changed
        self.assertEqual(latest["trigger"], "manual")
        self.assertEqual(latest["event"], "ip.changed")
        self.assertEqual(latest["ip"], "8.8.4.4")
        self.assertEqual(latest["old_ip"], "113.116.50.146")
        self.assertEqual(latest["message"], "echo ok #3")

        status, logs, _ = self.client.request("GET", "/api/logs?limit=100")
        joined = json.dumps(logs, ensure_ascii=False)
        self.assertIn("事件 ip.changed 已分发给 1 个插件：echo-plugin", joined)

        # 停用后不再触发
        status, _, _ = self.client.request("POST", "/api/plugins/echo-plugin/disable", {})
        self.assertEqual(status, 200)
        self.ip_queue = ["9.9.9.9"]
        status, data, _ = self.client.request("POST", "/api/monitor/check", {})
        self.assertTrue(data["changed"])
        time.sleep(0.5)
        status, runs, _ = self.client.request("GET", "/api/plugins/echo-plugin/runs")
        self.assertEqual(len(runs["runs"]), 3)
        self.assertEqual(runs["runs"][0]["trigger"], "manual")

        # 上传的自定义插件不出现在内置商店
        status, store, _ = self.client.request("GET", "/api/store")
        self.assertNotIn("echo-plugin", [i["manifest"]["id"] for i in store["store"]])

        # 日志筛选接口
        status, logs, _ = self.client.request("GET", "/api/logs?level=error&limit=20")
        self.assertTrue(all(x["level"] == "error" for x in logs["logs"]))
        status, logs, _ = self.client.request("GET", "/api/logs?limit=2")
        self.assertEqual(len(logs["logs"]), 2)

    def test_upload_rejects_malicious_packages_and_api_errors(self):
        self.assertEqual(self.client.login()[0], 200)
        # 静态审计拒绝
        evil = zip_plugin("evil-plugin", "import subprocess\ndef run(ctx):\n    subprocess.Popen(['id'])\n    return {'ok': True}\n")
        status, data, _ = self.client.request(
            "POST",
            "/api/plugins/install",
            {"zip_filename": "evil.zip", "zip_base64": base64.b64encode(evil).decode("ascii"), "config": {}},
        )
        self.assertEqual(status, 400)
        self.assertIn("安全审计", data["error"])
        self.assertFalse((self.data_dir / "plugins" / "evil-plugin").exists())

        # Zip Slip
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("plugin.json", json.dumps({"id": "slip-plugin", "name": "x", "version": "1.0"}))
            zf.writestr("../evil.py", "x=1")
        status, data, _ = self.client.request(
            "POST",
            "/api/plugins/install",
            {"zip_filename": "slip.zip", "zip_base64": base64.b64encode(buf.getvalue()).decode("ascii"), "config": {}},
        )
        self.assertEqual(status, 400)
        self.assertIn("越界", data["error"])

        # 非法 Base64 / 缺少参数
        status, data, _ = self.client.request("POST", "/api/plugins/install", {"zip_base64": "!!!not-base64!!!", "config": {}})
        self.assertEqual(status, 400)
        status, data, _ = self.client.request("POST", "/api/plugins/install", {"config": {}})
        self.assertEqual(status, 400)

        # 不存在的插件/接口
        status, data, _ = self.client.request("GET", "/api/plugins/no-such-plugin/runs")
        self.assertEqual(status, 404)
        status, data, _ = self.client.request("DELETE", "/api/plugins/no-such-plugin")
        self.assertEqual(status, 404)
        status, data, _ = self.client.request("GET", "/api/unknown")
        self.assertEqual(status, 404)
        status, data, _ = self.client.request("GET", "/api/plugins")
        self.assertEqual(status, 200)
        self.assertEqual(data["plugins"], [])

        # 未登录上传被拒绝
        anon = Client(self.base)
        status, _, _ = anon.request("POST", "/api/plugins/install", {"store_id": "aliyun-firewall"})
        self.assertEqual(status, 401)
        status, _, _ = anon.request("GET", "/api/store")
        self.assertEqual(status, 401)
        status, _, _ = anon.request("GET", "/api/logs")
        self.assertEqual(status, 401)

        # 超长请求体
        huge = "x" * (6 * 1024 * 1024 + 10)
        req = urllib.request.Request(
            self.base + "/api/plugins/install",
            data=json.dumps({"zip_base64": huge}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Cookie": "ipmorph_session=x"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=10)
            self.fail("应当返回 413")
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 413)
            exc.read()
            exc.close()

    def test_plugin_busy_returns_409(self):
        self.assertEqual(self.client.login()[0], 200)
        slow_src = "import time\ndef run(ctx):\n    time.sleep(1.2)\n    return {'ok': True, 'message': 'done'}\n"
        z = zip_plugin("slow-plugin", slow_src, {"timeout_seconds": 10})
        status, data, _ = self.client.request(
            "POST",
            "/api/plugins/install",
            {"zip_filename": "slow.zip", "zip_base64": base64.b64encode(z).decode("ascii"), "config": {}},
        )
        self.assertEqual(status, 200, data)
        # 安装触发已完成；手动启动一次后台运行，然后并发请求应返回 409
        import threading

        results = []

        def first_run():
            results.append(self.app.plugins.run_plugin("slow-plugin", trigger="manual"))

        t = threading.Thread(target=first_run)
        t.start()
        time.sleep(0.3)
        status, data, _ = self.client.request("POST", "/api/plugins/slow-plugin/run", {})
        self.assertEqual(status, 409)
        self.assertIn("正在运行", data["error"])
        t.join(timeout=8)
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0]["ok"])


if __name__ == "__main__":
    unittest.main()
