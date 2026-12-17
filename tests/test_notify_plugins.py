"""通知类内置插件单元测试（不访问真实第三方接口）。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.error import URLError
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ipmorph.logbus import LogBus  # noqa: E402
from ipmorph.plugins import PluginManager  # noqa: E402
from ipmorph.sandbox import validate_package_dir  # noqa: E402
from ipmorph.store import Paths  # noqa: E402

STORE = ROOT / "plugin_store"
NOTIFY_IDS = ["serverchan", "bark", "dingtalk", "feishu", "telegram", "pushplus", "discord", "wechat", "wecom", "webhook"]
EXPECTED_NETWORKS = {
    "serverchan": ["ftqq.com", "push.ft07.com"],
    "bark": ["*"],
    "dingtalk": ["dingtalk.com"],
    "feishu": ["feishu.cn", "larksuite.com"],
    "telegram": ["api.telegram.org"],
    "pushplus": ["pushplus.plus"],
    "discord": ["discord.com", "discordapp.com"],
    "wechat": ["api.weixin.qq.com"],
    "wecom": ["qyapi.weixin.qq.com"],
    "webhook": ["*"],
}

OLD_IP = "6.6.6.6"
NEW_IP = "113.116.50.146"


def load_plugin(plugin_id: str):
    path = STORE / plugin_id / "plugin.py"
    spec = importlib.util.spec_from_file_location("notify_plugin_" + plugin_id, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FakeResponse:
    def __init__(self, status: int = 200, body=b""):
        self.status = status
        self.body = body if isinstance(body, bytes) else str(body).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def getcode(self):
        return self.status

    def read(self, n: int = -1):
        if n is None or n < 0:
            return self.body
        return self.body[:n]


def header(req, name: str):
    for key, value in req.header_items():
        if key.lower() == name.lower():
            return value
    return None


class NotifyTestCase(unittest.TestCase):
    plugin_id = ""

    def setUp(self):
        self.mod = load_plugin(self.plugin_id)
        self.logs = []
        self.calls = []

    def make_ctx(self, config, **overrides):
        ctx = {
            "event": "ip.changed",
            "trigger": "monitor",
            "changed": True,
            "ip": NEW_IP,
            "old_ip": OLD_IP,
            "provider": "fake-provider",
            "timestamp": "2026-12-17T10:00:00+08:00",
            "config": config,
            "state": {},
            "log": self.logs.append,
        }
        ctx.update(overrides)
        return ctx

    def patch_http(self, responder):
        orig = self.mod.urlopen

        def fake_urlopen(req, timeout=None):
            self.calls.append(req)
            result = responder(req, len(self.calls))
            if isinstance(result, Exception):
                raise result
            if isinstance(result, tuple):
                return FakeResponse(result[0], result[1])
            if isinstance(result, (dict, list)):
                return FakeResponse(200, json.dumps(result, ensure_ascii=False))
            return FakeResponse(200, result)

        self.mod.urlopen = fake_urlopen
        self.addCleanup(setattr, self.mod, "urlopen", orig)


class NotifyStoreContractTests(unittest.TestCase):
    def test_all_notification_plugins_pass_static_audit(self):
        for plugin_id in NOTIFY_IDS:
            with self.subTest(plugin_id=plugin_id):
                manifest, files = validate_package_dir(STORE / plugin_id)
                self.assertEqual(manifest["id"], plugin_id)
                self.assertEqual(manifest["entry"], "plugin.py")
                self.assertEqual(manifest["api_version"], 1)
                self.assertEqual(manifest["author"], "IPMorph")
                self.assertIn("ip.changed", manifest["events"])
                self.assertEqual(manifest["permissions"]["network"], EXPECTED_NETWORKS[plugin_id])
                self.assertGreaterEqual(len(manifest["config_schema"]), 1)
                self.assertIn("plugin.py", files)

    def test_store_install_all_notification_plugins_auto_triggers_in_sandbox(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        paths = Paths(ROOT, Path(tmp.name) / "data")
        paths.ensure()
        log = LogBus(paths.log_dir)

        def ip_provider(trigger):
            return {"ip": NEW_IP, "old_ip": OLD_IP, "changed": True, "provider": "fake"}

        pm = PluginManager(paths, log, ip_provider=ip_provider)
        self.addCleanup(pm.shutdown)
        store_ids = [item["store_id"] for item in pm.store_plugins()]
        for plugin_id in NOTIFY_IDS:
            self.assertIn(plugin_id, store_ids)
        self.assertIn("aliyun-firewall", store_ids)
        for plugin_id in NOTIFY_IDS:
            with self.subTest(plugin_id=plugin_id):
                res = pm.install_from_store(plugin_id)
                run = res["run"]
                self.assertEqual(run["trigger"], "install")
                self.assertFalse(run["ok"])
                self.assertIn("缺少必填配置", run["error"])
                self.assertEqual(self.last_trigger_enabled(pm, plugin_id), True)

    @staticmethod
    def last_trigger_enabled(pm, plugin_id):
        plugin = next(p for p in pm.list_plugins() if p["id"] == plugin_id)
        return plugin["enabled"] and plugin["last_run"]["trigger"] == "install"


class MissingConfigTests(unittest.TestCase):
    def test_each_plugin_reports_missing_required_config_without_network(self):
        for plugin_id in NOTIFY_IDS:
            with self.subTest(plugin_id=plugin_id):
                mod = load_plugin(plugin_id)
                calls = []

                def fake_urlopen(req, timeout=None):
                    calls.append(req)
                    return FakeResponse(200, "{}")

                orig = mod.urlopen
                mod.urlopen = fake_urlopen
                try:
                    res = mod.run(
                        {
                            "event": "ip.changed",
                            "trigger": "install",
                            "changed": True,
                            "ip": NEW_IP,
                            "old_ip": None,
                            "provider": "fake",
                            "timestamp": "2026-12-17T10:00:00+08:00",
                            "config": {},
                            "state": {},
                            "log": lambda message: None,
                        }
                    )
                finally:
                    mod.urlopen = orig
                self.assertFalse(res["ok"])
                self.assertIn("缺少必填配置", res["message"])
                self.assertEqual(calls, [])


class ServerChanTests(NotifyTestCase):
    plugin_id = "serverchan"

    def test_turbo_push(self):
        self.patch_http(lambda req, n: {"code": 0, "message": "success"})
        res = self.mod.run(self.make_ctx({"sendkey": "SCT123456789abcdef"}))
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.full_url, "https://sctapi.ftqq.com/SCT123456789abcdef.send")
        self.assertEqual(req.get_method(), "POST")
        form = parse_qs(req.data.decode("utf-8"))
        self.assertEqual(form["title"][0], "公网 IP 变化：6.6.6.6 → 113.116.50.146")
        self.assertIn("旧 IP：6.6.6.6", form["desp"][0])
        self.assertIn("当前 IP：113.116.50.146", form["desp"][0])
        self.assertIn("探测接口：fake-provider", form["desp"][0])

    def test_serverchan3_push(self):
        self.patch_http(lambda req, n: {"code": 0})
        res = self.mod.run(self.make_ctx({"sendkey": "sctp1234tABCDEFGH", "title": "自定义标题"}))
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.calls[0].full_url, "https://1234.push.ft07.com/send/sctp1234tABCDEFGH.send")
        form = parse_qs(self.calls[0].data.decode("utf-8"))
        self.assertEqual(form["title"][0], "自定义标题")

    def test_failure_responses(self):
        self.patch_http(lambda req, n: {"code": 40001, "message": "bad sendkey"})
        res = self.mod.run(self.make_ctx({"sendkey": "SCT123456789abcdef"}))
        self.assertFalse(res["ok"])
        self.assertIn("40001", res["message"])
        self.assertIn("bad sendkey", res["message"])

        self.patch_http(lambda req, n: (500, "gateway error"))
        res = self.mod.run(self.make_ctx({"sendkey": "SCT123456789abcdef"}))
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 500", res["message"])

        res = self.mod.run(self.make_ctx({"sendkey": "bad key!"}))
        self.assertFalse(res["ok"])
        self.assertIn("格式不正确", res["message"])


class BarkTests(NotifyTestCase):
    plugin_id = "bark"

    def test_default_server_and_payload(self):
        self.patch_http(lambda req, n: {"code": 200, "message": "success"})
        res = self.mod.run(
            self.make_ctx({"device_key": "abcDEF123456", "group": "IPMorph", "sound": "minuet"})
        )
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.full_url, "https://api.day.app/push")
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["device_key"], "abcDEF123456")
        self.assertEqual(payload["title"], "公网 IP 变化：6.6.6.6 → 113.116.50.146")
        self.assertIn("当前 IP：113.116.50.146", payload["body"])
        self.assertEqual(payload["group"], "IPMorph")
        self.assertEqual(payload["sound"], "minuet")

    def test_custom_server_with_path_prefix(self):
        self.patch_http(lambda req, n: {"code": 200})
        res = self.mod.run(
            self.make_ctx({"device_key": "abcDEF123456", "server": "bark.example.com/bark/", "group": "", "title": "变化了"})
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.calls[0].full_url, "https://bark.example.com/bark/push")
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertNotIn("group", payload)
        self.assertEqual(payload["title"], "变化了")

    def test_invalid_server_and_failure(self):
        for server, expected in (
            ("https://api.day.app:9000", "80/443"),
            ("ftp://api.day.app", "格式不正确"),
            ("https://user:pass@api.day.app", "用户名或密码"),
            ("https://api.day.app/?a=1", "查询参数"),
        ):
            with self.subTest(server=server):
                res = self.mod.run(self.make_ctx({"device_key": "abcDEF123456", "server": server}))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(lambda req, n: {"code": 400, "message": "failed to get device token"})
        res = self.mod.run(self.make_ctx({"device_key": "abcDEF123456"}))
        self.assertFalse(res["ok"])
        self.assertIn("device token", res["message"])

        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx({"device_key": "abcDEF123456"}))
        self.assertFalse(res["ok"])
        self.assertIn("无法连接 Bark 服务器", res["message"])


class DingTalkTests(NotifyTestCase):
    plugin_id = "dingtalk"

    def test_markdown_push_with_signature_and_at(self):
        self.patch_http(lambda req, n: {"errcode": 0, "errmsg": "ok"})
        res = self.mod.run(
            self.make_ctx(
                {
                    "webhook": "https://oapi.dingtalk.com/robot/send?access_token=tok123",
                    "secret": "SECtestsecret",
                    "msg_type": "markdown",
                    "title": "IP 变化提醒",
                    "at_mobiles": "13800000000, 13900000000",
                }
            )
        )
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        parsed = urlparse(req.full_url)
        query = parse_qs(parsed.query)
        self.assertEqual(query["access_token"][0], "tok123")
        timestamp = query["timestamp"][0]
        self.assertTrue(timestamp.isdigit())
        expected_sign = base64.b64encode(
            hmac.new(b"SECtestsecret", (timestamp + "\nSECtestsecret").encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii")
        self.assertEqual(query["sign"][0], expected_sign)
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["msgtype"], "markdown")
        self.assertEqual(payload["markdown"]["title"], "IP 变化提醒")
        self.assertIn("### IP 变化提醒", payload["markdown"]["text"])
        self.assertIn("当前 IP：113.116.50.146", payload["markdown"]["text"])
        self.assertEqual(payload["at"], {"atMobiles": ["13800000000", "13900000000"], "isAtAll": False})

    def test_text_push_without_secret_or_at(self):
        self.patch_http(lambda req, n: {"errcode": 0})
        res = self.mod.run(
            self.make_ctx({"webhook": "https://oapi.dingtalk.com/robot/send?access_token=tok123", "msg_type": "text"})
        )
        self.assertTrue(res["ok"], res)
        self.assertNotIn("sign=", self.calls[0].full_url)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertEqual(payload["msgtype"], "text")
        self.assertIn("公网 IP 变化：6.6.6.6 → 113.116.50.146", payload["text"]["content"])
        self.assertNotIn("at", payload)

    def test_validation_and_error_hints(self):
        for webhook, expected in (
            ("https://evil.example.com/robot/send?access_token=x", "钉钉域名"),
            ("https://oapi.dingtalk.com/robot/send", "access_token"),
            ("not-a-url", "格式不正确"),
        ):
            with self.subTest(webhook=webhook):
                res = self.mod.run(self.make_ctx({"webhook": webhook}))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

        res = self.mod.run(
            self.make_ctx({"webhook": "https://oapi.dingtalk.com/robot/send?access_token=tok123", "at_mobiles": "abc"})
        )
        self.assertFalse(res["ok"])
        self.assertIn("手机号格式不正确", res["message"])

        self.patch_http(lambda req, n: {"errcode": 310000, "errmsg": "keywords not in content"})
        res = self.mod.run(self.make_ctx({"webhook": "https://oapi.dingtalk.com/robot/send?access_token=tok123"}))
        self.assertFalse(res["ok"])
        self.assertIn("310000", res["message"])
        self.assertIn("关键词", res["message"])


class FeishuTests(NotifyTestCase):
    plugin_id = "feishu"

    def test_interactive_card_with_signature(self):
        self.patch_http(lambda req, n: {"code": 0, "msg": "success"})
        res = self.mod.run(
            self.make_ctx(
                {
                    "webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/abc123",
                    "secret": "feishu-secret",
                    "msg_type": "interactive",
                    "title": "IP 变化提醒",
                }
            )
        )
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertEqual(payload["msg_type"], "interactive")
        self.assertEqual(payload["card"]["header"]["title"]["content"], "IP 变化提醒")
        self.assertIn("当前 IP：113.116.50.146", payload["card"]["elements"][0]["text"]["content"])
        timestamp = payload["timestamp"]
        expected_sign = base64.b64encode(
            hmac.new((timestamp + "\nfeishu-secret").encode("utf-8"), b"", hashlib.sha256).digest()
        ).decode("ascii")
        self.assertEqual(payload["sign"], expected_sign)

    def test_text_and_lark_host(self):
        self.patch_http(lambda req, n: {"StatusCode": 0, "StatusMessage": "success"})
        res = self.mod.run(
            self.make_ctx(
                {"webhook": "https://open.larksuite.com/open-apis/bot/v2/hook/abc123", "msg_type": "text"}
            )
        )
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertEqual(payload["msg_type"], "text")
        self.assertNotIn("sign", payload)
        self.assertIn("公网 IP 变化：6.6.6.6 → 113.116.50.146", payload["content"]["text"])

    def test_validation_and_failure(self):
        res = self.mod.run(self.make_ctx({"webhook": "https://evil.example.com/hook"}))
        self.assertFalse(res["ok"])
        self.assertIn("飞书或 Lark 域名", res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(lambda req, n: {"code": 19024, "msg": "Key Words Not Found"})
        res = self.mod.run(self.make_ctx({"webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/abc123"}))
        self.assertFalse(res["ok"])
        self.assertIn("19024", res["message"])
        self.assertIn("Key Words Not Found", res["message"])


class TelegramTests(NotifyTestCase):
    plugin_id = "telegram"

    TOKEN = "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ"

    def test_html_push(self):
        self.patch_http(lambda req, n: {"ok": True, "result": {"message_id": 1}})
        res = self.mod.run(
            self.make_ctx(
                {
                    "bot_token": self.TOKEN,
                    "chat_id": "-1001234567890",
                    "parse_mode": "HTML",
                    "message_thread_id": "42",
                    "disable_notification": True,
                    "title": 'A <B> & "C"',
                }
            )
        )
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.full_url, "https://api.telegram.org/bot" + self.TOKEN + "/sendMessage")
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["chat_id"], "-1001234567890")
        self.assertEqual(payload["parse_mode"], "HTML")
        self.assertEqual(payload["message_thread_id"], 42)
        self.assertTrue(payload["disable_notification"])
        self.assertTrue(payload["disable_web_page_preview"])
        self.assertTrue(payload["text"].startswith("<b>A &lt;B&gt; &amp; \"C\"</b>"))
        self.assertIn("当前 IP：113.116.50.146", payload["text"])

    def test_plain_push_with_channel_username(self):
        self.patch_http(lambda req, n: {"ok": True})
        res = self.mod.run(
            self.make_ctx({"bot_token": self.TOKEN, "chat_id": "@my_channel", "parse_mode": "纯文本", "title": "<raw>"})
        )
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertNotIn("parse_mode", payload)
        self.assertNotIn("message_thread_id", payload)
        self.assertNotIn("disable_notification", payload)
        self.assertTrue(payload["text"].startswith("<raw>\n"))

    def test_validation_and_api_error(self):
        res = self.mod.run(self.make_ctx({"bot_token": "bad", "chat_id": "-100123"}))
        self.assertFalse(res["ok"])
        self.assertIn("Bot Token 格式不正确", res["message"])

        res = self.mod.run(self.make_ctx({"bot_token": self.TOKEN, "chat_id": "not a chat"}))
        self.assertFalse(res["ok"])
        self.assertIn("Chat ID 格式不正确", res["message"])

        res = self.mod.run(self.make_ctx({"bot_token": self.TOKEN, "chat_id": "-100123", "message_thread_id": "x"}))
        self.assertFalse(res["ok"])
        self.assertIn("话题 ID", res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(lambda req, n: {"ok": False, "description": "Bad Request: chat not found"})
        res = self.mod.run(self.make_ctx({"bot_token": self.TOKEN, "chat_id": "-100123"}))
        self.assertFalse(res["ok"])
        self.assertIn("chat not found", res["message"])


class PushPlusTests(NotifyTestCase):
    plugin_id = "pushplus"

    def test_push_with_topic(self):
        self.patch_http(lambda req, n: {"code": 200, "msg": "请求成功", "data": "abc"})
        res = self.mod.run(
            self.make_ctx({"token": "tok1234567890", "template": "markdown", "topic": "group-1", "title": "IP 变化"})
        )
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.full_url, "https://www.pushplus.plus/send")
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["token"], "tok1234567890")
        self.assertEqual(payload["title"], "IP 变化")
        self.assertEqual(payload["template"], "markdown")
        self.assertEqual(payload["topic"], "group-1")
        self.assertIn("当前 IP：113.116.50.146", payload["content"])

    def test_push_without_topic_and_failures(self):
        self.patch_http(lambda req, n: {"code": 200})
        res = self.mod.run(self.make_ctx({"token": "tok1234567890", "topic": ""}))
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertNotIn("topic", payload)
        self.assertEqual(payload["template"], "markdown")

        self.patch_http(lambda req, n: {"code": 999, "msg": "token 错误"})
        res = self.mod.run(self.make_ctx({"token": "tok1234567890"}))
        self.assertFalse(res["ok"])
        self.assertIn("999", res["message"])
        self.assertIn("token 错误", res["message"])

        res = self.mod.run(self.make_ctx({"token": "tok1234567890", "template": "xml"}))
        self.assertFalse(res["ok"])
        self.assertIn("不支持的消息模板", res["message"])


class DiscordTests(NotifyTestCase):
    plugin_id = "discord"

    WEBHOOK = "https://discord.com/api/webhooks/123456/abcdef"

    def test_embed_push(self):
        self.patch_http(lambda req, n: (204, b""))
        res = self.mod.run(
            self.make_ctx({"webhook": self.WEBHOOK, "use_embed": True, "username": "IPMorphBot", "title": "IP 变化"})
        )
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.full_url, self.WEBHOOK)
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["username"], "IPMorphBot")
        embed = payload["embeds"][0]
        self.assertEqual(embed["title"], "IP 变化")
        self.assertIn("当前 IP：113.116.50.146", embed["description"])
        self.assertEqual(embed["color"], 3447003)

    def test_plain_content_push(self):
        self.patch_http(lambda req, n: (200, "{}"))
        res = self.mod.run(self.make_ctx({"webhook": self.WEBHOOK, "use_embed": False}))
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertIn("content", payload)
        self.assertNotIn("embeds", payload)
        self.assertTrue(payload["content"].startswith("公网 IP 变化：6.6.6.6 → 113.116.50.146"))

    def test_validation_and_failure(self):
        for webhook, expected in (
            ("https://evil.example.com/api/webhooks/1/x", "Discord 域名"),
            ("https://discord.com/api/other", "路径不正确"),
            ("https://discord.com/api/webhooks/1/x", None),
        ):
            with self.subTest(webhook=webhook):
                if expected is None:
                    self.patch_http(lambda req, n: (204, b""))
                res = self.mod.run(self.make_ctx({"webhook": webhook}))
                if expected:
                    self.assertFalse(res["ok"])
                    self.assertIn(expected, res["message"])
                else:
                    self.assertTrue(res["ok"], res)

        self.patch_http(lambda req, n: (400, json.dumps({"message": "Invalid Webhook Token"})))
        res = self.mod.run(self.make_ctx({"webhook": self.WEBHOOK}))
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 400", res["message"])
        self.assertIn("Invalid Webhook Token", res["message"])


class WeComTests(NotifyTestCase):
    plugin_id = "wecom"

    WEBHOOK = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc-123"

    def test_markdown_and_text_push(self):
        self.patch_http(lambda req, n: {"errcode": 0, "errmsg": "ok"})
        res = self.mod.run(self.make_ctx({"webhook": self.WEBHOOK, "msg_type": "markdown", "title": "IP 变化"}))
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertEqual(payload["msgtype"], "markdown")
        self.assertTrue(payload["markdown"]["content"].startswith("### IP 变化\n"))
        self.assertIn("当前 IP：113.116.50.146", payload["markdown"]["content"])

        res = self.mod.run(self.make_ctx({"webhook": self.WEBHOOK, "msg_type": "text"}))
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[1].data.decode("utf-8"))
        self.assertEqual(payload["msgtype"], "text")
        self.assertIn("公网 IP 变化：6.6.6.6 → 113.116.50.146", payload["text"]["content"])

    def test_byte_truncation(self):
        long_text = "测" * 3000
        cut = self.mod.truncate_bytes(long_text, 4096)
        self.assertLessEqual(len(cut.encode("utf-8")), 4096)
        self.assertTrue(cut.endswith("..."))
        cut2 = self.mod.truncate_bytes("中文" * 2000, 2048)
        self.assertLessEqual(len(cut2.encode("utf-8")), 2048)

    def test_validation_and_failure(self):
        for webhook, expected in (
            ("https://qyapi.weixin.qq.com.evil.com/cgi-bin/webhook/send?key=abc", "qyapi.weixin.qq.com"),
            ("https://qyapi.weixin.qq.com/cgi-bin/webhook/send", "key 参数"),
        ):
            with self.subTest(webhook=webhook):
                res = self.mod.run(self.make_ctx({"webhook": webhook}))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(lambda req, n: {"errcode": 93000, "errmsg": "invalid webhook url"})
        res = self.mod.run(self.make_ctx({"webhook": self.WEBHOOK}))
        self.assertFalse(res["ok"])
        self.assertIn("93000", res["message"])
        self.assertIn("invalid webhook url", res["message"])


class WeChatTests(NotifyTestCase):
    plugin_id = "wechat"

    CONFIG = {
        "appid": "wx1234567890abcdef",
        "appsecret": "sec-ret-value-123",
        "openid": "oOpenId1234567890",
        "template_id": "tmpl-001",
        "url": "https://example.com/status",
        "data_template": json.dumps(
            {"thing1": "{ip}", "time2": {"value": "{time}", "color": "#173177"}, "remark": "{detail}"}
        ),
        "title": "",
    }

    def test_token_fetch_send_and_reuse_cache(self):
        def responder(req, n):
            if "/cgi-bin/token" in req.full_url:
                query = parse_qs(urlparse(req.full_url).query)
                self.assertEqual(query["appid"][0], "wx1234567890abcdef")
                self.assertEqual(query["grant_type"][0], "client_credential")
                return {"access_token": "TOKEN-1", "expires_in": 7200}
            return {"errcode": 0, "errmsg": "ok", "msgid": 987654321}

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx(dict(self.CONFIG)))
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 2)
        token_req, send_req = self.calls
        self.assertIn("/cgi-bin/token?", token_req.full_url)
        self.assertIn("access_token=TOKEN-1", send_req.full_url)
        payload = json.loads(send_req.data.decode("utf-8"))
        self.assertEqual(payload["touser"], "oOpenId1234567890")
        self.assertEqual(payload["template_id"], "tmpl-001")
        self.assertEqual(payload["url"], "https://example.com/status")
        self.assertEqual(payload["data"]["thing1"], {"value": NEW_IP})
        self.assertEqual(payload["data"]["time2"], {"value": "2026-12-17T10:00:00+08:00", "color": "#173177"})
        self.assertIn("旧 IP：6.6.6.6", payload["data"]["remark"]["value"])
        self.assertIn("当前 IP：113.116.50.146", payload["data"]["remark"]["value"])
        self.assertEqual(res["state"]["access_token"], "TOKEN-1")
        self.assertIsInstance(res["state"]["token_expires_at"], int)

        # 第二次运行复用 state 中未过期的 token，不再请求 token 接口
        self.calls.clear()
        res2 = self.mod.run(self.make_ctx(dict(self.CONFIG), state=res["state"]))
        self.assertTrue(res2["ok"], res2)
        self.assertEqual(len(self.calls), 1)
        self.assertIn("access_token=TOKEN-1", self.calls[0].full_url)
        self.assertEqual(res2["state"], res["state"])

    def test_expired_token_retry_once(self):
        token_count = [0]

        def responder(req, n):
            if "/cgi-bin/token" in req.full_url:
                token_count[0] += 1
                return {"access_token": "NEW-" + str(token_count[0]), "expires_in": 7200}
            if "access_token=NEW-1" in req.full_url:
                return {"errcode": 40001, "errmsg": "invalid credential"}
            return {"errcode": 0, "msgid": 1}

        self.patch_http(responder)
        expired_state = {"access_token": "OLD", "token_expires_at": int(time.time()) - 10}
        res = self.mod.run(self.make_ctx(dict(self.CONFIG), state=expired_state))
        self.assertTrue(res["ok"], res)
        self.assertEqual(token_count[0], 2)
        self.assertEqual(res["state"]["access_token"], "NEW-2")
        self.assertTrue(any("已失效" in line for line in self.logs))
        urls = [call.full_url for call in self.calls]
        self.assertEqual(len(urls), 4)
        self.assertIn("/cgi-bin/token?", urls[0])
        self.assertIn("access_token=NEW-1", urls[1])
        self.assertIn("/cgi-bin/token?", urls[2])
        self.assertIn("access_token=NEW-2", urls[3])

    def test_errors_and_validation(self):
        res = self.mod.run(self.make_ctx({"appid": "", "appsecret": "", "openid": "", "template_id": ""}))
        self.assertFalse(res["ok"])
        self.assertIn("缺少必填配置", res["message"])
        self.assertIn("AppID", res["message"])
        self.assertIn("模板 ID", res["message"])

        res = self.mod.run(self.make_ctx(dict(self.CONFIG, data_template="{bad json")))
        self.assertFalse(res["ok"])
        self.assertIn("不是合法的 JSON", res["message"])

        res = self.mod.run(self.make_ctx(dict(self.CONFIG, data_template="{}")))
        self.assertFalse(res["ok"])
        self.assertIn("非空 JSON 对象", res["message"])

        res = self.mod.run(self.make_ctx(dict(self.CONFIG, url="javascript:alert(1)")))
        self.assertFalse(res["ok"])
        self.assertIn("点击跳转链接", res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(lambda req, n: {"errcode": 40013, "errmsg": "invalid appid"})
        res = self.mod.run(self.make_ctx(dict(self.CONFIG)))
        self.assertFalse(res["ok"])
        self.assertIn("40013", res["message"])
        self.assertIn("invalid appid", res["message"])

        def send_43004(req, n):
            if "/cgi-bin/token" in req.full_url:
                return {"access_token": "T43004", "expires_in": 7200}
            return {"errcode": 43004, "errmsg": "require subscribe"}

        self.patch_http(send_43004)
        res = self.mod.run(self.make_ctx(dict(self.CONFIG)))
        self.assertFalse(res["ok"])
        self.assertIn("尚未关注", res["message"])

        def send_fail(req, n):
            if "/cgi-bin/token" in req.full_url:
                return {"access_token": "T", "expires_in": 7200}
            return {"errcode": 40037, "errmsg": "invalid template_id"}

        self.patch_http(send_fail)
        res = self.mod.run(self.make_ctx(dict(self.CONFIG)))
        self.assertFalse(res["ok"])
        self.assertIn("模板 ID", res["message"])


class WebhookTests(NotifyTestCase):
    plugin_id = "webhook"

    URL = "https://example.com/hook"

    def test_default_post_json(self):
        self.patch_http(lambda req, n: (200, "received"))
        res = self.mod.run(self.make_ctx({"url": self.URL, "method": "POST", "content_type": "application/json"}))
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.full_url, self.URL)
        self.assertEqual(req.get_method(), "POST")
        self.assertTrue(header(req, "Content-Type").startswith("application/json"))
        payload = json.loads(req.data.decode("utf-8"))
        self.assertEqual(payload["event"], "ip.changed")
        self.assertEqual(payload["trigger"], "monitor")
        self.assertIs(payload["changed"], True)
        self.assertEqual(payload["ip"], NEW_IP)
        self.assertEqual(payload["old_ip"], OLD_IP)
        self.assertEqual(payload["provider"], "fake-provider")
        self.assertEqual(payload["time"], "2026-12-17T10:00:00+08:00")
        self.assertEqual(payload["title"], "公网 IP 变化：6.6.6.6 → 113.116.50.146")
        self.assertIn("当前 IP：113.116.50.146", payload["content"])
        self.assertEqual(req.headers.get("User-agent"), "IPMorph-Notifier/1.0")

    def test_default_post_form_and_text(self):
        self.patch_http(lambda req, n: (200, "ok"))
        res = self.mod.run(
            self.make_ctx({"url": self.URL, "method": "POST", "content_type": "application/x-www-form-urlencoded"})
        )
        self.assertTrue(res["ok"], res)
        self.assertTrue(header(self.calls[0], "Content-Type").startswith("application/x-www-form-urlencoded"))
        form = parse_qs(self.calls[0].data.decode("utf-8"))
        self.assertEqual(form["ip"][0], NEW_IP)
        self.assertEqual(form["changed"][0], "true")

        res = self.mod.run(self.make_ctx({"url": self.URL, "method": "POST", "content_type": "text/plain"}))
        self.assertTrue(res["ok"], res)
        text = self.calls[1].data.decode("utf-8")
        self.assertTrue(text.startswith("公网 IP 变化：6.6.6.6 → 113.116.50.146\n"))

    def test_json_template_escaping(self):
        self.patch_http(lambda req, n: (200, "ok"))
        tricky_title = 'He said "hi"\nline\\end'
        res = self.mod.run(
            self.make_ctx(
                {
                    "url": self.URL,
                    "method": "POST",
                    "content_type": "application/json",
                    "body_template": '{"msg":"{title}","ip":"{ip}","changed":{changed},"old_str":"{changed}"}',
                    "title": tricky_title,
                }
            )
        )
        self.assertTrue(res["ok"], res)
        payload = json.loads(self.calls[0].data.decode("utf-8"))
        self.assertEqual(payload["msg"], tricky_title)
        self.assertEqual(payload["ip"], NEW_IP)
        self.assertIs(payload["changed"], True)
        self.assertEqual(payload["old_str"], "true")

        res = self.mod.run(
            self.make_ctx(
                {
                    "url": self.URL,
                    "method": "POST",
                    "content_type": "application/json",
                    "body_template": '{"msg": {title}}',
                }
            )
        )
        self.assertFalse(res["ok"])
        self.assertIn("不是合法的 JSON", res["message"])

    def test_custom_form_template_and_headers(self):
        self.patch_http(lambda req, n: (200, "ok"))
        res = self.mod.run(
            self.make_ctx(
                {
                    "url": self.URL,
                    "method": "POST",
                    "content_type": "application/x-www-form-urlencoded",
                    "body_template": "ip={ip}&title={title}",
                    "headers": json.dumps({"Authorization": "Bearer secret-token", "X-Old": "{old_ip}"}),
                    "title": "A&B C=D",
                }
            )
        )
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        form = parse_qs(req.data.decode("utf-8"))
        self.assertEqual(form["ip"][0], NEW_IP)
        self.assertEqual(form["title"][0], "A&B C=D")
        self.assertEqual(header(req, "Authorization"), "Bearer secret-token")
        self.assertEqual(header(req, "X-Old"), OLD_IP)

    def test_get_default_and_custom_query(self):
        self.patch_http(lambda req, n: (200, "ok"))
        res = self.mod.run(self.make_ctx({"url": self.URL + "?token=abc", "method": "GET"}))
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertIsNone(req.data)
        query = parse_qs(urlparse(req.full_url).query)
        self.assertEqual(query["token"][0], "abc")
        self.assertEqual(query["event"][0], "ip.changed")
        self.assertEqual(query["ip"][0], NEW_IP)
        self.assertEqual(query["old_ip"][0], OLD_IP)
        self.assertEqual(query["changed"][0], "true")
        self.assertEqual(query["title"][0], "公网 IP 变化：6.6.6.6 → 113.116.50.146")
        self.assertIn("当前 IP：113.116.50.146", query["content"][0])

        res = self.mod.run(
            self.make_ctx({"url": self.URL, "method": "GET", "query_template": "a={ip}&b=fixed", "title": "x&y=z"})
        )
        self.assertTrue(res["ok"], res)
        query = parse_qs(urlparse(self.calls[1].full_url).query)
        self.assertEqual(query, {"a": [NEW_IP], "b": ["fixed"]})

    def test_url_and_header_validation(self):
        for config, expected in (
            ({"url": "ftp://example.com/hook"}, "格式不正确"),
            ({"url": "https://example.com:9000/hook"}, "80/443"),
            ({"url": "https://user:pass@example.com/hook"}, "用户名或密码"),
            ({"url": "https://example.com/hook", "method": "DELETE"}, "不支持的请求方法"),
            ({"url": "https://example.com/hook", "content_type": "application/xml"}, "不支持的请求体类型"),
            ({"url": "https://example.com/hook", "headers": "not json"}, "不是合法的 JSON"),
            ({"url": "https://example.com/hook", "headers": '["a"]'}, "必须是 JSON 对象"),
            ({"url": "https://example.com/hook", "headers": '{"Host":"evil.com"}'}, "不允许设置"),
            ({"url": "https://example.com/hook", "headers": '{"Bad Name":"x"}'}, "名称不合法"),
            ({"url": "https://example.com/hook", "headers": '{"X-A": 1}'}, "必须是字符串"),
        ):
            with self.subTest(config=config):
                res = self.mod.run(self.make_ctx(config))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

    def test_non_2xx_and_network_error(self):
        self.patch_http(lambda req, n: (500, "internal error"))
        res = self.mod.run(self.make_ctx({"url": self.URL}))
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 500", res["message"])
        self.assertIn("internal error", res["message"])
        self.assertEqual(res["data"]["status"], 500)

        self.patch_http(lambda req, n: (201, "created"))
        res = self.mod.run(self.make_ctx({"url": self.URL}))
        self.assertTrue(res["ok"], res)
        self.assertIn("HTTP 201", res["message"])

        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx({"url": self.URL}))
        self.assertFalse(res["ok"])
        self.assertIn("Webhook 请求失败", res["message"])


if __name__ == "__main__":
    unittest.main()
