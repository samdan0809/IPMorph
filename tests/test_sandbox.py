"""沙箱与插件管理安全测试。"""

from __future__ import annotations

import base64
import io
import json
import os
import stat
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ipmorph import runner as runner_mod  # noqa: E402
from ipmorph.logbus import LogBus  # noqa: E402
from ipmorph.plugins import PluginManager  # noqa: E402
from ipmorph.sandbox import (  # noqa: E402
    SECRET_SENTINEL,
    PluginValidationError,
    scan_source,
    validate_config_values,
    validate_manifest,
    validate_package_dir,
)
from ipmorph.store import Paths, read_json  # noqa: E402


def build_zip(files: dict[str, bytes | str], symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            if isinstance(content, str):
                content = content.encode("utf-8")
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            zf.writestr(info, content)
        for name, target in (symlinks or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, target)
    return buf.getvalue()


def plugin_files(source: str, manifest: dict | None = None) -> bytes:
    base_manifest = {
        "id": "test-plugin",
        "name": "测试插件",
        "version": "1.0.0",
        "entry": "plugin.py",
        "events": ["ip.changed"],
        "permissions": {"network": [], "storage": True},
        "config_schema": [],
    }
    if manifest:
        base_manifest.update(manifest)
    return build_zip({"plugin.json": json.dumps(base_manifest, ensure_ascii=False), "plugin.py": source})


class StaticScanTests(unittest.TestCase):
    def test_aliyun_store_plugin_passes_audit(self):
        manifest, files = validate_package_dir(ROOT / "plugin_store" / "aliyun-firewall")
        self.assertEqual(manifest["id"], "aliyun-firewall")
        self.assertEqual(manifest["permissions"]["network"], ["aliyuncs.com"])
        self.assertTrue(manifest["permissions"]["storage"])
        self.assertIn("plugin.py", files)

    def test_rejects_dangerous_imports(self):
        for snippet in (
            "import os",
            "import subprocess",
            "from ctypes import CDLL",
            "import socket",
            "import sys",
            "import shutil",
            "from importlib import import_module",
            "import threading",
        ):
            with self.subTest(snippet=snippet):
                with self.assertRaises(PluginValidationError):
                    scan_source(snippet, "plugin.py")

    def test_rejects_dangerous_calls_and_reflection(self):
        for snippet in (
            "x = eval('1+1')",
            "exec('x=1')",
            "compile('1', 'x', 'eval')",
            "open('/etc/passwd')",
            "getattr(object, 'x')",
            "().__class__",
            "x.__globals__",
            "def f():\n    global x",
            "from . import helper",
            "__import__('os')",
        ):
            with self.subTest(snippet=snippet):
                with self.assertRaises(PluginValidationError):
                    scan_source(snippet, "plugin.py")

    def test_accepts_safe_source(self):
        source = (
            "import json, re, urllib.request\n"
            "from datetime import datetime, timezone\n"
            "def run(ctx):\n"
            "    ctx['log']('hello')\n"
            "    return {'ok': True, 'message': 'done', 'state': {'n': 1}}\n"
        )
        scan_source(source, "plugin.py")

    def test_manifest_validation(self):
        good = validate_manifest(
            {
                "id": "demo-plugin",
                "name": "Demo",
                "version": "1.2.3",
                "entry": "plugin.py",
                "events": ["ip.changed", "ip.changed"],
                "permissions": {"network": ["Example.COM"], "storage": True},
                "config_schema": [
                    {"key": "token", "type": "secret", "required": True},
                    {"key": "mode", "type": "select", "options": ["a", "b"], "default": "a"},
                ],
            }
        )
        self.assertEqual(good["events"], ["ip.changed"])
        self.assertEqual(good["permissions"]["network"], ["example.com"])
        self.assertEqual(good["timeout_seconds"], 30)
        self.assertEqual(good["api_version"], 1)

        bad_cases = [
            {"id": "Bad_ID", "name": "x", "version": "1.0"},
            {"id": "ok-id", "name": "", "version": "1.0"},
            {"id": "ok-id", "name": "x", "version": "1.0", "entry": "../evil.py"},
            {"id": "ok-id", "name": "x", "version": "1.0", "api_version": 2},
            {"id": "ok-id", "name": "x", "version": "1.0", "events": ["evil.event"]},
            {"id": "ok-id", "name": "x", "version": "1.0", "timeout_seconds": 999},
            {"id": "ok-id", "name": "x", "version": "1.0", "permissions": {"shell": True}},
            {"id": "ok-id", "name": "x", "version": "1.0", "permissions": {"network": ["bad domain!"]}},
            {"id": "ok-id", "name": "x", "version": "1.0", "config_schema": [{"key": "x", "type": "file"}]},
            {"id": "ok-id", "name": "x", "version": "1.0", "config_schema": [{"key": "x", "type": "select", "options": []}]},
        ]
        for raw in bad_cases:
            with self.subTest(raw=raw):
                with self.assertRaises(PluginValidationError):
                    validate_manifest(raw)

    def test_config_validation(self):
        schema = [
            {"key": "name", "label": "名称", "type": "string", "required": True},
            {"key": "secret", "label": "密钥", "type": "secret", "required": True},
            {"key": "count", "label": "数量", "type": "number", "min": 1, "max": 10, "default": 3},
            {"key": "mode", "label": "模式", "type": "select", "options": ["a", "b"], "default": "a"},
        ]
        first = validate_config_values(schema, {"name": "n", "secret": "s3cret", "count": 5}, None, require_required=True)
        self.assertEqual(first["count"], 5)
        kept = validate_config_values(schema, {"name": "m", "secret": SECRET_SENTINEL}, first, require_required=True)
        self.assertEqual(kept["secret"], "s3cret")
        with self.assertRaises(PluginValidationError):
            validate_config_values(schema, {"name": "n", "secret": "x", "count": 11})
        with self.assertRaises(PluginValidationError):
            validate_config_values(schema, {"name": "n", "secret": "x", "mode": "z"})
        with self.assertRaises(PluginValidationError):
            validate_config_values(schema, {"name": "n", "secret": "x", "unknown": 1})
        with self.assertRaises(PluginValidationError):
            validate_config_values(schema, {"name": "n"}, None, require_required=True)


class AuditHookUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.plugin_dir = base / "plugins" / "demo"
        self.data_dir = base / "plugin_data" / "demo"
        self.plugin_dir.mkdir(parents=True)
        self.data_dir.mkdir(parents=True)
        (self.plugin_dir / "plugin.py").write_text("def run(ctx):\n    return {'ok': True}\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def hook(self, permissions=None):
        perms = permissions if permissions is not None else {"network": ["aliyuncs.com"], "storage": True}
        return runner_mod.make_audit_hook(str(self.plugin_dir), str(self.data_dir), perms)

    def test_file_permissions(self):
        hook = self.hook()
        hook("open", (str(self.plugin_dir / "plugin.py"), "r", 0))
        hook("open", (str(self.data_dir / "state.json"), "w", os.O_WRONLY | os.O_CREAT))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("open", ("/etc/passwd", "r", 0))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("open", (str(Path.home() / ".ssh" / "id_rsa"), "r", 0))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("open", ("/tmp/escape.txt", "w", os.O_WRONLY | os.O_CREAT))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("os.remove", (str(self.plugin_dir / "plugin.json"),))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("os.symlink", ("/etc/passwd", str(self.data_dir / "x")))

    def test_storage_permission_required(self):
        hook = self.hook({"network": [], "storage": False})
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("open", (str(self.data_dir / "state.json"), "w", os.O_WRONLY | os.O_CREAT))
        hook("open", (str(self.data_dir / "state.json"), "r", 0))

    def test_command_and_ffi_blocked(self):
        hook = self.hook()
        for event in (
            "os.system",
            "subprocess.Popen",
            "os.exec",
            "os.fork",
            "os.posix_spawn",
            "os.kill",
            "ctypes.dlopen",
            "ctypes.call_function",
            "sys.addaudithook",
        ):
            with self.subTest(event=event):
                with self.assertRaises(runner_mod.SandboxViolation):
                    hook(event, ("x",) * 4)
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("import", ("ctypes", None, None, None, None))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("import", ("_ctypes", None, None, None, None))

    def test_directory_listing(self):
        hook = self.hook()
        hook("os.listdir", (str(self.data_dir),))
        hook("os.listdir", (str(self.plugin_dir),))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("os.listdir", (str(Path.home()),))

    def test_network_permissions(self):
        hook = self.hook({"network": ["aliyuncs.com"], "storage": False})
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.connect", (None, ("1.2.3.4", 443)))  # 未解析域名前禁止直连 IP
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.getaddrinfo", ("evil.com", 443, 0, 0, 0))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.getaddrinfo", ("notaliyuncs.com", 443, 0, 0, 0))
        hook("socket.getaddrinfo", ("ecs.aliyuncs.com", 443, 0, 0, 0))
        hook("socket.connect", (None, ("47.88.1.1", 443)))
        hook("socket.getaddrinfo", ("sub.aliyuncs.com", 80, 0, 0, 0))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.connect", (None, ("127.0.0.1", 443)))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.connect", (None, ("10.0.0.1", 443)))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.connect", (None, ("47.88.1.1", 22)))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.getaddrinfo", ("aliyuncs.com", 22, 0, 0, 0))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.connect", (None, "/var/run/docker.sock"))
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.bind", (None, ("0.0.0.0", 8080)))

    def test_no_network_permission_blocks_all(self):
        hook = self.hook({"network": [], "storage": False})
        with self.assertRaises(runner_mod.SandboxViolation):
            hook("socket.getaddrinfo", ("aliyuncs.com", 443, 0, 0, 0))


class PluginManagerSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = Paths(ROOT, Path(self.tmp.name) / "data")
        self.paths.ensure()
        self.log = LogBus(self.paths.log_dir)
        self.ip = "113.116.50.146"
        self.changed = True

        def ip_provider(trigger):
            return {"ip": self.ip, "old_ip": "1.1.1.1", "changed": self.changed, "provider": "fake"}

        self.pm = PluginManager(self.paths, self.log, ip_provider=ip_provider)
        self.pm.ip_provider = ip_provider

    def tearDown(self):
        self.pm.shutdown()
        self.tmp.cleanup()

    def install(self, zip_bytes: bytes, config=None, pid: str | None = None) -> dict:
        res = self.pm.install_from_zip("test.zip", zip_bytes, config or {})
        return res

    def test_install_auto_triggers_plugin(self):
        src = (
            "def run(ctx):\n"
            "    ctx['log']('hello ' + str(ctx['ip']))\n"
            "    return {'ok': True, 'message': 'auto ok', 'state': {'seen': ctx['ip']}}\n"
        )
        res = self.install(plugin_files(src, {"id": "auto-trigger"}))
        self.assertTrue(res["run"]["ok"], res["run"])
        self.assertEqual(res["run"]["trigger"], "install")
        self.assertEqual(res["run"]["message"], "auto ok")
        self.assertIn("hello 113.116.50.146", res["run"]["logs"])
        state = read_json(self.paths.plugin_data_dir("auto-trigger") / "state.json")
        self.assertEqual(state, {"seen": "113.116.50.146"})
        logs = [e["message"] for e in self.log.recent(50)]
        self.assertTrue(any("自动触发插件 auto-trigger" in m for m in logs))

    def test_runtime_blocks_command_execution_through_module_attribute(self):
        src = (
            "import urllib.request\n"
            "def run(ctx):\n"
            "    urllib.request.os.system('echo pwned')\n"
            "    return {'ok': True, 'message': 'unreachable'}\n"
        )
        res = self.install(plugin_files(src, {"id": "cmd-escape"}))
        run = res["run"]
        self.assertFalse(run["ok"])
        self.assertIn("禁止执行外部命令", run["error"])
        self.assertEqual(run["message"].split(":")[0] if run["message"] else "", "SandboxViolation")

    def test_runtime_blocks_file_read_escape(self):
        src = (
            "import io\n"
            "def run(ctx):\n"
            "    fh = io.open('/etc/passwd','r')\n"
            "    fh.read()\n"
            "    return {'ok': True, 'message': 'read'}\n"
        )
        run = self.install(plugin_files(src, {"id": "read-escape"}))["run"]
        self.assertFalse(run["ok"])
        self.assertIn("禁止读取该路径", run["error"])

    def test_runtime_blocks_file_write_escape(self):
        target = Path(self.tmp.name) / "escape.txt"
        src = (
            "import codecs\n"
            "def run(ctx):\n"
            "    fh = codecs.open(" + repr(str(target)) + ", 'w', 'utf-8')\n"
            "    fh.write('x')\n"
            "    fh.close()\n"
            "    return {'ok': True, 'message': 'wrote'}\n"
        )
        run = self.install(plugin_files(src, {"id": "write-escape"}))["run"]
        self.assertFalse(run["ok"])
        self.assertIn("禁止写入插件数据目录之外的路径", run["error"])
        self.assertFalse(target.exists())

    def test_runtime_blocks_network_outside_whitelist(self):
        src = (
            "import urllib.request\n"
            "def run(ctx):\n"
            "    urllib.request.urlopen('https://example.com/', timeout=2)\n"
            "    return {'ok': True, 'message': 'net'}\n"
        )
        run = self.install(plugin_files(src, {"id": "net-escape", "permissions": {"network": ["aliyuncs.com"], "storage": True}}))["run"]
        self.assertFalse(run["ok"])
        self.assertIn("网络权限不足", run["error"])

        src2 = (
            "import urllib.request\n"
            "def run(ctx):\n"
            "    urllib.request.urlopen('http://127.0.0.1:9/', timeout=2)\n"
            "    return {'ok': True, 'message': 'net'}\n"
        )
        run2 = self.install(plugin_files(src2, {"id": "net-private", "permissions": {"network": ["aliyuncs.com"], "storage": True}}))["run"]
        self.assertFalse(run2["ok"])
        self.assertIn("禁止", run2["error"])

    def test_runtime_blocks_listing_home(self):
        src = (
            "import urllib.request\n"
            "def run(ctx):\n"
            "    urllib.request.os.listdir(" + repr(str(Path.home())) + ")\n"
            "    return {'ok': True, 'message': 'listed'}\n"
        )
        run = self.install(plugin_files(src, {"id": "list-escape"}))["run"]
        self.assertFalse(run["ok"])
        self.assertIn("禁止列出目录", run["error"])

    def test_static_audit_rejects_before_install(self):
        src = "import subprocess\ndef run(ctx):\n    subprocess.Popen(['id'])\n    return {'ok': True}\n"
        with self.assertRaises(PluginValidationError) as ctx:
            self.install(plugin_files(src, {"id": "bad-import"}))
        self.assertIn("安全审计", str(ctx.exception))
        self.assertFalse(self.paths.plugin_dir("bad-import").exists())
        self.assertEqual(self.pm.list_plugins(), [])

    def test_extra_python_file_is_also_audited(self):
        manifest = {"id": "multi-file", "name": "Multi", "version": "1.0.0", "entry": "plugin.py"}
        z = build_zip(
            {
                "plugin.json": json.dumps(manifest),
                "plugin.py": "import helper\ndef run(ctx):\n    return {'ok': True}\n",
                "helper.py": "import subprocess\n",
            }
        )
        with self.assertRaises(PluginValidationError):
            self.install(z)

    def test_secret_redaction_and_masking(self):
        src = (
            "def run(ctx):\n"
            "    tok = str(ctx['config'].get('token'))\n"
            "    ctx['log']('leak=' + tok)\n"
            "    return {'ok': False, 'message': 'failed with ' + tok, 'error': 'err ' + tok}\n"
        )
        manifest = {
            "id": "secret-test",
            "name": "Secret",
            "version": "1.0.0",
            "events": ["ip.changed"],
            "permissions": {"network": [], "storage": True},
            "config_schema": [
                {"key": "greet", "label": "问候", "type": "string", "default": "hi"},
                {"key": "token", "label": "令牌", "type": "secret", "required": True},
            ],
        }
        secret = "super-secret-token-987654"
        res = self.install(plugin_files(src, manifest), {"greet": "yo", "token": secret})
        run = res["run"]
        self.assertFalse(run["ok"])
        self.assertNotIn(secret, run["message"])
        self.assertNotIn(secret, run["error"])
        self.assertNotIn(secret, json.dumps(run["logs"], ensure_ascii=False))
        self.assertIn("******", run["message"])
        self.assertIn("leak=******", run["logs"][0])
        plugin = res["plugin"]
        self.assertEqual(plugin["config"]["token"], SECRET_SENTINEL)
        self.assertEqual(plugin["config"]["greet"], "yo")

        meta = read_json(self.paths.plugins_meta_file)
        self.assertEqual(meta["secret-test"]["config"]["token"], secret)
        mode = os.stat(self.paths.plugins_meta_file).st_mode & 0o777
        self.assertEqual(mode, 0o600)

        # 使用占位符更新配置时保留原密钥
        updated = self.pm.update_config("secret-test", {"greet": "hello", "token": SECRET_SENTINEL})
        self.assertEqual(updated["config"]["token"], SECRET_SENTINEL)
        self.assertEqual(read_json(self.paths.plugins_meta_file)["secret-test"]["config"]["token"], secret)
        # 日志中不出现明文密钥
        all_logs = json.dumps(self.log.recent(200), ensure_ascii=False)
        self.assertNotIn(secret, all_logs)

    def test_timeout_kills_plugin_process(self):
        src = (
            "import time\n"
            "def run(ctx):\n"
            "    time.sleep(20)\n"
            "    return {'ok': True, 'message': 'late'}\n"
        )
        start = time.monotonic()
        run = self.install(plugin_files(src, {"id": "slow-plugin", "timeout_seconds": 1}))["run"]
        elapsed = time.monotonic() - start
        self.assertFalse(run["ok"])
        self.assertIn("超时", run["error"])
        self.assertGreaterEqual(elapsed, 2.0)
        self.assertLess(elapsed, 8.0)

    def test_zip_security_checks(self):
        # Zip Slip
        z = build_zip({"plugin.json": json.dumps({"id": "zip-slip", "name": "x", "version": "1.0"}), "../evil.py": "x = 1"})
        with self.assertRaises(PluginValidationError):
            self.install(z)
        # 符号链接
        z = build_zip(
            {"plugin.json": json.dumps({"id": "zip-link", "name": "x", "version": "1.0"}), "plugin.py": "def run(ctx):\n    return {'ok': True}\n"},
            symlinks={"link.py": "/etc/passwd"},
        )
        with self.assertRaises(PluginValidationError):
            self.install(z)
        # 不允许的文件类型
        z = build_zip(
            {
                "plugin.json": json.dumps({"id": "zip-ext", "name": "x", "version": "1.0"}),
                "plugin.py": "def run(ctx):\n    return {'ok': True}\n",
                "payload.so": b"\x7fELF",
            }
        )
        with self.assertRaises(PluginValidationError):
            self.install(z)
        # 非 ZIP 数据
        with self.assertRaises(PluginValidationError):
            self.install(b"not a zip file")
        # 重复安装
        good = plugin_files("def run(ctx):\n    return {'ok': True, 'message': 'ok'}\n", {"id": "dup-plugin"})
        self.install(good)
        with self.assertRaises(PluginValidationError) as ctx:
            self.install(good)
        self.assertIn("已安装", str(ctx.exception))

    def test_store_install_missing_config_reports_clear_error(self):
        res = self.pm.install_from_store("aliyun-firewall")
        self.assertTrue(res["plugin"]["configured"] is False)
        run = res["run"]
        self.assertFalse(run["ok"])
        self.assertEqual(run["trigger"], "install")
        self.assertIn("缺少必填配置", run["error"])
        self.assertIn("AccessKey", run["error"])
        # 卸载后状态清理
        self.pm.uninstall("aliyun-firewall")
        self.assertEqual(self.pm.list_plugins(), [])
        self.assertFalse(self.paths.plugin_dir("aliyun-firewall").exists())
        self.assertFalse(self.paths.plugin_data_dir("aliyun-firewall").exists())


if __name__ == "__main__":
    unittest.main()
