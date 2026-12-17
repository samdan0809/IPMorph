"""插件市场自动同步测试（使用内存 ZIP，不依赖外网）。"""

from __future__ import annotations

import io
import json
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ipmorph.logbus import LogBus  # noqa: E402
from ipmorph.market import MarketSync  # noqa: E402
from ipmorph.plugins import PluginManager  # noqa: E402
from ipmorph.store import Paths  # noqa: E402

GOOD_SOURCE = "def run(ctx):\n    return {'ok': True, 'message': 'synced ok', 'state': {'n': 1}}\n"
BAD_SOURCE = "import os\n\ndef run(ctx):\n    return {'ok': True}\n"


def make_zip(entries: dict[str, bytes | str], symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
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


def plugin_entries(pid: str, *, version: str = "1.0.0", source: str = GOOD_SOURCE, name: str = "远程测试插件") -> dict[str, bytes | str]:
    manifest = {
        "id": pid,
        "name": name,
        "version": version,
        "author": "tests",
        "description": "用于插件市场同步测试",
        "entry": "plugin.py",
        "api_version": 1,
        "events": ["ip.changed"],
        "timeout_seconds": 10,
        "permissions": {"network": [], "storage": False},
        "config_schema": [],
    }
    prefix = "IPMorph-main/plugin_store/" + pid + "/"
    return {
        prefix + "plugin.json": json.dumps(manifest, ensure_ascii=False),
        prefix + "plugin.py": source,
    }


class MarketSyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.paths = Paths(ROOT, Path(self.tmp.name) / "data")
        self.paths.ensure()
        self.log = LogBus(self.paths.log_dir)
        self.pm = PluginManager(
            self.paths,
            self.log,
            ip_provider=lambda trigger: {"ip": "113.116.50.146", "old_ip": None, "changed": True},
        )
        self.addCleanup(self.pm.shutdown)

    def make_sync(self, archive: bytes) -> MarketSync:
        return MarketSync(self.paths, self.log, fetcher=lambda url, timeout: archive, interval=1)

    def test_sync_adds_missing_plugin_skips_builtin_and_is_installable(self):
        entries = {
            "IPMorph-main/README.md": "# ignored",
            **plugin_entries("aliyun-firewall", version="9.9.9", source=BAD_SOURCE),
            **plugin_entries("github-new-plugin"),
        }
        sync = self.make_sync(make_zip(entries))
        result = sync.sync()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["added"], ["github-new-plugin"])
        self.assertEqual(result["updated"], [])
        self.assertFalse((self.paths.market_dir / "aliyun-firewall").exists())
        self.assertTrue((self.paths.market_dir / "github-new-plugin" / "plugin.json").is_file())

        store = {item["store_id"]: item for item in self.pm.store_plugins()}
        self.assertEqual(store["aliyun-firewall"]["source"], "builtin")
        self.assertEqual(store["aliyun-firewall"]["manifest"]["version"], "1.0.0")
        self.assertEqual(store["github-new-plugin"]["source"], "github")
        self.assertFalse(store["github-new-plugin"]["installed"])

        res = self.pm.install_from_store("github-new-plugin")
        self.assertEqual(res["plugin"]["id"], "github-new-plugin")
        self.assertTrue(res["run"]["ok"], res["run"])
        again = {item["store_id"]: item for item in self.pm.store_plugins()}
        self.assertTrue(again["github-new-plugin"]["installed"])
        status = sync.status()
        self.assertEqual(status["last_error"], None)
        self.assertEqual(status["last_result"]["added"], ["github-new-plugin"])

    def test_sync_updates_cached_plugin_when_remote_changes(self):
        sync = self.make_sync(make_zip(plugin_entries("github-new-plugin", version="1.0.0")))
        self.assertTrue(sync.sync()["ok"])
        result = sync.sync()
        self.assertTrue(result["ok"])
        self.assertEqual(result["added"], [])
        self.assertEqual(result["updated"], [])

        updated_sync = self.make_sync(
            make_zip(plugin_entries("github-new-plugin", version="1.0.1", name="远程测试插件（新版）"))
        )
        result = updated_sync.sync()
        self.assertTrue(result["ok"])
        self.assertEqual(result["added"], [])
        self.assertEqual(result["updated"], ["github-new-plugin"])
        store = {item["store_id"]: item for item in self.pm.store_plugins()}
        self.assertEqual(store["github-new-plugin"]["manifest"]["version"], "1.0.1")

    def test_sync_rejects_malicious_or_traversal_entries(self):
        entries = {
            **plugin_entries("evil-plugin", source=BAD_SOURCE),
            "IPMorph-main/plugin_store/../../outside/plugin.json": "{}",
            "IPMorph-main/plugin_store/../../outside/plugin.py": "x = 1\n",
        }
        sync = self.make_sync(make_zip(entries, symlinks={"IPMorph-main/plugin_store/evil-plugin/link.py": "/etc/passwd"}))
        result = sync.sync()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["added"], [])
        self.assertIn("evil-plugin", result["rejected"])
        self.assertFalse((self.paths.market_dir / "evil-plugin").exists())
        self.assertFalse((self.paths.data_dir / "outside").exists())
        self.assertFalse((Path(self.tmp.name) / "outside").exists())
        store_ids = [item["store_id"] for item in self.pm.store_plugins()]
        self.assertNotIn("evil-plugin", store_ids)

    def test_sync_network_failure_is_recorded_without_raising(self):
        def failing_fetch(url, timeout):
            raise OSError("network unreachable")

        sync = MarketSync(self.paths, self.log, fetcher=failing_fetch, interval=1)
        result = sync.sync()
        self.assertFalse(result["ok"])
        self.assertIn("network unreachable", result["error"])
        status = sync.status()
        self.assertIn("network unreachable", status["last_error"])
        self.assertIsNotNone(status["last_sync_at"])

        disabled = MarketSync(self.paths, self.log, enabled=False, fetcher=lambda url, timeout: b"")
        self.assertFalse(disabled.sync()["ok"])
        self.assertFalse(disabled.status()["enabled"])


if __name__ == "__main__":
    unittest.main()
