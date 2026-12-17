"""公网 IP 监听器测试。"""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ipmorph.config import ConfigManager  # noqa: E402
from ipmorph.ip_providers import IpFetchError, IpFetcher, _extract_ipv4  # noqa: E402
from ipmorph.logbus import LogBus  # noqa: E402
from ipmorph.monitor import IPMonitor  # noqa: E402
from ipmorph.store import Paths, read_json  # noqa: E402


class ScriptedFetcher:
    def __init__(self, outcomes):
        self.outcomes = outcomes
        self.outcomes_last = outcomes[-1] if outcomes else "1.1.1.1"

    def fetch(self):
        outcome = self.outcomes.pop(0) if self.outcomes else self.outcomes_last
        self.outcomes_last = outcome
        if isinstance(outcome, Exception):
            raise outcome
        return outcome, outcome, [{"provider": "fake", "ok": True}]


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.paths = Paths(ROOT, Path(self.tmp.name) / "data")
        self.paths.ensure()
        self.log = LogBus(self.paths.log_dir)
        self.config = ConfigManager(self.paths)
        self.outcomes = []
        self.events = []

        def factory(cfg):
            return ScriptedFetcher(self.outcomes)

        def sink(event, context):
            self.events.append((event, dict(context)))
            return ["demo"]

        self.monitor = IPMonitor(self.paths, self.log, self.config, event_sink=sink, fetcher_factory=factory)

    def tearDown(self):
        self.monitor.stop()
        self.tmp.cleanup()

    def test_ip_change_detection_and_events(self):
        self.outcomes = ["1.1.1.1", "1.1.1.1", "2.2.2.2"]
        r1 = self.monitor.check_now(trigger="monitor")
        self.assertTrue(r1["ok"])
        self.assertTrue(r1["changed"])
        self.assertEqual(r1["event"], "ip.changed")
        self.assertEqual(r1["ip"], "1.1.1.1")
        self.assertEqual(self.monitor.state()["current_ip"], "1.1.1.1")

        r2 = self.monitor.check_now(trigger="monitor")
        self.assertTrue(r2["ok"])
        self.assertFalse(r2["changed"])
        self.assertEqual(r2["event"], "ip.checked")
        self.assertEqual(r2["dispatched"], ["demo"])

        r3 = self.monitor.check_now(trigger="monitor")
        self.assertTrue(r3["changed"])
        self.assertEqual(r3["old_ip"], "1.1.1.1")
        self.assertEqual(r3["ip"], "2.2.2.2")
        self.assertEqual([e[0] for e in self.events], ["ip.changed", "ip.checked", "ip.changed"])
        self.assertEqual(self.events[2][1]["old_ip"], "1.1.1.1")
        self.assertTrue(self.events[2][1]["changed"])
        state = self.monitor.state()
        self.assertEqual(state["check_count"], 3)
        self.assertIsNotNone(state["last_changed_at"])
        self.assertTrue(state["last_ok"])

    def test_fetch_failure_keeps_old_ip(self):
        self.outcomes = ["1.1.1.1", "2.2.2.2", IpFetchError("所有 IP 探测接口均失败", [{"provider": "p", "error": "timeout"}]), "2.2.2.2"]
        self.monitor.check_now()
        changed = self.monitor.check_now()
        self.assertTrue(changed["changed"])
        events_before = len(self.events)
        failed = self.monitor.check_now()
        self.assertFalse(failed["ok"])
        self.assertIn("所有 IP 探测接口均失败", failed["error"])
        state = self.monitor.state()
        self.assertEqual(state["current_ip"], "2.2.2.2")
        self.assertFalse(state["last_ok"])
        self.assertEqual(len(self.events), events_before)
        # 失败后恢复，IP 未变则不应再次触发 ip.changed
        ok = self.monitor.check_now()
        self.assertTrue(ok["ok"])
        self.assertFalse(ok["changed"])
        self.assertEqual(ok["event"], "ip.checked")
        self.assertTrue(self.monitor.state()["last_ok"])
        logs = " ".join(e["message"] for e in self.log.recent(20))
        self.assertIn("公网 IP 检查失败", logs)
        self.assertIn("公网 IP 已变化", logs)

    def test_dispatch_can_be_disabled(self):
        self.outcomes = ["1.1.1.1"]
        res = self.monitor.check_now(trigger="manual", dispatch=False)
        self.assertTrue(res["ok"])
        self.assertEqual(len(self.events), 0)

    def test_ensure_ip_info_fetches_once_without_dispatch(self):
        self.outcomes = ["5.6.7.8"]
        info = self.monitor.ensure_ip_info("install")
        self.assertEqual(info["ip"], "5.6.7.8")
        self.assertTrue(info["changed"])
        self.assertEqual(len(self.events), 0)
        info2 = self.monitor.ensure_ip_info("manual")
        self.assertEqual(info2["ip"], "5.6.7.8")
        self.assertFalse(info2["changed"])
        self.assertEqual(self.monitor.state()["check_count"], 1)

    def test_state_persists_across_restart(self):
        self.outcomes = ["1.1.1.1"]
        self.monitor.check_now()
        monitor2 = IPMonitor(self.paths, self.log, self.config, event_sink=lambda e, c: None, fetcher_factory=lambda cfg: ScriptedFetcher(["1.1.1.1"]))
        self.assertEqual(monitor2.state()["current_ip"], "1.1.1.1")
        res = monitor2.check_now()
        self.assertFalse(res["changed"])
        raw = read_json(self.paths.state_file)
        self.assertEqual(raw["current_ip"], "1.1.1.1")

    def test_background_thread_runs_and_stops(self):
        self.outcomes = ["1.1.1.1"]
        self.monitor.start()
        deadline = time.time() + 3
        while time.time() < deadline and (self.monitor.state()["check_count"] < 1 or self.monitor.next_check_at is None):
            time.sleep(0.05)
        self.assertGreaterEqual(self.monitor.state()["check_count"], 1)
        self.assertTrue(self.monitor.is_running())
        self.assertIsNotNone(self.monitor.next_check_at)
        self.monitor.stop()
        self.assertFalse(self.monitor.is_running())

    def test_pause_and_resume_config(self):
        self.outcomes = ["1.1.1.1"]
        self.monitor.start()
        time.sleep(0.3)
        self.config.update_monitor({"enabled": False, "interval_seconds": 30})
        self.monitor.reload()
        deadline = time.time() + 2
        while time.time() < deadline and self.monitor.next_check_at is not None:
            time.sleep(0.05)
        count = self.monitor.state()["check_count"]
        time.sleep(0.4)
        self.assertEqual(self.monitor.state()["check_count"], count)
        self.assertFalse(self.monitor.config.monitor()["enabled"])
        self.monitor.stop()

    def test_config_validation(self):
        from ipmorph.config import ConfigError

        with self.assertRaises(ConfigError):
            self.config.update_monitor({"interval_seconds": 5})
        with self.assertRaises(ConfigError):
            self.config.update_monitor({"interval_seconds": "abc"})
        with self.assertRaises(ConfigError):
            self.config.update_monitor({"providers": []})
        with self.assertRaises(ConfigError):
            self.config.update_monitor({"providers": ["unknown.provider"]})
        with self.assertRaises(ConfigError):
            self.config.update_monitor({"enabled": "yes"})
        updated = self.config.update_monitor({"interval_seconds": 120, "providers": ["ip.3322.net", "myip.ipip.net", "ip.3322.net"]})
        self.assertEqual(updated["interval_seconds"], 120)
        self.assertEqual(updated["providers"], ["ip.3322.net", "myip.ipip.net"])


class IpProviderTests(unittest.TestCase):
    def test_extract_formats(self):
        self.assertEqual(_extract_ipv4("当前 IP：113.116.50.146  来自于：中国 广东 深圳 电信"), "113.116.50.146")
        self.assertEqual(_extract_ipv4("Current IP Address: 8.8.4.4\n"), "8.8.4.4")
        self.assertEqual(_extract_ipv4("113.116.50.146"), "113.116.50.146")
        self.assertIsNone(_extract_ipv4("192.168.1.10"))
        self.assertIsNone(_extract_ipv4("10.0.0.1"))
        self.assertIsNone(_extract_ipv4("127.0.0.1"))
        self.assertIsNone(_extract_ipv4("not an ip"))
        self.assertEqual(_extract_ipv4("ip: 999.1.1.1 then 1.1.1.1"), "1.1.1.1")

    def test_unknown_provider_falls_back_to_defaults(self):
        fetcher = IpFetcher(["does-not-exist"])
        self.assertTrue(fetcher.providers)
        self.assertEqual(fetcher.providers[0].id, "myip.ipip.net")


if __name__ == "__main__":
    unittest.main()
