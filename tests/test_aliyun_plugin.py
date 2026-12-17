"""阿里云防火墙插件单元测试（不访问真实阿里云接口）。"""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PLUGIN_PATH = ROOT / "plugin_store" / "aliyun-firewall" / "plugin.py"


def load_plugin_module():
    spec = importlib.util.spec_from_file_location("aliyun_firewall_plugin", PLUGIN_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


BASE_CONFIG = {
    "access_key_id": "test-ak",
    "access_key_secret": "test-secret",
    "region_id": "cn-shenzhen",
    "security_group_id": "sg-wz9iwus1kfbj6ku36gm9",
    "ports": "83,3306,3389",
    "rule_description": "来自办公室内自动更新本机IP",
    "protocol": "tcp",
}

OLD_IP = "6.6.6.6"
NEW_IP = "113.116.50.146"


def rule(port: int, cidr: str, description: str = "来自办公室内自动更新本机IP", protocol: str = "tcp", direction: str = "ingress") -> dict:
    return {
        "SecurityGroupId": "sg-wz9iwus1kfbj6ku36gm9",
        "Description": description,
        "PortRange": f"{port}/{port}",
        "SourceCidrIp": cidr,
        "IpProtocol": protocol,
        "Direction": direction,
    }


class AliyunPluginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_plugin_module()

    def make_ctx(self, config=None, ip=NEW_IP):
        logs = []
        ctx = {
            "ip": ip,
            "old_ip": OLD_IP,
            "changed": True,
            "trigger": "monitor",
            "event": "ip.changed",
            "timestamp": "2026-12-17T10:00:00+08:00",
            "config": dict(BASE_CONFIG if config is None else config),
            "state": {},
            "log": logs.append,
        }
        return ctx, logs

    # ------------------------- 配置与工具 -------------------------
    def test_parse_ports(self):
        self.assertEqual(self.mod.parse_ports("83, 3306，3389 83"), [83, 3306, 3389])
        for bad in ("", "abc", "80, 70000", "0", "1-100", ","):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.mod.parse_ports(bad)
        with self.assertRaises(ValueError):
            self.mod.parse_ports(",".join(str(i) for i in range(1, 102)))

    def test_validate_config(self):
        cfg = self.mod.validate_config(BASE_CONFIG)
        self.assertEqual(cfg["ports"], [83, 3306, 3389])
        self.assertEqual(cfg["protocol"], "tcp")
        bad = dict(BASE_CONFIG, security_group_id="not-a-sg")
        with self.assertRaises(ValueError):
            self.mod.validate_config(bad)
        bad = dict(BASE_CONFIG, region_id="../etc")
        with self.assertRaises(ValueError):
            self.mod.validate_config(bad)
        bad = dict(BASE_CONFIG, protocol="icmp")
        with self.assertRaises(ValueError):
            self.mod.validate_config(bad)
        bad = dict(BASE_CONFIG, access_key_secret="")
        with self.assertRaises(ValueError):
            self.mod.validate_config(bad)

    # ------------------------- 规则规划 -------------------------
    def test_plan_changes_old_ip_rules_are_replaced(self):
        rules = [rule(p, OLD_IP + "/32") for p in (83, 3306, 3389)]
        kept, stale, to_add = self.mod.plan_changes(rules, NEW_IP, [83, 3306, 3389], "tcp", BASE_CONFIG["rule_description"])
        self.assertEqual(kept, [])
        self.assertEqual(len(stale), 3)
        self.assertEqual([a["port"] for a in to_add], [83, 3306, 3389])
        self.assertTrue(all(a["cidr"] == NEW_IP + "/32" for a in to_add))

    def test_plan_changes_keeps_idempotent_and_ignores_other_rules(self):
        target_rules = [rule(p, NEW_IP + "/32") for p in (83, 3306)]
        other = [
            rule(22, "9.9.9.9/32", description="其他规则"),
            rule(3389, NEW_IP + "/32", direction="egress"),
            rule(3389, NEW_IP + "/32", protocol="udp"),
            {"Description": BASE_CONFIG["rule_description"], "PortRange": "443/443", "SourceCidrIp": "9.9.9.9", "IpProtocol": "tcp", "Direction": "ingress"},
        ]
        kept, stale, to_add = self.mod.plan_changes(target_rules + other, NEW_IP, [83, 3306, 3389], "tcp", BASE_CONFIG["rule_description"])
        self.assertEqual(len(kept), 2)
        # 描述匹配的 udp 规则与缺少 /32 的 443 规则属于过期规则；其他描述与 egress 不归本插件管理
        self.assertEqual(len(stale), 2)
        self.assertEqual([a["port"] for a in to_add], [3389])
        self.assertNotIn("22/22", [r["PortRange"] for r in stale])

    # ------------------------- 签名 -------------------------
    def test_signature_matches_official_sdk(self):
        try:
            from aliyunsdkcore.auth.composer import rpc_signature_composer as rpc
        except ImportError:
            self.skipTest("aliyun-python-sdk-core 未安装，跳过与官方 SDK 的签名交叉校验")
        biz = {"SecurityGroupId": BASE_CONFIG["security_group_id"]}
        base_params = {"Action": "DescribeSecurityGroupAttribute", "Version": "2014-05-26", "RegionId": "cn-shenzhen"}
        base_params.update(biz)
        url, _sts = rpc.get_signed_url(dict(base_params), "test-ak", "test-secret", "JSON", "GET", {})
        sdk_params = {k: v[0] for k, v in parse_qs(url.split("?", 1)[1], keep_blank_values=True).items()}
        sdk_sig = sdk_params.pop("Signature")

        api_cfg = {"access_key_id": "test-ak", "access_key_secret": "test-secret", "region_id": "cn-shenzhen"}
        ours, secret = self.mod.build_common_params(
            "DescribeSecurityGroupAttribute",
            api_cfg,
            nonce=sdk_params["SignatureNonce"],
            timestamp=sdk_params["Timestamp"],
        )
        ours.update(biz)
        self.assertEqual(set(ours.keys()), set(sdk_params.keys()))
        signed_query = self.mod.build_signed_query(ours, secret, "GET")
        ours_sig = parse_qs(signed_query)["Signature"][0]
        self.assertEqual(ours_sig, sdk_sig)

    def test_percent_encode_rfc3986(self):
        self.assertEqual(self.mod.percent_encode("a b*c~d/e"), "a%20b%2Ac~d%2Fe")

    # ------------------------- run() 流程（mock API） -------------------------
    def _fake_api(self, existing_rules, fail_on=None):
        calls = []

        def fake(action, biz, cfg, log):
            calls.append((action, dict(biz)))
            if action == "DescribeSecurityGroupAttribute":
                return {"Permissions": {"Permission": existing_rules}, "RequestId": "req-1"}
            if fail_on and fail_on(action, biz):
                raise RuntimeError("模拟 API 失败")
            return {"RequestId": "req-2"}

        return fake, calls

    def test_run_adds_new_rules_before_revoking_old(self):
        existing = [rule(p, OLD_IP + "/32") for p in (83, 3306, 3389)]
        fake, calls = self._fake_api(existing)
        self.mod.call_ecs_api = fake
        ctx, logs = self.make_ctx()
        res = self.mod.run(ctx)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["state"]["last_applied_ip"], NEW_IP)
        self.assertEqual(res["state"]["last_ports"], [83, 3306, 3389])
        self.assertEqual(len(res["data"]["added"]), 3)
        self.assertEqual(len(res["data"]["removed"]), 3)
        self.assertIn("更新完成", res["message"])
        actions = [c[0] for c in calls]
        self.assertEqual(actions[0], "DescribeSecurityGroupAttribute")
        self.assertEqual(actions.count("AuthorizeSecurityGroup"), 3)
        self.assertEqual(actions.count("RevokeSecurityGroup"), 3)
        last_add = max(i for i, a in enumerate(actions) if a == "AuthorizeSecurityGroup")
        first_revoke = min(i for i, a in enumerate(actions) if a == "RevokeSecurityGroup")
        self.assertLess(last_add, first_revoke, "必须先新增新规则，再清理旧规则")
        for action, biz in calls[1:4]:
            self.assertEqual(action, "AuthorizeSecurityGroup")
            self.assertEqual(biz["SecurityGroupId"], BASE_CONFIG["security_group_id"])
            self.assertEqual(biz["IpProtocol"], "tcp")
            self.assertEqual(biz["SourceCidrIp"], NEW_IP + "/32")
            self.assertEqual(biz["Description"], BASE_CONFIG["rule_description"])
        for action, biz in calls[4:]:
            self.assertEqual(action, "RevokeSecurityGroup")
            self.assertEqual(biz["SecurityGroupId"], BASE_CONFIG["security_group_id"])
            self.assertTrue(biz["SourceCidrIp"].startswith(OLD_IP))

    def test_run_is_idempotent_when_rules_already_match(self):
        existing = [rule(p, NEW_IP + "/32") for p in (83, 3306, 3389)]
        fake, calls = self._fake_api(existing)
        self.mod.call_ecs_api = fake
        ctx, logs = self.make_ctx()
        res = self.mod.run(ctx)
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "DescribeSecurityGroupAttribute")
        self.assertIn("规则已是最新状态", res["message"])
        self.assertEqual(res["data"]["added"], [])
        self.assertEqual(res["data"]["removed"], [])

    def test_run_keeps_old_rules_when_add_fails(self):
        existing = [rule(p, OLD_IP + "/32") for p in (83, 3306, 3389)]
        fake, calls = self._fake_api(existing, fail_on=lambda action, biz: action == "AuthorizeSecurityGroup")
        self.mod.call_ecs_api = fake
        ctx, logs = self.make_ctx()
        res = self.mod.run(ctx)
        self.assertFalse(res["ok"])
        self.assertIn("同步未完全成功", res["message"])
        self.assertNotIn("state", res)
        self.assertEqual([c[0] for c in calls].count("RevokeSecurityGroup"), 0)
        self.assertTrue(any("不清理旧规则" in line for line in logs))

    def test_run_reports_partial_cleanup_failure(self):
        existing = [rule(p, OLD_IP + "/32") for p in (83, 3306)]
        fake, calls = self._fake_api(existing, fail_on=lambda action, biz: action == "RevokeSecurityGroup")
        self.mod.call_ecs_api = fake
        ctx, logs = self.make_ctx()
        res = self.mod.run(ctx)
        self.assertFalse(res["ok"])
        self.assertNotIn("state", res)
        self.assertIn("同步未完全成功", res["message"])

    def test_run_input_errors_do_not_call_api(self):
        called = []
        self.mod.call_ecs_api = lambda *a, **k: called.append(a) or {}

        ctx, _ = self.make_ctx(config=dict(BASE_CONFIG, access_key_secret=""))
        res = self.mod.run(ctx)
        self.assertFalse(res["ok"])
        self.assertIn("缺少必填配置", res["message"])

        ctx, _ = self.make_ctx(ip="192.168.1.5")
        res = self.mod.run(ctx)
        self.assertFalse(res["ok"])
        self.assertIn("不是公网 IPv4", res["message"])

        ctx, _ = self.make_ctx(ip="not-an-ip")
        res = self.mod.run(ctx)
        self.assertFalse(res["ok"])
        self.assertIn("不是合法的 IPv4", res["message"])

        ctx, _ = self.make_ctx(ip="")
        res = self.mod.run(ctx)
        self.assertFalse(res["ok"])
        self.assertIn("未获取到当前公网 IP", res["message"])

        ctx, _ = self.make_ctx(config=dict(BASE_CONFIG, ports="abc"))
        res = self.mod.run(ctx)
        self.assertFalse(res["ok"])
        self.assertIn("端口格式错误", res["message"])

        self.assertEqual(called, [])

    def test_manifest_matches_plugin_contract(self):
        manifest = json.loads((ROOT / "plugin_store" / "aliyun-firewall" / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["entry"], "plugin.py")
        self.assertIn("ip.changed", manifest["events"])
        self.assertEqual(manifest["permissions"], {"network": ["aliyuncs.com"], "storage": True})
        keys = [f["key"] for f in manifest["config_schema"]]
        self.assertEqual(keys, ["access_key_id", "access_key_secret", "region_id", "security_group_id", "ports", "rule_description", "protocol"])


if __name__ == "__main__":
    unittest.main()
