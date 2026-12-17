"""DDNS 类内置插件单元测试（不访问真实第三方接口）。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import io
import json
import re
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ipmorph.logbus import LogBus  # noqa: E402
from ipmorph.plugins import PluginManager  # noqa: E402
from ipmorph.sandbox import validate_package_dir  # noqa: E402
from ipmorph.store import Paths  # noqa: E402

STORE = ROOT / "plugin_store"
DDNS_IDS = [
    "aliyun-dns",
    "dnspod",
    "tencentcloud-dnspod",
    "huawei-dns",
    "oray-huashengke",
    "freedns",
    "changeip",
    "dyndns",
    "noip",
]
EXPECTED_NETWORKS = {
    "aliyun-dns": ["aliyuncs.com"],
    "dnspod": ["dnsapi.cn"],
    "tencentcloud-dnspod": ["tencentcloudapi.com"],
    "huawei-dns": ["myhuaweicloud.com"],
    "oray-huashengke": ["oray.com"],
    "freedns": ["afraid.org"],
    "changeip": ["changeip.com"],
    "dyndns": ["dyndns.org"],
    "noip": ["no-ip.com", "noip.com"],
}
VALID_CONFIGS = {
    "aliyun-dns": {
        "access_key_id": "LTAI_TEST_ID",
        "access_key_secret": "SECRETALIYUN",
        "domain": "example.com",
        "sub_domain": "www",
        "ttl": 600,
        "line": "default",
    },
    "dnspod": {
        "token_id": "123456",
        "token": "abcdefgh12345678",
        "domain": "example.com",
        "sub_domain": "www",
        "record_line": "默认",
        "ttl": 600,
        "contact_email": "ops@example.com",
    },
    "tencentcloud-dnspod": {
        "secret_id": "AKIDTEST123456",
        "secret_key": "SECRETKEY123456",
        "domain": "example.com",
        "sub_domain": "www",
        "record_line": "默认",
        "ttl": 600,
    },
    "huawei-dns": {
        "access_key": "AKHUAWEITEST",
        "secret_key": "SKHUAWEISECRET",
        "region": "cn-north-4",
        "domain": "example.com",
        "sub_domain": "www",
        "ttl": 300,
    },
    "oray-huashengke": {
        "username": "orayuser",
        "password": "oray-secret",
        "hostname": "test.oray.com",
    },
    "freedns": {
        "update_url": "https://sync.afraid.org/u/AbCdEf123456/",
        "ip_param": "auto",
    },
    "changeip": {
        "username": "user@example.com",
        "password": "pass123",
        "hostname": "home.changeip.com",
    },
    "dyndns": {
        "username": "dynuser",
        "password": "client-key-secret",
        "hostname": "home.dyndns.org",
        "api_path": "/nic/update",
        "contact_email": "ops@example.com",
    },
    "noip": {
        "username": "user@example.com",
        "password": "ddns-key-pass",
        "hostname": "home.ddns.net",
        "contact_email": "ops@example.com",
    },
}

OLD_IP = "6.6.6.6"
NEW_IP = "113.116.50.146"


def load_plugin(plugin_id: str):
    path = STORE / plugin_id / "plugin.py"
    spec = importlib.util.spec_from_file_location("ddns_plugin_" + plugin_id.replace("-", "_"), path)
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


def http_error(url: str, code: int, body) -> HTTPError:
    if isinstance(body, (dict, list)):
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    elif isinstance(body, bytes):
        raw = body
    else:
        raw = str(body).encode("utf-8")
    return HTTPError(url, code, "error", {}, io.BytesIO(raw))


def verify_aliyun_signature(testcase, req, secret="SECRETALIYUN"):
    parsed = urlparse(req.full_url)
    testcase.assertEqual(parsed.scheme, "https")
    testcase.assertEqual(parsed.netloc, "alidns.aliyuncs.com")
    query = parse_qs(parsed.query, keep_blank_values=True)
    flat = {k: v[0] for k, v in query.items() if k != "Signature"}
    canonical = "&".join(quote(k, safe="-_.~") + "=" + quote(flat[k], safe="-_.~") for k in sorted(flat))
    string_to_sign = "GET&%2F&" + quote(canonical, safe="")
    expected = base64.b64encode(
        hmac.new((secret + "&").encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha1).digest()
    ).decode("ascii")
    testcase.assertEqual(query["Signature"][0], expected)
    return flat


def verify_tencent_authorization(testcase, req, secret_id, secret_key):
    action = header(req, "X-TC-Action")
    ts = int(header(req, "X-TC-Timestamp"))
    auth = header(req, "Authorization")
    payload = req.data.decode("utf-8")
    date = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    content_type = "application/json; charset=utf-8"
    canonical_headers = (
        "content-type:" + content_type + "\nhost:dnspod.tencentcloudapi.com\nx-tc-action:" + action.lower() + "\n"
    )
    canonical_request = (
        "POST\n/\n\n"
        + canonical_headers
        + "\ncontent-type;host;x-tc-action\n"
        + hashlib.sha256(payload.encode("utf-8")).hexdigest()
    )
    scope = date + "/dnspod/tc3_request"
    string_to_sign = (
        "TC3-HMAC-SHA256\n"
        + str(ts)
        + "\n"
        + scope
        + "\n"
        + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    )
    secret_date = hmac.new(("TC3" + secret_key).encode("utf-8"), date.encode("utf-8"), hashlib.sha256).digest()
    secret_service = hmac.new(secret_date, b"dnspod", hashlib.sha256).digest()
    secret_signing = hmac.new(secret_service, b"tc3_request", hashlib.sha256).digest()
    signature = hmac.new(secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    expected = (
        "TC3-HMAC-SHA256 Credential=" + secret_id + "/" + scope
        + ", SignedHeaders=content-type;host;x-tc-action, Signature=" + signature
    )
    testcase.assertEqual(auth, expected)
    return payload


def verify_huawei_authorization(testcase, req, access_key, secret_key):
    parsed = urlparse(req.full_url)
    host = parsed.hostname
    path = parsed.path
    query = {k: v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
    canonical_q = "&".join(quote(k, safe="-_.~") + "=" + quote(query[k], safe="-_.~") for k in sorted(query))
    canonical_uri = "/".join(quote(seg, safe="-_.~") for seg in path.split("/"))
    sdk_date = header(req, "X-Sdk-Date")
    body = req.data.decode("utf-8") if req.data else ""
    signed_headers = "content-type;host;x-sdk-date" if body else "host;x-sdk-date"
    headers = {"host": host, "x-sdk-date": sdk_date}
    if body:
        headers["content-type"] = header(req, "Content-Type")
    canonical_headers = "".join(k + ":" + headers[k].strip() + "\n" for k in sorted(headers))
    canonical_request = "\n".join(
        [
            req.get_method(),
            canonical_uri,
            canonical_q,
            canonical_headers,
            signed_headers,
            hashlib.sha256(body.encode("utf-8")).hexdigest(),
        ]
    )
    string_to_sign = (
        "SDK-HMAC-SHA256\n" + sdk_date + "\n" + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    )
    signature = hmac.new(secret_key.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    expected = (
        "SDK-HMAC-SHA256 Access=" + access_key
        + ", SignedHeaders=" + signed_headers
        + ", Signature=" + signature
    )
    testcase.assertEqual(header(req, "Authorization"), expected)
    return {"host": host, "path": path, "query": query, "body": body}


class DDNSTestCase(unittest.TestCase):
    plugin_id = ""

    def setUp(self):
        self.mod = load_plugin(self.plugin_id)
        self.logs = []
        self.calls = []

    def make_ctx(self, config=None, **overrides):
        ctx = {
            "event": "ip.changed",
            "trigger": "monitor",
            "changed": True,
            "ip": NEW_IP,
            "old_ip": OLD_IP,
            "provider": "fake-provider",
            "timestamp": "2026-12-17T10:00:00+08:00",
            "config": dict(VALID_CONFIGS[self.plugin_id]) if config is None else config,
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


class DDNSStoreContractTests(unittest.TestCase):
    def test_all_ddns_plugins_pass_static_audit(self):
        for plugin_id in DDNS_IDS:
            with self.subTest(plugin_id=plugin_id):
                manifest, files = validate_package_dir(STORE / plugin_id)
                self.assertEqual(manifest["id"], plugin_id)
                self.assertEqual(manifest["entry"], "plugin.py")
                self.assertEqual(manifest["api_version"], 1)
                self.assertEqual(manifest["author"], "IPMorph")
                self.assertEqual(manifest["events"], ["ip.changed"])
                self.assertEqual(manifest["permissions"]["network"], EXPECTED_NETWORKS[plugin_id])
                self.assertFalse(manifest["permissions"]["storage"])
                self.assertGreaterEqual(len(manifest["config_schema"]), 2)
                self.assertIn("plugin.py", files)
                self.assertIn("plugin.json", files)

    def test_store_install_all_ddns_plugins_auto_triggers_in_sandbox(self):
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
        for plugin_id in DDNS_IDS:
            self.assertIn(plugin_id, store_ids)
        self.assertIn("aliyun-firewall", store_ids)
        for plugin_id in DDNS_IDS:
            with self.subTest(plugin_id=plugin_id):
                res = pm.install_from_store(plugin_id)
                run = res["run"]
                self.assertEqual(run["trigger"], "install")
                self.assertFalse(run["ok"])
                self.assertIn("缺少必填配置", run["error"])
                plugin = next(p for p in pm.list_plugins() if p["id"] == plugin_id)
                self.assertTrue(plugin["enabled"])
                self.assertEqual(plugin["last_run"]["trigger"], "install")


class MissingConfigTests(unittest.TestCase):
    def test_each_plugin_reports_missing_required_config_without_network(self):
        for plugin_id in DDNS_IDS:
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

    def test_all_plugins_reject_invalid_or_private_ip_without_network(self):
        for plugin_id in DDNS_IDS:
            with self.subTest(plugin_id=plugin_id):
                mod = load_plugin(plugin_id)
                calls = []

                def fake_urlopen(req, timeout=None):
                    calls.append(req)
                    return FakeResponse(200, "{}")

                orig = mod.urlopen
                mod.urlopen = fake_urlopen
                try:
                    base = {
                        "event": "ip.changed",
                        "trigger": "monitor",
                        "changed": True,
                        "old_ip": OLD_IP,
                        "provider": "fake",
                        "timestamp": "2026-12-17T10:00:00+08:00",
                        "config": dict(VALID_CONFIGS[plugin_id]),
                        "state": {},
                        "log": lambda message: None,
                    }
                    cases = (
                        ("192.168.1.10", "不是公网 IPv4"),
                        ("10.0.0.5", "不是公网 IPv4"),
                        ("127.0.0.1", "不是公网 IPv4"),
                        ("not-an-ip", "不是合法的 IPv4"),
                        ("", "未获取到当前公网 IP"),
                        (None, "未获取到当前公网 IP"),
                    )
                    for ip, expected in cases:
                        res = mod.run(dict(base, ip=ip))
                        self.assertFalse(res["ok"], res)
                        self.assertIn(expected, res["message"])
                finally:
                    mod.urlopen = orig
                self.assertEqual(calls, [])


class AliyunDnsTests(DDNSTestCase):
    plugin_id = "aliyun-dns"

    def test_update_existing_record_and_signature(self):
        def responder(req, n):
            if n == 1:
                return {
                    "TotalCount": 2,
                    "DomainRecords": {
                        "Record": [
                            {"RecordId": "12345", "RR": "www", "Type": "A", "Value": OLD_IP, "TTL": 600, "Line": "default", "Status": "ENABLE"},
                            {"RecordId": "999", "RR": "www", "Type": "TXT", "Value": "hello"},
                        ]
                    },
                }
            return {"RecordId": "12345", "RequestId": "req-2"}

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 2)
        first = self.calls[0]
        self.assertEqual(first.get_method(), "GET")
        q1 = verify_aliyun_signature(self, first)
        self.assertEqual(q1["Action"], "DescribeDomainRecords")
        self.assertEqual(q1["Version"], "2015-01-09")
        self.assertEqual(q1["AccessKeyId"], "LTAI_TEST_ID")
        self.assertEqual(q1["SignatureMethod"], "HMAC-SHA1")
        self.assertEqual(q1["SignatureVersion"], "1.0")
        self.assertEqual(q1["Format"], "JSON")
        self.assertEqual(q1["DomainName"], "example.com")
        self.assertEqual(q1["RRKeyWord"], "www")
        self.assertTrue(q1["SignatureNonce"])
        self.assertRegex(q1["Timestamp"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(header(first, "User-Agent"), "IPMorph-AliyunDNS/1.0")

        second = self.calls[1]
        q2 = verify_aliyun_signature(self, second)
        self.assertEqual(q2["Action"], "UpdateDomainRecord")
        self.assertEqual(q2["RecordId"], "12345")
        self.assertEqual(q2["RR"], "www")
        self.assertEqual(q2["Type"], "A")
        self.assertEqual(q2["Value"], NEW_IP)
        self.assertEqual(q2["TTL"], "600")
        self.assertEqual(q2["Line"], "default")
        self.assertEqual(res["data"]["action"], "update")
        self.assertEqual(res["data"]["old_ip"], OLD_IP)
        self.assertEqual(res["data"]["fqdn"], "www.example.com")
        self.assertEqual(res["data"]["record_id"], "12345")

    def test_unchanged_skips_update_and_apex_record(self):
        self.patch_http(
            lambda req, n: {
                "DomainRecords": {
                    "Record": [
                        {"RecordId": "12345", "RR": "www", "Type": "A", "Value": NEW_IP, "TTL": 600, "Line": "default", "Status": "ENABLE"}
                    ]
                }
            }
        )
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 1)
        self.assertIn("无需更新", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")

        self.calls.clear()
        self.patch_http(
            lambda req, n: (
                {"DomainRecords": {"Record": [{"RecordId": "777", "RR": "@", "Type": "A", "Value": OLD_IP, "TTL": 600, "Line": "default"}]}}
                if n == 1
                else {"RecordId": "777"}
            )
        )
        cfg = dict(VALID_CONFIGS["aliyun-dns"], sub_domain="@")
        res = self.mod.run(self.make_ctx(cfg))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["data"]["fqdn"], "example.com")
        self.assertEqual(res["data"]["action"], "update")
        q2 = verify_aliyun_signature(self, self.calls[1])
        self.assertEqual(q2["Action"], "UpdateDomainRecord")
        self.assertEqual(q2["RR"], "@")

    def test_create_when_missing(self):
        def responder(req, n):
            if n == 1:
                return {"DomainRecords": {"Record": [{"RecordId": "1", "RR": "other", "Type": "A", "Value": "9.9.9.9"}]}}
            return {"RecordId": "54321", "RequestId": "req-2"}

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 2)
        q2 = verify_aliyun_signature(self, self.calls[1])
        self.assertEqual(q2["Action"], "AddDomainRecord")
        self.assertEqual(q2["DomainName"], "example.com")
        self.assertEqual(q2["RR"], "www")
        self.assertEqual(q2["Type"], "A")
        self.assertEqual(q2["Value"], NEW_IP)
        self.assertEqual(q2["TTL"], "600")
        self.assertEqual(q2["Line"], "default")
        self.assertEqual(res["data"]["action"], "create")
        self.assertEqual(res["data"]["record_id"], "54321")

    def test_errors_and_validation(self):
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"domain": "bad domain"}, "主域名格式不正确"),
            ({"sub_domain": "a b"}, "主机记录格式不正确"),
            ({"sub_domain": "a..b"}, "主机记录格式不正确"),
            ({"ttl": 0}, "TTL"),
            ({"ttl": 3600.5}, "TTL"),
            ({"ttl": True}, "TTL"),
            ({"line": "bad line"}, "解析线路格式不正确"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["aliyun-dns"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(
            lambda req, n: http_error(
                req.full_url, 400, {"Code": "SignatureDoesNotMatch", "Message": "Specified signature is not matched"}
            )
        )
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("阿里云鉴权失败", res["message"])

        self.patch_http(
            lambda req, n: http_error(
                req.full_url, 400, {"Code": "InvalidDomainName.NotFound", "Message": "The domain name is not found"}
            )
        )
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 400", res["message"])
        self.assertIn("InvalidDomainName.NotFound", res["message"])
        self.assertIn("DescribeDomainRecords", res["message"])

        self.patch_http(lambda req, n: {"Code": "Throttling", "Message": "Request was denied due to throttling"})
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("Throttling", res["message"])

        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接阿里云 DNS API", res["message"])


class DnspodTests(DDNSTestCase):
    plugin_id = "dnspod"

    def test_update_existing_record(self):
        def responder(req, n):
            if n == 1:
                return {
                    "status": {"code": "1", "message": "Action completed successful"},
                    "records": [
                        {"id": "11", "name": "www", "type": "A", "value": OLD_IP, "ttl": "600", "line": "默认", "line_id": "0", "status": "enable"}
                    ],
                }
            return {
                "status": {"code": "1", "message": "Action completed successful"},
                "record": {"id": "11", "name": "www", "value": NEW_IP, "status": "enable"},
            }

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 2)
        req1 = self.calls[0]
        self.assertEqual(req1.full_url, "https://dnsapi.cn/Record.List")
        self.assertEqual(req1.get_method(), "POST")
        form1 = parse_qs(req1.data.decode("utf-8"))
        self.assertEqual(form1["login_token"][0], "123456,abcdefgh12345678")
        self.assertEqual(form1["format"][0], "json")
        self.assertEqual(form1["domain"][0], "example.com")
        self.assertEqual(form1["sub_domain"][0], "www")
        self.assertEqual(form1["record_type"][0], "A")
        ua = header(req1, "User-Agent")
        self.assertIn("IPMorph-DNSPod/1.0.0", ua)
        self.assertIn("ops@example.com", ua)
        self.assertTrue(header(req1, "Content-Type").startswith("application/x-www-form-urlencoded"))

        req2 = self.calls[1]
        self.assertEqual(req2.full_url, "https://dnsapi.cn/Record.Modify")
        form2 = parse_qs(req2.data.decode("utf-8"))
        self.assertEqual(form2["login_token"][0], "123456,abcdefgh12345678")
        self.assertEqual(form2["record_id"][0], "11")
        self.assertEqual(form2["domain"][0], "example.com")
        self.assertEqual(form2["sub_domain"][0], "www")
        self.assertEqual(form2["record_type"][0], "A")
        self.assertEqual(form2["record_line"][0], "默认")
        self.assertEqual(form2["record_line_id"][0], "0")
        self.assertEqual(form2["value"][0], NEW_IP)
        self.assertEqual(form2["ttl"][0], "600")
        self.assertEqual(res["data"]["action"], "update")
        self.assertEqual(res["data"]["old_ip"], OLD_IP)
        self.assertEqual(res["data"]["record_id"], "11")

    def test_unchanged_skips_modify(self):
        self.patch_http(
            lambda req, n: {
                "status": {"code": "1"},
                "records": [
                    {"id": "11", "name": "www", "type": "A", "value": NEW_IP, "ttl": "600", "line": "默认", "line_id": "0", "status": "enable"}
                ],
            }
        )
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 1)
        self.assertIn("无需更新", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")

    def test_create_when_missing(self):
        def responder(req, n):
            if n == 1:
                return {"status": {"code": "1", "message": "Action completed successful"}, "records": []}
            return {"status": {"code": "1"}, "record": {"id": "22", "name": "www", "value": NEW_IP, "status": "enable"}}

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 2)
        req2 = self.calls[1]
        self.assertEqual(req2.full_url, "https://dnsapi.cn/Record.Create")
        form2 = parse_qs(req2.data.decode("utf-8"))
        self.assertEqual(form2["domain"][0], "example.com")
        self.assertEqual(form2["sub_domain"][0], "www")
        self.assertEqual(form2["record_type"][0], "A")
        self.assertEqual(form2["record_line"][0], "默认")
        self.assertEqual(form2["value"][0], NEW_IP)
        self.assertEqual(form2["ttl"][0], "600")
        self.assertEqual(res["data"]["action"], "create")
        self.assertEqual(res["data"]["record_id"], "22")

    def test_errors_and_validation(self):
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"token_id": "abc"}, "Token ID 格式不正确"),
            ({"token": "short"}, "Token 格式不正确"),
            ({"domain": "bad domain"}, "主域名格式不正确"),
            ({"sub_domain": "a b"}, "主机记录格式不正确"),
            ({"ttl": 0}, "TTL"),
            ({"contact_email": "bad email"}, "联系邮箱格式不正确"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["dnspod"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(lambda req, n: {"status": {"code": "3", "message": "login failed"}})
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("DNSPod 鉴权失败", res["message"])

        self.patch_http(lambda req, n: {"status": {"code": "6", "message": "域名ID错误"}})
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("6", res["message"])
        self.assertIn("域名ID错误", res["message"])

        self.patch_http(lambda req, n: (500, "<html>bad gateway</html>"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 500", res["message"])

        self.patch_http(lambda req, n: (401, json.dumps({"status": {"code": "", "message": "unauthorized"}})))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("DNSPod 鉴权失败", res["message"])

        self.patch_http(lambda req, n: (200, "not json"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法解析", res["message"])

        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接 DNSPod API", res["message"])


class TencentCloudDnspodTests(DDNSTestCase):
    plugin_id = "tencentcloud-dnspod"

    def test_update_existing_record_and_tc3_signature(self):
        def responder(req, n):
            if n == 1:
                return {
                    "Response": {
                        "RequestId": "req-1",
                        "RecordCountInfo": {"SubdomainCount": 1, "TotalCount": 1, "ListCount": 1},
                        "RecordList": [
                            {
                                "RecordId": 556507778,
                                "Value": OLD_IP,
                                "Status": "ENABLE",
                                "Name": "www",
                                "Line": "默认",
                                "LineId": "0",
                                "Type": "A",
                                "TTL": 600,
                            }
                        ],
                    }
                }
            return {"Response": {"RequestId": "req-2", "RecordId": 556507778}}

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 2)
        req1 = self.calls[0]
        self.assertEqual(req1.full_url, "https://dnspod.tencentcloudapi.com/")
        self.assertEqual(req1.get_method(), "POST")
        self.assertEqual(header(req1, "X-TC-Action"), "DescribeRecordList")
        self.assertEqual(header(req1, "X-TC-Version"), "2021-03-23")
        self.assertRegex(header(req1, "X-TC-Timestamp"), r"^\d{10}$")
        self.assertEqual(header(req1, "Content-Type"), "application/json; charset=utf-8")
        body1 = json.loads(verify_tencent_authorization(self, req1, "AKIDTEST123456", "SECRETKEY123456"))
        self.assertEqual(body1["Domain"], "example.com")
        self.assertEqual(body1["SubDomain"], "www")
        self.assertEqual(body1["RecordType"], "A")
        self.assertEqual(body1["Limit"], 100)

        req2 = self.calls[1]
        self.assertEqual(header(req2, "X-TC-Action"), "ModifyRecord")
        body2 = json.loads(verify_tencent_authorization(self, req2, "AKIDTEST123456", "SECRETKEY123456"))
        self.assertEqual(body2["Domain"], "example.com")
        self.assertEqual(body2["RecordId"], 556507778)
        self.assertEqual(body2["SubDomain"], "www")
        self.assertEqual(body2["RecordType"], "A")
        self.assertEqual(body2["Value"], NEW_IP)
        self.assertEqual(body2["TTL"], 600)
        self.assertEqual(body2["RecordLine"], "默认")
        self.assertEqual(body2["RecordLineId"], "0")
        self.assertEqual(res["data"]["action"], "update")
        self.assertEqual(res["data"]["old_ip"], OLD_IP)
        self.assertEqual(res["data"]["record_id"], "556507778")

    def test_unchanged_and_legacy_field_names(self):
        self.patch_http(
            lambda req, n: {
                "Response": {
                    "RequestId": "req-1",
                    "RecordList": [
                        {
                            "RecordId": 9,
                            "SubDomain": "www",
                            "RecordType": "A",
                            "RecordValue": NEW_IP,
                            "RecordLine": "默认",
                            "RecordLineId": "0",
                            "Status": "ENABLE",
                        }
                    ],
                }
            }
        )
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 1)
        self.assertIn("无需更新", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")

    def test_create_when_no_records(self):
        for first in (
            {"Response": {"Error": {"Code": "ResourceNotFound.NoDataOfRecord", "Message": "记录列表为空"}, "RequestId": "r"}},
            {"Response": {"RequestId": "r"}},
        ):
            with self.subTest(first=first):
                self.calls.clear()

                def responder(req, n, first=first):
                    if n == 1:
                        return first
                    return {"Response": {"RecordId": 2002, "RequestId": "r2"}}

                self.patch_http(responder)
                res = self.mod.run(self.make_ctx())
                self.assertTrue(res["ok"], res)
                self.assertEqual(len(self.calls), 2)
                req2 = self.calls[1]
                self.assertEqual(header(req2, "X-TC-Action"), "CreateRecord")
                body2 = json.loads(verify_tencent_authorization(self, req2, "AKIDTEST123456", "SECRETKEY123456"))
                self.assertEqual(body2["Domain"], "example.com")
                self.assertEqual(body2["SubDomain"], "www")
                self.assertEqual(body2["RecordType"], "A")
                self.assertEqual(body2["RecordLine"], "默认")
                self.assertEqual(body2["Value"], NEW_IP)
                self.assertEqual(body2["TTL"], 600)
                self.assertEqual(res["data"]["action"], "create")
                self.assertEqual(res["data"]["record_id"], "2002")

    def test_errors_and_validation(self):
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"domain": "bad domain"}, "主域名格式不正确"),
            ({"sub_domain": "a b"}, "主机记录格式不正确"),
            ({"ttl": 0}, "TTL"),
            ({"ttl": "x"}, "TTL"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["tencentcloud-dnspod"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(
            lambda req, n: {
                "Response": {
                    "Error": {"Code": "AuthFailure.SignatureFailure", "Message": "The provided credentials could not be validated."},
                    "RequestId": "r",
                }
            }
        )
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("腾讯云鉴权失败", res["message"])

        self.patch_http(
            lambda req, n: {
                "Response": {
                    "Error": {
                        "Code": "InvalidParameter.DomainNotAllowedModifyRecords",
                        "Message": "you cannot change the DNS record of a domain",
                    },
                    "RequestId": "r",
                }
            }
        )
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("InvalidParameter.DomainNotAllowedModifyRecords", res["message"])
        self.assertIn("cannot change", res["message"])

        self.patch_http(lambda req, n: (500, "<html>oops</html>"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 500", res["message"])

        self.patch_http(lambda req, n: (200, "not json"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法解析", res["message"])

        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接腾讯云 DNSPod API", res["message"])


class HuaweiDnsTests(DDNSTestCase):
    plugin_id = "huawei-dns"

    def test_update_existing_record_and_sdk_signature(self):
        def responder(req, n):
            parsed = urlparse(req.full_url)
            if req.get_method() == "GET" and parsed.path == "/v2/zones":
                return {"zones": [{"id": "zone-123", "name": "example.com."}], "metadata": {"total_count": 1}}
            if req.get_method() == "GET" and parsed.path == "/v2.1/zones/zone-123/recordsets":
                return {
                    "recordsets": [
                        {"id": "rs-456", "name": "www.example.com.", "type": "A", "ttl": 300, "records": [OLD_IP], "status": "ACTIVE"}
                    ],
                    "metadata": {"total_count": 1},
                }
            if req.get_method() == "PUT" and parsed.path == "/v2.1/zones/zone-123/recordsets/rs-456":
                return {
                    "id": "rs-456",
                    "name": "www.example.com.",
                    "type": "A",
                    "ttl": 300,
                    "records": [NEW_IP],
                    "status": "PENDING_UPDATE",
                }
            return (404, "unexpected request")

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 3)

        first = self.calls[0]
        info1 = verify_huawei_authorization(self, first, "AKHUAWEITEST", "SKHUAWEISECRET")
        self.assertEqual(info1["host"], "dns.cn-north-4.myhuaweicloud.com")
        self.assertEqual(info1["path"], "/v2/zones")
        self.assertEqual(info1["query"], {"type": "public", "name": "example.com.", "limit": "500"})
        self.assertRegex(header(first, "X-Sdk-Date"), r"^\d{8}T\d{6}Z$")
        self.assertTrue(header(first, "Authorization").startswith("SDK-HMAC-SHA256 Access=AKHUAWEITEST, SignedHeaders=host;x-sdk-date, Signature="))

        second = self.calls[1]
        info2 = verify_huawei_authorization(self, second, "AKHUAWEITEST", "SKHUAWEISECRET")
        self.assertEqual(info2["path"], "/v2.1/zones/zone-123/recordsets")
        self.assertEqual(info2["query"], {"name": "www.example.com.", "type": "A", "limit": "500"})

        third = self.calls[2]
        self.assertEqual(third.get_method(), "PUT")
        info3 = verify_huawei_authorization(self, third, "AKHUAWEITEST", "SKHUAWEISECRET")
        self.assertEqual(info3["path"], "/v2.1/zones/zone-123/recordsets/rs-456")
        self.assertEqual(info3["query"], {})
        self.assertTrue(header(third, "Authorization").find("SignedHeaders=content-type;host;x-sdk-date") > 0)
        body3 = json.loads(info3["body"])
        self.assertEqual(body3, {"name": "www.example.com.", "type": "A", "ttl": 300, "records": [NEW_IP]})
        self.assertEqual(res["data"]["action"], "update")
        self.assertEqual(res["data"]["old_ip"], OLD_IP)
        self.assertEqual(res["data"]["zone_id"], "zone-123")
        self.assertEqual(res["data"]["record_id"], "rs-456")

    def test_unchanged_skips_update(self):
        def responder(req, n):
            parsed = urlparse(req.full_url)
            if parsed.path == "/v2/zones":
                return {"zones": [{"id": "zone-1", "name": "example.com."}]}
            return {
                "recordsets": [
                    {"id": "rs-1", "name": "www.example.com.", "type": "A", "ttl": 300, "records": [NEW_IP], "status": "ACTIVE"}
                ]
            }

        self.patch_http(responder)
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 2)
        self.assertIn("无需更新", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")

    def test_create_apex_record(self):
        def responder(req, n):
            parsed = urlparse(req.full_url)
            if req.get_method() == "GET" and parsed.path == "/v2/zones":
                return {"zones": [{"id": "zone-1", "name": "example.com."}]}
            if req.get_method() == "GET":
                return {"recordsets": []}
            return {"id": "rs-new", "name": "example.com.", "type": "A", "ttl": 300, "records": [NEW_IP]}

        self.patch_http(responder)
        cfg = dict(VALID_CONFIGS["huawei-dns"], sub_domain="@")
        res = self.mod.run(self.make_ctx(cfg))
        self.assertTrue(res["ok"], res)
        self.assertEqual(len(self.calls), 3)
        info2 = verify_huawei_authorization(self, self.calls[1], "AKHUAWEITEST", "SKHUAWEISECRET")
        self.assertEqual(info2["query"]["name"], "example.com.")
        self.assertEqual(info2["query"]["type"], "A")
        third = self.calls[2]
        self.assertEqual(third.get_method(), "POST")
        info3 = verify_huawei_authorization(self, third, "AKHUAWEITEST", "SKHUAWEISECRET")
        self.assertEqual(info3["path"], "/v2.1/zones/zone-1/recordsets")
        self.assertEqual(json.loads(info3["body"]), {"name": "example.com.", "type": "A", "ttl": 300, "records": [NEW_IP]})
        self.assertEqual(res["data"]["action"], "create")
        self.assertEqual(res["data"]["record_id"], "rs-new")
        self.assertEqual(res["data"]["fqdn"], "example.com")

    def test_errors_and_validation(self):
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"region": "bad region!"}, "区域 Region 格式不正确"),
            ({"domain": "bad domain"}, "主域名格式不正确"),
            ({"sub_domain": "a b"}, "主机记录格式不正确"),
            ({"ttl": 0}, "TTL"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["huawei-dns"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])

        self.patch_http(lambda req, n: {"zones": [], "metadata": {"total_count": 0}})
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("未找到公网域名", res["message"])
        self.assertEqual(len(self.calls), 1)

        self.calls.clear()
        self.patch_http(
            lambda req, n: (
                401,
                json.dumps({"error_code": "APIGW.0301", "error_msg": "Incorrect IAM authentication information"}),
            )
        )
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("华为云鉴权失败", res["message"])

        self.patch_http(
            lambda req, n: (400, json.dumps({"error_code": "DNS.0201", "error_msg": "Record set already exists"}))
        )
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("DNS.0201", res["message"])
        self.assertIn("already exists", res["message"])

        self.patch_http(lambda req, n: (200, "not json"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法解析", res["message"])

        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接华为云 DNS API", res["message"])


class OrayTests(DDNSTestCase):
    plugin_id = "oray-huashengke"

    def test_good_and_nochg(self):
        self.patch_http(lambda req, n: "good 113.116.50.146\n")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.get_method(), "GET")
        parsed = urlparse(req.full_url)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "ddns.oray.com")
        self.assertEqual(parsed.path, "/ph/update")
        query = parse_qs(parsed.query)
        self.assertEqual(query["hostname"][0], "test.oray.com")
        self.assertEqual(query["myip"][0], NEW_IP)
        self.assertEqual(header(req, "User-Agent"), "Oray")
        expected_auth = "Basic " + base64.b64encode(b"orayuser:oray-secret").decode("ascii")
        self.assertEqual(header(req, "Authorization"), expected_auth)
        self.assertEqual(res["data"]["action"], "update")
        self.assertEqual(res["data"]["result"], "good")
        self.assertIn("更新成功", res["message"])

        self.calls.clear()
        self.patch_http(lambda req, n: "nochg 113.116.50.146\n")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertIn("未变化", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")
        self.assertEqual(res["data"]["result"], "nochg")

    def test_errors(self):
        for body, expected in (
            ("badauth", "鉴权失败"),
            ("nohost", "不存在"),
            ("notfqdn", "格式不正确"),
            ("abuse", "限制"),
            ("!donator", "付费"),
            ("911", "911"),
            ("something-else", "更新失败"),
        ):
            with self.subTest(body=body):
                self.patch_http(lambda req, n, body=body: body)
                res = self.mod.run(self.make_ctx())
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.patch_http(lambda req, n: (401, ""))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("鉴权失败", res["message"])
        self.patch_http(lambda req, n: (500, "server error"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 500", res["message"])
        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接花生壳 DDNS 接口", res["message"])

    def test_validation(self):
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"hostname": "not a host"}, "域名格式不正确"),
            ({"hostname": "localhost"}, "域名格式不正确"),
            ({"username": "bad:name"}, "账号格式不正确"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["oray-huashengke"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])


class FreeDnsTests(DDNSTestCase):
    plugin_id = "freedns"

    def test_v2_update_and_unchanged(self):
        self.patch_http(lambda req, n: "Updated demo.mooo.com from 6.6.6.6 to 113.116.50.146\n")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.get_method(), "GET")
        self.assertEqual(req.full_url, "https://sync.afraid.org/u/AbCdEf123456/?myip=" + NEW_IP)
        self.assertEqual(header(req, "User-Agent"), "IPMorph-FreeDNS/1.0.0")
        self.assertEqual(res["data"]["action"], "updated")
        self.assertIn("更新成功", res["message"])

        for body in ("No IP change detected", "ERROR: Address 113.116.50.146 has not changed"):
            with self.subTest(body=body):
                self.patch_http(lambda req, n, body=body: body)
                res = self.mod.run(self.make_ctx())
                self.assertTrue(res["ok"], res)
                self.assertIn("未变化", res["message"])
                self.assertEqual(res["data"]["action"], "unchanged")

    def test_url_building_modes(self):
        cases = (
            (
                {"update_url": "https://freedns.afraid.org/dynamic/update.php?TOKEN123456", "ip_param": "auto"},
                "https://freedns.afraid.org/dynamic/update.php?TOKEN123456&address=" + NEW_IP,
            ),
            (
                {"update_url": "https://freedns.afraid.org/dynamic/update.php?TOKEN123456", "ip_param": "none"},
                "https://freedns.afraid.org/dynamic/update.php?TOKEN123456",
            ),
            (
                {"update_url": "https://freedns.afraid.org/dynamic/update.php?TOKEN123456", "ip_param": "myip"},
                "https://freedns.afraid.org/dynamic/update.php?TOKEN123456&myip=" + NEW_IP,
            ),
            (
                {"update_url": "https://sync.afraid.org/u/AbCdEf123456/", "ip_param": "none"},
                "https://sync.afraid.org/u/AbCdEf123456/",
            ),
            (
                {"update_url": "https://sync.afraid.org/u/AbCdEf123456/", "ip_param": "address"},
                "https://sync.afraid.org/u/AbCdEf123456/?address=" + NEW_IP,
            ),
            (
                {"update_url": "https://freedns.afraid.org/dynamic/update.php?TOKEN123456&address=1.1.1.1", "ip_param": "auto"},
                "https://freedns.afraid.org/dynamic/update.php?TOKEN123456&address=" + NEW_IP,
            ),
            (
                {"update_url": "http://sync.afraid.org/u/AbCdEf123456/", "ip_param": "auto"},
                "http://sync.afraid.org/u/AbCdEf123456/?myip=" + NEW_IP,
            ),
        )
        for cfg, expected_url in cases:
            with self.subTest(cfg=cfg):
                self.calls.clear()
                self.patch_http(lambda req, n: "Updated demo.mooo.com to " + NEW_IP)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertTrue(res["ok"], res)
                self.assertEqual(self.calls[0].full_url, expected_url)

    def test_errors_and_validation(self):
        self.patch_http(lambda req, n: "ERROR: Invalid update URL")
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("FreeDNS 更新失败", res["message"])
        self.patch_http(lambda req, n: (403, "Forbidden"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("鉴权失败", res["message"])
        self.patch_http(lambda req, n: (500, "oops"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 500", res["message"])
        self.patch_http(lambda req, n: "weird response")
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法识别", res["message"])
        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接 FreeDNS", res["message"])

        self.calls.clear()
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for cfg, expected in (
            ({"update_url": "ftp://sync.afraid.org/u/AbCdEf123456/", "ip_param": "auto"}, "格式不正确"),
            ({"update_url": "https://evil.example.com/u/AbCdEf123456/", "ip_param": "auto"}, "afraid.org 域名"),
            ({"update_url": "https://user:pass@sync.afraid.org/u/AbCdEf123456/", "ip_param": "auto"}, "用户名或密码"),
            ({"update_url": "https://sync.afraid.org/u/abc/", "ip_param": "auto"}, "路径不正确"),
            ({"update_url": "https://sync.afraid.org/other/AbCdEf123456/", "ip_param": "auto"}, "路径不正确"),
            ({"update_url": "https://freedns.afraid.org/dynamic/update.php", "ip_param": "auto"}, "缺少 Token"),
            ({"update_url": "https://freedns.afraid.org/dynamic/update.php?", "ip_param": "auto"}, "缺少 Token"),
            ({"update_url": "https://v6.sync.afraid.org/u/AbCdEf123456/", "ip_param": "auto"}, "IPv6"),
            ({"update_url": "https://sync.afraid.org:9000/u/AbCdEf123456/", "ip_param": "auto"}, "80/443"),
            ({"update_url": "https://sync.afraid.org/u/AbCdEf123456/", "ip_param": "bogus"}, "IP 传参方式"),
        ):
            with self.subTest(cfg=cfg):
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])


class ChangeIpTests(DDNSTestCase):
    plugin_id = "changeip"

    def test_success_and_no_change(self):
        self.patch_http(lambda req, n: "200 Successful Update")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.get_method(), "GET")
        parsed = urlparse(req.full_url)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "nic.changeip.com")
        self.assertEqual(parsed.path, "/nic/update")
        query = parse_qs(parsed.query)
        self.assertEqual(query["hostname"][0], "home.changeip.com")
        self.assertEqual(query["myip"][0], NEW_IP)
        self.assertEqual(header(req, "User-Agent"), "IPMorph-ChangeIP/1.0.0")
        expected_auth = "Basic " + base64.b64encode(b"user@example.com:pass123").decode("ascii")
        self.assertEqual(header(req, "Authorization"), expected_auth)
        self.assertEqual(res["data"]["action"], "updated")
        self.assertIn("更新成功", res["message"])

        self.patch_http(lambda req, n: "200 No Update Needed")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertIn("未变化", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")

        self.patch_http(lambda req, n: "good 113.116.50.146")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["data"]["action"], "updated")

    def test_errors_and_validation(self):
        for body, expected in (
            ("badauth", "鉴权失败"),
            ("422 Invalid Hostname", "主机名"),
            ("402 Premium DNS required", "402"),
            ("abuse", "滥用"),
            ("unknown", "更新失败"),
        ):
            with self.subTest(body=body):
                self.patch_http(lambda req, n, body=body: body)
                res = self.mod.run(self.make_ctx())
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.patch_http(lambda req, n: (401, ""))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("鉴权失败", res["message"])
        self.patch_http(lambda req, n: (500, "Internal Server Error"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("服务端错误", res["message"])
        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接 ChangeIP", res["message"])

        self.calls.clear()
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"hostname": "bad host"}, "主机名格式不正确"),
            ({"username": "bad:user"}, "用户名格式不正确"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["changeip"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])


class DynDnsTests(DDNSTestCase):
    plugin_id = "dyndns"

    def test_good_and_headers(self):
        self.patch_http(lambda req, n: "good 113.116.50.146\n")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.get_method(), "GET")
        parsed = urlparse(req.full_url)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "members.dyndns.org")
        self.assertEqual(parsed.path, "/nic/update")
        query = parse_qs(parsed.query)
        self.assertEqual(query["hostname"][0], "home.dyndns.org")
        self.assertEqual(query["myip"][0], NEW_IP)
        self.assertEqual(header(req, "User-Agent"), "IPMorph-DynDNS/1.0.0 (ops@example.com)")
        expected_auth = "Basic " + base64.b64encode(b"dynuser:client-key-secret").decode("ascii")
        self.assertEqual(header(req, "Authorization"), expected_auth)
        self.assertEqual(res["data"]["action"], "update")
        self.assertEqual(res["data"]["result"], "good")
        self.assertIn("更新成功", res["message"])

    def test_v3_path_and_nochg_without_email(self):
        cfg = dict(VALID_CONFIGS["dyndns"], api_path="/v3/update", contact_email="")
        self.patch_http(lambda req, n: "nochg 113.116.50.146\n")
        res = self.mod.run(self.make_ctx(cfg))
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertTrue(req.full_url.startswith("https://members.dyndns.org/v3/update?"))
        self.assertEqual(header(req, "User-Agent"), "IPMorph-DynDNS/1.0.0")
        self.assertIn("未变化", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")

    def test_errors_and_validation(self):
        for body, expected in (
            ("badauth", "鉴权失败"),
            ("nohost", "不存在"),
            ("notfqdn", "FQDN"),
            ("abuse", "禁用"),
            ("badagent", "User-Agent"),
            ("dnserr", "DNS 错误"),
            ("911", "服务端维护"),
            ("numhost", "数量过多"),
            ("!donator", "付费"),
            ("weird", "更新失败，返回"),
        ):
            with self.subTest(body=body):
                self.patch_http(lambda req, n, body=body: body)
                res = self.mod.run(self.make_ctx())
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.patch_http(lambda req, n: (401, ""))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("鉴权失败", res["message"])
        self.patch_http(lambda req, n: (500, "oops"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("HTTP 500", res["message"])
        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接 DynDNS", res["message"])

        self.calls.clear()
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"api_path": "/evil"}, "更新接口路径不正确"),
            ({"contact_email": "bad email"}, "联系邮箱格式不正确"),
            ({"hostname": "bad host"}, "主机名格式不正确"),
            ({"username": "bad:name"}, "用户名格式不正确"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["dyndns"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])


class NoIpTests(DDNSTestCase):
    plugin_id = "noip"

    def test_good_and_headers(self):
        self.patch_http(lambda req, n: "good 113.116.50.146\n")
        res = self.mod.run(self.make_ctx())
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(req.get_method(), "GET")
        parsed = urlparse(req.full_url)
        self.assertEqual(parsed.scheme, "https")
        self.assertEqual(parsed.netloc, "dynupdate.no-ip.com")
        self.assertEqual(parsed.path, "/nic/update")
        query = parse_qs(parsed.query)
        self.assertEqual(query["hostname"][0], "home.ddns.net")
        self.assertEqual(query["myip"][0], NEW_IP)
        self.assertEqual(header(req, "User-Agent"), "IPMorph IPMorph/1.0.0 ops@example.com")
        expected_auth = "Basic " + base64.b64encode(b"user@example.com:ddns-key-pass").decode("ascii")
        self.assertEqual(header(req, "Authorization"), expected_auth)
        self.assertEqual(res["data"]["action"], "update")
        self.assertEqual(res["data"]["result"], "good")
        self.assertIn("更新成功", res["message"])

    def test_nochg_and_default_contact(self):
        cfg = dict(VALID_CONFIGS["noip"], contact_email="")
        self.patch_http(lambda req, n: "nochg 113.116.50.146\n")
        res = self.mod.run(self.make_ctx(cfg))
        self.assertTrue(res["ok"], res)
        req = self.calls[0]
        self.assertEqual(
            header(req, "User-Agent"),
            "IPMorph IPMorph/1.0.0 https://github.com/samdan0809/IPMorph",
        )
        self.assertIn("未变化", res["message"])
        self.assertEqual(res["data"]["action"], "unchanged")

    def test_errors_and_validation(self):
        for body, expected in (
            ("nohost", "不存在"),
            ("badauth", "鉴权失败"),
            ("badagent", "User-Agent"),
            ("!donator", "付费"),
            ("abuse", "限制"),
            ("911", "911"),
            ("weird", "更新失败，返回"),
        ):
            with self.subTest(body=body):
                self.patch_http(lambda req, n, body=body: body)
                res = self.mod.run(self.make_ctx())
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.patch_http(lambda req, n: (401, ""))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("鉴权失败", res["message"])
        self.patch_http(lambda req, n: (500, "boom"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("服务端错误", res["message"])
        self.patch_http(lambda req, n: URLError("connection refused"))
        res = self.mod.run(self.make_ctx())
        self.assertFalse(res["ok"])
        self.assertIn("无法连接 No-IP", res["message"])

        self.calls.clear()
        self.patch_http(lambda req, n: self.fail("不应发起网络请求"))
        for overrides, expected in (
            ({"hostname": "bad host"}, "主机名格式不正确"),
            ({"contact_email": "bad email"}, "联系邮箱格式不正确"),
            ({"username": "bad:name"}, "用户名格式不正确"),
        ):
            with self.subTest(overrides=overrides):
                cfg = dict(VALID_CONFIGS["noip"])
                cfg.update(overrides)
                res = self.mod.run(self.make_ctx(cfg))
                self.assertFalse(res["ok"])
                self.assertIn(expected, res["message"])
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
