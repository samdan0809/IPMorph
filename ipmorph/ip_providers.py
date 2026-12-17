"""公网 IP 获取：参考 ddns-go 的多接口轮询设计。

按配置顺序依次请求多个 IP 探测接口，任一接口返回合法公网 IPv4 即采用；
全部失败时抛出 IpFetchError，由监听器保留上一次已知 IP。
"""

from __future__ import annotations

import ipaddress
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

USER_AGENT = "curl/8.5.0"


@dataclass(frozen=True)
class IpProvider:
    id: str
    name: str
    url: str
    parser: Callable[[str], str | None] | None = None


def _extract_ipv4(text: str) -> str | None:
    for candidate in IPV4_RE.findall(text or ""):
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
            continue
        if not addr.is_global:
            # 排除运营商级 NAT 等非公网地址
            continue
        return str(addr)
    return None


def _parse_ip138(text: str) -> str | None:
    # ip138 页面可能包含多个 IP，仅提取主 IP 区域附近的第一个公网地址
    return _extract_ipv4(text)


PROVIDERS: list[IpProvider] = [
    IpProvider("myip.ipip.net", "ipip.net（国内）", "https://myip.ipip.net/", _extract_ipv4),
    IpProvider("ip.3322.net", "3322.net（国内）", "https://ip.3322.net", _extract_ipv4),
    IpProvider("ddns.oray.com", "花生壳 Oray（国内）", "https://ddns.oray.com/checkip", _extract_ipv4),
    IpProvider("4.ipw.cn", "ipw.cn（国内）", "https://4.ipw.cn", _extract_ipv4),
    IpProvider("api-ipv4.ip.sb", "ip.sb", "https://api-ipv4.ip.sb/ip", _extract_ipv4),
    IpProvider("2026.ip138.com", "ip138.com（国内）", "https://2026.ip138.com/", _parse_ip138),
    IpProvider("ifconfig.me", "ifconfig.me", "https://ifconfig.me/ip", _extract_ipv4),
    IpProvider("icanhazip.com", "icanhazip.com", "https://icanhazip.com", _extract_ipv4),
    IpProvider("api.ipify.org", "ipify.org", "https://api.ipify.org", _extract_ipv4),
    IpProvider("ipinfo.io", "ipinfo.io", "https://ipinfo.io/ip", _extract_ipv4),
]

PROVIDER_MAP: dict[str, IpProvider] = {p.id: p for p in PROVIDERS}

DEFAULT_PROVIDER_IDS: list[str] = [
    "myip.ipip.net",
    "ip.3322.net",
    "ddns.oray.com",
    "4.ipw.cn",
    "api-ipv4.ip.sb",
    "2026.ip138.com",
    "ifconfig.me",
    "icanhazip.com",
    "api.ipify.org",
    "ipinfo.io",
]


class IpFetchError(Exception):
    def __init__(self, message: str, attempts: list[dict] | None = None):
        super().__init__(message)
        self.attempts = attempts or []


def public_providers() -> list[dict]:
    return [{"id": p.id, "name": p.name} for p in PROVIDERS]


class IpFetcher:
    """从多个提供方获取公网 IPv4。"""

    def __init__(self, provider_ids: list[str] | None = None, timeout: float = 6.0):
        ids = provider_ids if provider_ids else DEFAULT_PROVIDER_IDS
        self.providers = [PROVIDER_MAP[pid] for pid in ids if pid in PROVIDER_MAP]
        if not self.providers:
            self.providers = [PROVIDER_MAP[pid] for pid in DEFAULT_PROVIDER_IDS]
        self.timeout = float(timeout)

    def fetch_once(self, provider: IpProvider) -> str:
        req = urllib.request.Request(
            provider.url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/plain, */*;q=0.1",
                "Accept-Encoding": "identity",
                "Cache-Control": "no-cache",
            },
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read(65536)
        text = raw.decode("utf-8", errors="replace")
        parser = provider.parser or _extract_ipv4
        ip = parser(text)
        if not ip:
            raise ValueError("响应中未找到合法公网 IPv4")
        return ip

    def fetch(self) -> tuple[str, str, list[dict]]:
        """返回 (ip, provider_id, attempts)；全部失败则抛 IpFetchError。"""
        attempts: list[dict] = []
        started = time.monotonic()
        for provider in self.providers:
            t0 = time.monotonic()
            try:
                ip = self.fetch_once(provider)
                attempts.append({"provider": provider.id, "ok": True, "ms": int((time.monotonic() - t0) * 1000), "ip": ip})
                return ip, provider.id, attempts
            except Exception as exc:  # noqa: BLE001 - 逐个提供方降级
                attempts.append(
                    {
                        "provider": provider.id,
                        "ok": False,
                        "ms": int((time.monotonic() - t0) * 1000),
                        "error": f"{type(exc).__name__}: {exc}"[:200],
                    }
                )
                continue
        elapsed = int((time.monotonic() - started) * 1000)
        raise IpFetchError(f"所有 IP 探测接口均失败（耗时 {elapsed} ms）", attempts)
