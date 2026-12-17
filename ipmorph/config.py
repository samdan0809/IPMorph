"""核心配置管理。"""

from __future__ import annotations

import threading
from copy import deepcopy
from typing import Any

from .ip_providers import DEFAULT_PROVIDER_IDS, PROVIDER_MAP
from .store import JsonStore, Paths

DEFAULT_CONFIG: dict[str, Any] = {
    "monitor": {
        "enabled": True,
        "interval_seconds": 60,
        "timeout_seconds": 6,
        "providers": list(DEFAULT_PROVIDER_IDS),
    },
    "web": {
        "host": "127.0.0.1",
        "port": 8585,
    },
}

MIN_INTERVAL = 10
MAX_INTERVAL = 86400


class ConfigError(ValueError):
    pass


class ConfigManager:
    def __init__(self, paths: Paths):
        self.paths = paths
        self._lock = threading.RLock()
        self._store = JsonStore(paths.config_file, deepcopy(DEFAULT_CONFIG), mode=0o600)
        self._config = self._normalize_loaded(self._store.snapshot())
        self._store.replace(self._config)

    def _normalize_loaded(self, raw: dict) -> dict:
        cfg = deepcopy(DEFAULT_CONFIG)
        if isinstance(raw, dict):
            mon = raw.get("monitor")
            if isinstance(mon, dict):
                if isinstance(mon.get("enabled"), bool):
                    cfg["monitor"]["enabled"] = mon["enabled"]
                try:
                    interval = int(mon.get("interval_seconds", cfg["monitor"]["interval_seconds"]))
                    cfg["monitor"]["interval_seconds"] = max(MIN_INTERVAL, min(MAX_INTERVAL, interval))
                except (TypeError, ValueError):
                    pass
                try:
                    timeout = float(mon.get("timeout_seconds", cfg["monitor"]["timeout_seconds"]))
                    cfg["monitor"]["timeout_seconds"] = max(2.0, min(30.0, timeout))
                except (TypeError, ValueError):
                    pass
                providers = mon.get("providers")
                if isinstance(providers, list):
                    valid = [p for p in providers if isinstance(p, str) and p in PROVIDER_MAP]
                    if valid:
                        cfg["monitor"]["providers"] = list(dict.fromkeys(valid))
            web = raw.get("web")
            if isinstance(web, dict):
                if isinstance(web.get("host"), str) and web["host"].strip():
                    cfg["web"]["host"] = web["host"].strip()
                try:
                    port = int(web.get("port", cfg["web"]["port"]))
                    if 1 <= port <= 65535:
                        cfg["web"]["port"] = port
                except (TypeError, ValueError):
                    pass
        return cfg

    def snapshot(self) -> dict:
        with self._lock:
            return deepcopy(self._config)

    def monitor(self) -> dict:
        return self.snapshot()["monitor"]

    def web_settings(self) -> dict:
        return self.snapshot()["web"]

    def update_monitor(self, values: dict[str, Any]) -> dict:
        with self._lock:
            mon = deepcopy(self._config["monitor"])
            if "enabled" in values:
                if not isinstance(values["enabled"], bool):
                    raise ConfigError("enabled 必须是布尔值")
                mon["enabled"] = values["enabled"]
            if "interval_seconds" in values:
                try:
                    interval = int(values["interval_seconds"])
                except (TypeError, ValueError) as exc:
                    raise ConfigError("检测间隔必须是整数秒") from exc
                if interval < MIN_INTERVAL or interval > MAX_INTERVAL:
                    raise ConfigError(f"检测间隔需在 {MIN_INTERVAL} ~ {MAX_INTERVAL} 秒之间")
                mon["interval_seconds"] = interval
            if "timeout_seconds" in values:
                try:
                    timeout = float(values["timeout_seconds"])
                except (TypeError, ValueError) as exc:
                    raise ConfigError("接口超时必须是数字") from exc
                if timeout < 2 or timeout > 30:
                    raise ConfigError("接口超时需在 2 ~ 30 秒之间")
                mon["timeout_seconds"] = timeout
            if "providers" in values:
                providers = values["providers"]
                if not isinstance(providers, list) or not providers:
                    raise ConfigError("至少保留一个 IP 探测接口")
                cleaned = []
                for pid in providers:
                    if not isinstance(pid, str) or pid not in PROVIDER_MAP:
                        raise ConfigError(f"未知的 IP 探测接口: {pid}")
                    if pid not in cleaned:
                        cleaned.append(pid)
                if not cleaned:
                    raise ConfigError("至少保留一个 IP 探测接口")
                mon["providers"] = cleaned
            self._config["monitor"] = mon
            self._store.replace(self._config)
            return deepcopy(mon)
