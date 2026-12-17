"""应用装配：配置、日志、监听器、插件管理器、Web 服务。"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from .auth import AuthManager
from .config import ConfigManager
from .logbus import LogBus
from .market import DEFAULT_INTERVAL_SECONDS, MarketSync
from .monitor import IPMonitor
from .plugins import PluginManager
from .store import Paths
from .web import create_http_server


class Application:
    def __init__(
        self,
        project_root: str | os.PathLike[str] | None = None,
        data_dir: str | os.PathLike[str] | None = None,
        host: str | None = None,
        port: int | None = None,
        password: str | None = None,
        fetcher_factory=None,
        market_sync: bool | None = None,
        market_fetcher=None,
        market_interval: float = DEFAULT_INTERVAL_SECONDS,
    ):
        root = Path(project_root) if project_root else Path(__file__).resolve().parent.parent
        self.paths = Paths(root, data_dir)
        self.paths.ensure()
        self.config = ConfigManager(self.paths)
        web_cfg = self.config.web_settings()
        self.host = host if host is not None else web_cfg["host"]
        self.port = int(port if port is not None else web_cfg["port"])
        self.public_port = self._parse_public_port()
        self.log = LogBus(self.paths.log_dir)
        env_password = password or os.environ.get("IPMORPH_ADMIN_PASSWORD")
        self.auth = AuthManager(self.paths.admin_password_file, env_password=env_password)
        self.plugins = PluginManager(self.paths, self.log)
        sync_enabled = self._parse_market_sync() if market_sync is None else bool(market_sync)
        self.market_sync = MarketSync(
            self.paths,
            self.log,
            fetcher=market_fetcher,
            enabled=sync_enabled,
            interval=market_interval,
        )
        self.monitor = IPMonitor(
            self.paths,
            self.log,
            self.config,
            event_sink=self.plugins.dispatch_event,
            fetcher_factory=fetcher_factory,
        )
        self.plugins.ip_provider = self.monitor.ensure_ip_info
        self.httpd = None
        self._thread: threading.Thread | None = None
        self._stopped = False

    @staticmethod
    def _parse_market_sync() -> bool:
        raw = (os.environ.get("IPMORPH_MARKET_SYNC") or "").strip().lower()
        return raw not in ("0", "false", "no", "off", "disabled")

    @staticmethod
    def _parse_public_port() -> int | None:
        raw = (os.environ.get("IPMORPH_PUBLIC_PORT") or "").strip()
        if not raw:
            return None
        try:
            port = int(raw)
        except ValueError:
            return None
        return port if 1 <= port <= 65535 else None

    @property
    def bound_port(self) -> int | None:
        if self.httpd is not None:
            try:
                return int(self.httpd.server_address[1])
            except Exception:
                return None
        return None

    @property
    def url(self) -> str:
        port = self.public_port or self.bound_port or self.port
        host = "127.0.0.1" if self.host in ("0.0.0.0", "::") else self.host
        return f"http://{host}:{port}"

    def start_background(self, start_monitor: bool = True) -> "Application":
        if self.httpd is not None:
            return self
        self.httpd = create_http_server(self.host, self.port, self)
        if start_monitor:
            self.monitor.start()
        self._thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="ipmorph-web",
            daemon=True,
        )
        self._thread.start()
        self.market_sync.start()
        self.log.info("web", f"Web 管理界面已启动：{self.url}")
        return self

    def serve_forever(self, start_monitor: bool = True) -> None:
        if self.httpd is None:
            self.httpd = create_http_server(self.host, self.port, self)
        if start_monitor:
            self.monitor.start()
        self.market_sync.start()
        self.log.info("web", f"Web 管理界面已启动：{self.url}")
        try:
            self.httpd.serve_forever(poll_interval=0.3)
        finally:
            self.stop()

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        try:
            self.monitor.stop()
        except Exception:
            pass
        try:
            self.market_sync.stop()
        except Exception:
            pass
        try:
            self.plugins.shutdown()
        except Exception:
            pass
        httpd = self.httpd
        if httpd is not None:
            try:
                if self._thread is None or threading.current_thread() is not self._thread:
                    httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
            self.httpd = None
        if self._thread is not None and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=2)
        self._thread = None
