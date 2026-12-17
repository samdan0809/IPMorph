"""公网 IP 定时监听器。

- 后台线程按配置间隔轮询多个 IP 探测接口（参考 ddns-go 的轮询 + 变化触发模式）
- 仅在 IP 变化时触发 ip.changed，未变化时触发 ip.checked（插件可自行订阅）
- 状态持久化到 data/state.json，重启后仍能识别 IP 变化
"""

from __future__ import annotations

import threading
import time
from datetime import datetime
from typing import Any, Callable

from .config import ConfigManager
from .ip_providers import IpFetchError, IpFetcher
from .logbus import LogBus
from .store import JsonStore, Paths

DEFAULT_STATE: dict[str, Any] = {
    "current_ip": None,
    "last_checked_at": None,
    "last_changed_at": None,
    "last_ok": None,
    "last_error": None,
    "last_provider": None,
    "check_count": 0,
    "last_duration_ms": None,
}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


class IPMonitor:
    def __init__(
        self,
        paths: Paths,
        log: LogBus,
        config: ConfigManager,
        event_sink: Callable[[str, dict[str, Any]], Any] | None = None,
        fetcher_factory: Callable[[dict[str, Any]], Any] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.paths = paths
        self.log = log
        self.config = config
        self.event_sink = event_sink
        self._fetcher_factory = fetcher_factory or self._default_fetcher
        self._clock = clock
        self._state_store = JsonStore(paths.state_file, dict(DEFAULT_STATE), mode=0o600)
        self._check_lock = threading.Lock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._next_check_at: float | None = None
        self._started_at: float | None = None

    @staticmethod
    def _default_fetcher(cfg: dict[str, Any]) -> IpFetcher:
        return IpFetcher(cfg.get("providers"), cfg.get("timeout_seconds", 6))

    # ---------- 状态 ----------
    def state(self) -> dict[str, Any]:
        data = self._state_store.snapshot()
        for key, value in DEFAULT_STATE.items():
            data.setdefault(key, value)
        return data

    def _set_state(self, **fields: Any) -> dict[str, Any]:
        self._state_store.update(**fields)
        return self.state()

    @property
    def next_check_at(self) -> float | None:
        return self._next_check_at if self.is_running() else None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def status(self) -> dict[str, Any]:
        cfg = self.config.monitor()
        return {
            "running": self.is_running(),
            "enabled": bool(cfg.get("enabled")),
            "interval_seconds": cfg.get("interval_seconds"),
            "timeout_seconds": cfg.get("timeout_seconds"),
            "providers": cfg.get("providers"),
            "next_check_at": self.next_check_at,
            "started_at": self._started_at,
        }

    # ---------- 生命周期 ----------
    def start(self) -> None:
        if self.is_running():
            return
        self._stop.clear()
        self._started_at = self._clock()
        self._thread = threading.Thread(target=self._loop, name="ip-monitor", daemon=True)
        self._thread.start()
        cfg = self.config.monitor()
        self.log.info(
            "monitor",
            f"公网 IP 监听器已启动：间隔 {cfg['interval_seconds']} 秒，"
            f"{'启用' if cfg['enabled'] else '已暂停'}，探测接口 {len(cfg['providers'])} 个",
        )

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        thread = self._thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5)
        self._thread = None
        self._next_check_at = None

    def reload(self) -> None:
        self._wake.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            cfg = self.config.monitor()
            try:
                if cfg.get("enabled"):
                    self.check_now(trigger="monitor", dispatch=True)
                    interval = int(self.config.monitor().get("interval_seconds", 60))
                    self._next_check_at = self._clock() + interval
                    self._wake.wait(timeout=interval)
                else:
                    self._next_check_at = None
                    self._wake.wait()
            except Exception as exc:  # noqa: BLE001 - 监听线程不能退出
                self.log.error("monitor", f"监听循环异常: {type(exc).__name__}: {exc}")
                self._next_check_at = self._clock() + 10
                self._stop.wait(10)
            finally:
                self._wake.clear()
        self._next_check_at = None
        self.log.info("monitor", "公网 IP 监听器已停止")

    # ---------- 检测核心 ----------
    def check_now(self, trigger: str = "monitor", dispatch: bool = True) -> dict[str, Any]:
        """执行一次 IP 检测。同一时刻只允许一个检测在运行。"""
        with self._check_lock:
            cfg = self.config.monitor()
            started = self._clock()
            t0 = time.monotonic()
            state = self.state()
            previous = state.get("current_ip")

            try:
                fetcher = self._fetcher_factory(cfg)
                result = fetcher.fetch()
                if isinstance(result, tuple):
                    ip, provider_id = result[0], result[1]
                else:  # 兼容测试注入的简化 fetcher
                    ip, provider_id = result, "custom"
                attempts: list[dict] = []
            except IpFetchError as exc:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                attempts = exc.attempts
                self._set_state(
                    last_checked_at=started,
                    last_ok=False,
                    last_error=str(exc),
                    check_count=int(state.get("check_count") or 0) + 1,
                    last_duration_ms=elapsed_ms,
                )
                detail = "；".join(
                    f"{a.get('provider')}: {a.get('error', '')[:80]}" for a in attempts[:4]
                )
                self.log.warning(
                    "monitor",
                    f"公网 IP 检查失败（触发: {trigger}）：{exc}" + (f" [{detail}]" if detail else ""),
                )
                return {
                    "ok": False,
                    "ip": previous,
                    "old_ip": previous,
                    "changed": False,
                    "error": str(exc),
                    "attempts": attempts,
                    "duration_ms": elapsed_ms,
                    "event": None,
                }
            except Exception as exc:  # noqa: BLE001
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                message = f"{type(exc).__name__}: {exc}"
                self._set_state(
                    last_checked_at=started,
                    last_ok=False,
                    last_error=message,
                    check_count=int(state.get("check_count") or 0) + 1,
                    last_duration_ms=elapsed_ms,
                )
                self.log.warning("monitor", f"公网 IP 检查异常（触发: {trigger}）：{message}")
                return {
                    "ok": False,
                    "ip": previous,
                    "old_ip": previous,
                    "changed": False,
                    "error": message,
                    "attempts": [],
                    "duration_ms": elapsed_ms,
                    "event": None,
                }

            finished = self._clock()
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            changed = previous != ip
            fields: dict[str, Any] = {
                "current_ip": ip,
                "last_checked_at": finished,
                "last_ok": True,
                "last_error": None,
                "last_provider": provider_id,
                "check_count": int(state.get("check_count") or 0) + 1,
                "last_duration_ms": elapsed_ms,
            }
            if changed:
                fields["last_changed_at"] = finished
            self._set_state(**fields)

            if changed and previous:
                self.log.info("monitor", f"公网 IP 已变化：{previous} -> {ip}（来源: {provider_id}，耗时 {elapsed_ms} ms）")
            elif changed:
                self.log.info("monitor", f"检测到公网 IP：{ip}（来源: {provider_id}，耗时 {elapsed_ms} ms）")
            else:
                self.log.info("monitor", f"公网 IP 未变化：{ip}（来源: {provider_id}，耗时 {elapsed_ms} ms）")

            event = "ip.changed" if changed else "ip.checked"
            context = {
                "trigger": trigger,
                "source": trigger,
                "event": event,
                "changed": changed,
                "ip": ip,
                "old_ip": previous,
                "provider": provider_id,
                "timestamp": now_iso(),
            }
            dispatched = None
            if dispatch and self.event_sink is not None:
                try:
                    dispatched = self.event_sink(event, context)
                except Exception as exc:  # noqa: BLE001
                    self.log.error("monitor", f"分发事件 {event} 失败：{type(exc).__name__}: {exc}")

            return {
                "ok": True,
                "ip": ip,
                "old_ip": previous,
                "changed": changed,
                "provider": provider_id,
                "duration_ms": elapsed_ms,
                "event": event,
                "dispatched": dispatched,
            }

    def ensure_ip_info(self, trigger: str = "manual") -> dict[str, Any]:
        """供插件运行前获取当前 IP 上下文；若尚无已知 IP 则先检测一次（不派发事件）。"""
        state = self.state()
        previous = state.get("current_ip")
        if previous:
            return {"ip": previous, "old_ip": previous, "changed": False, "provider": state.get("last_provider")}
        result = self.check_now(trigger=trigger, dispatch=False)
        if not result.get("ok") or not result.get("ip"):
            return {"ip": None, "old_ip": None, "changed": False, "provider": None, "error": result.get("error")}
        return {"ip": result["ip"], "old_ip": None, "changed": True, "provider": result.get("provider")}
