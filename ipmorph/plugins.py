"""插件管理器：安装、校验、配置、运行调度、历史记录。

- 插件源码运行在 runner.py 沙箱子进程中
- 安装成功（商店安装 / ZIP 上传）后立即自动触发一次运行
- 配置中的 secret 字段落盘 0600、API 返回脱敏、日志自动打码
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .logbus import LogBus
from .monitor import now_iso
from .sandbox import (
    SECRET_SENTINEL,
    PluginBusy,
    PluginError,
    PluginNotFound,
    PluginValidationError,
    copy_package_dir,
    default_config,
    extract_zip_package,
    mask_config,
    secret_values,
    validate_config_values,
    validate_package_dir,
    validate_plugin_id,
)
from .store import JsonStore, Paths, is_frozen, read_json

TRIGGER_LABELS = {"monitor": "IP 变化监听", "install": "安装后自动触发", "manual": "手动运行"}
MAX_RUN_HISTORY = 15
MAX_RECORD_OUTPUT = 4000
MAX_STATE_DISPLAY = 4096


class PluginManager:
    def __init__(
        self,
        paths: Paths,
        log: LogBus,
        ip_provider: Callable[[str], dict[str, Any]] | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self.paths = paths
        self.log = log
        self.ip_provider = ip_provider
        self._clock = clock
        self._lock = threading.RLock()
        self._meta_store = JsonStore(paths.plugins_meta_file, {}, mode=0o600)
        self._runs_store = JsonStore(paths.runs_file, {}, mode=0o600)
        self._manifests: dict[str, dict[str, Any]] = {}
        self._run_locks: dict[str, threading.Lock] = {}
        self._install_lock = threading.Lock()
        self._closed = False
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ipmorph-plugin")
        self._cleanup_runtime_files()
        self._load_installed()

    # ------------------------------------------------------------------
    # 启动 / 清理
    # ------------------------------------------------------------------
    def _cleanup_runtime_files(self) -> None:
        try:
            for f in self.paths.run_results_dir.glob("*.json"):
                try:
                    f.unlink()
                except OSError:
                    pass
        except OSError:
            pass
        for base in (self.paths.plugins_dir, self.paths.data_dir):
            try:
                for entry in base.iterdir():
                    if entry.name.startswith(".tmp-") and entry.is_dir() and not entry.is_symlink():
                        shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                pass

    def _load_installed(self) -> None:
        meta_all = self._meta_store.snapshot()
        changed = False
        manifests: dict[str, dict[str, Any]] = {}
        if self.paths.plugins_dir.is_dir():
            for entry in sorted(self.paths.plugins_dir.iterdir()):
                if not entry.is_dir() or entry.is_symlink() or entry.name.startswith("."):
                    continue
                try:
                    manifest, _files = validate_package_dir(entry)
                except PluginValidationError as exc:
                    self.log.error("plugins", f"已安装插件目录 {entry.name} 校验失败，已跳过：{exc}")
                    continue
                pid = manifest["id"]
                if pid != entry.name:
                    self.log.error("plugins", f"插件目录名 {entry.name} 与插件 ID {pid} 不一致，已跳过")
                    continue
                manifests[pid] = manifest
                meta = meta_all.get(pid)
                if not isinstance(meta, dict):
                    meta = {
                        "enabled": True,
                        "installed_at": self._clock(),
                        "source": "manual",
                        "config": default_config(manifest["config_schema"]),
                    }
                    meta_all[pid] = meta
                    changed = True
                else:
                    try:
                        config = validate_config_values(
                            manifest["config_schema"], meta.get("config") or {}, None, require_required=False
                        )
                    except PluginValidationError:
                        config = default_config(manifest["config_schema"])
                    if config != meta.get("config"):
                        meta["config"] = config
                        changed = True
                    if not isinstance(meta.get("enabled"), bool):
                        meta["enabled"] = True
                        changed = True
        for pid in list(meta_all.keys()):
            if pid not in manifests:
                meta_all.pop(pid, None)
                changed = True
        if changed:
            self._meta_store.replace(meta_all)
        with self._lock:
            self._manifests = manifests

    def shutdown(self) -> None:
        self._closed = True
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # 基础访问
    # ------------------------------------------------------------------
    def _plugin_lock(self, pid: str) -> threading.Lock:
        with self._lock:
            lock = self._run_locks.get(pid)
            if lock is None:
                lock = threading.Lock()
                self._run_locks[pid] = lock
            return lock

    def _meta(self, pid: str) -> dict[str, Any]:
        data = self._meta_store.snapshot()
        meta = data.get(pid) if isinstance(data, dict) else None
        return deepcopy(meta) if isinstance(meta, dict) else {}

    def _require_manifest(self, pid: str) -> dict[str, Any]:
        validate_plugin_id(pid)
        with self._lock:
            manifest = self._manifests.get(pid)
        if not manifest:
            raise PluginNotFound(f"插件不存在: {pid}")
        return deepcopy(manifest)

    def _save_meta(self, pid: str, meta: dict[str, Any]) -> None:
        with self._lock:
            def fn(data):
                data[pid] = meta
                return data, None

            self._meta_store.mutate(fn)

    def _effective_config(self, manifest: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
        try:
            return validate_config_values(
                manifest["config_schema"], meta.get("config") or {}, None, require_required=False
            )
        except PluginValidationError:
            return default_config(manifest["config_schema"])

    def _runs_all(self) -> dict[str, list[dict[str, Any]]]:
        data = self._runs_store.snapshot()
        return data if isinstance(data, dict) else {}

    def get_runs(self, pid: str, limit: int = MAX_RUN_HISTORY) -> list[dict[str, Any]]:
        validate_plugin_id(pid)
        runs = self._runs_all().get(pid) or []
        limit = max(1, min(int(limit or MAX_RUN_HISTORY), 50))
        return list(runs[:limit])

    def _append_run(self, pid: str, record: dict[str, Any]) -> None:
        with self._lock:
            def fn(data):
                existing = data.get(pid) if isinstance(data.get(pid), list) else []
                existing.insert(0, record)
                data[pid] = existing[:MAX_RUN_HISTORY]
                return data, None

            self._runs_store.mutate(fn)

    def _plugin_state(self, pid: str) -> dict[str, Any]:
        state = read_json(self.paths.plugin_data_dir(pid) / "state.json", {})
        return state if isinstance(state, dict) else {}

    def _schema_missing(self, manifest: dict[str, Any], config: dict[str, Any]) -> list[str]:
        missing = []
        for field in manifest["config_schema"]:
            if field.get("required"):
                val = config.get(field["key"])
                if val is None or (isinstance(val, str) and not val.strip()):
                    missing.append(field["key"])
        return missing

    # ------------------------------------------------------------------
    # 描述 / 列表
    # ------------------------------------------------------------------
    def describe(self, pid: str) -> dict[str, Any]:
        manifest = self._require_manifest(pid)
        meta = self._meta(pid)
        config = self._effective_config(manifest, meta)
        runs = self.get_runs(pid)
        state = self._plugin_state(pid)
        try:
            state_small = json.loads(json.dumps(state, ensure_ascii=False)[:MAX_STATE_DISPLAY])
        except Exception:
            state_small = {}
        return {
            "id": pid,
            "name": manifest["name"],
            "version": manifest["version"],
            "author": manifest.get("author", ""),
            "description": manifest.get("description", ""),
            "events": manifest["events"],
            "timeout_seconds": manifest["timeout_seconds"],
            "permissions": manifest["permissions"],
            "config_schema": manifest["config_schema"],
            "enabled": bool(meta.get("enabled", True)),
            "installed_at": meta.get("installed_at"),
            "source": meta.get("source", "store"),
            "config": mask_config(manifest["config_schema"], config),
            "configured": not self._schema_missing(manifest, config),
            "last_run": runs[0] if runs else None,
            "run_count": len(runs),
            "state": state_small,
        }

    def list_plugins(self) -> list[dict[str, Any]]:
        with self._lock:
            ids = list(self._manifests.keys())
        items = []
        for pid in ids:
            try:
                items.append(self.describe(pid))
            except PluginError:
                continue
        items.sort(key=lambda p: (p.get("installed_at") or 0, p["name"]))
        return items

    def store_plugins(self) -> list[dict[str, Any]]:
        items: dict[str, dict[str, Any]] = {}
        roots = ((self.paths.store_dir, "builtin"), (self.paths.market_dir, "github"))
        for root, source in roots:
            if not root.is_dir():
                continue
            try:
                entries = sorted(root.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_dir() or entry.is_symlink() or entry.name.startswith("."):
                    continue
                try:
                    manifest, _files = validate_package_dir(entry)
                except PluginValidationError as exc:
                    if source == "builtin":
                        self.log.warning("plugins", f"插件商店目录 {entry.name} 校验失败：{exc}")
                    continue
                pid = manifest["id"]
                if pid in items:
                    continue
                with self._lock:
                    installed = pid in self._manifests
                items[pid] = {
                    "manifest": manifest,
                    "installed": installed,
                    "store_id": entry.name,
                    "source": source,
                }
        return [items[pid] for pid in sorted(items)]

    def _resolve_store_dir(self, store_id: str) -> Path | None:
        for root in (self.paths.store_dir, self.paths.market_dir):
            candidate = root / store_id
            if candidate.is_dir() and not candidate.is_symlink():
                return candidate
        return None

    # ------------------------------------------------------------------
    # 安装 / 卸载
    # ------------------------------------------------------------------
    def _finalize_install(
        self,
        plugin_dir: Path,
        manifest: dict[str, Any],
        source: str,
        config_values: dict[str, Any] | None,
    ) -> None:
        pid = manifest["id"]
        config = validate_config_values(manifest["config_schema"], config_values or {}, None, require_required=False)
        data_dir = self.paths.plugin_data_dir(pid)
        data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(data_dir, 0o700)
        except OSError:
            pass
        meta = {
            "enabled": True,
            "installed_at": self._clock(),
            "source": source,
            "config": config,
        }
        with self._lock:
            self._manifests[pid] = manifest
        self._save_meta(pid, meta)
        self.log.info(
            "plugins",
            f"插件已安装：{manifest['name']} v{manifest['version']} ({pid})，权限："
            f"{self._permission_summary(manifest['permissions'])}",
        )

    @staticmethod
    def _permission_summary(perms: dict[str, Any]) -> str:
        parts = []
        net = perms.get("network") or []
        if net:
            parts.append("网络:" + ",".join(net))
        else:
            parts.append("无网络权限")
        parts.append("独立数据存储" if perms.get("storage") else "只读存储")
        return "；".join(parts)

    def install_from_store(self, store_id: str, config_values: dict[str, Any] | None = None) -> dict[str, Any]:
        validate_plugin_id(store_id)
        src = self._resolve_store_dir(store_id)
        if src is None:
            raise PluginValidationError(f"商店中不存在插件: {store_id}")
        with self._install_lock:
            manifest, _files = validate_package_dir(src)
            pid = manifest["id"]
            with self._lock:
                if pid in self._manifests or self.paths.plugin_dir(pid).exists():
                    raise PluginValidationError("插件已安装，请先卸载后再安装")
            tmp = self.paths.plugins_dir / f".tmp-store-{pid}-{uuid.uuid4().hex[:8]}"
            try:
                copy_package_dir(src, tmp)
                final_dir = self.paths.plugin_dir(pid)
                if final_dir.exists():
                    shutil.rmtree(final_dir)
                os.replace(tmp, final_dir)
                self._finalize_install(final_dir, manifest, "store", config_values)
            finally:
                if tmp.exists():
                    shutil.rmtree(tmp, ignore_errors=True)
        return self._auto_trigger(pid)

    def install_from_zip(
        self, filename: str, data: bytes, config_values: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        with self._install_lock:
            tmp = self.paths.data_dir / f".tmp-upload-{uuid.uuid4().hex[:10]}"
            try:
                extract_zip_package(data, tmp)
                manifest, _files = validate_package_dir(tmp)
                pid = manifest["id"]
                with self._lock:
                    if pid in self._manifests or self.paths.plugin_dir(pid).exists():
                        raise PluginValidationError("插件已安装，请先卸载后再安装")
                final_dir = self.paths.plugin_dir(pid)
                os.replace(tmp, final_dir)
            finally:
                if tmp.exists():
                    shutil.rmtree(tmp, ignore_errors=True)
            self._finalize_install(final_dir, manifest, "upload", config_values)
            self.log.info("plugins", f"已从上传文件安装插件：{filename or 'plugin.zip'}")
        return self._auto_trigger(pid)

    def _auto_trigger(self, pid: str) -> dict[str, Any]:
        self.log.info("plugins", f"安装完成，自动触发插件 {pid} 执行")
        run = self.run_plugin(pid, trigger="install")
        return {"plugin": self.describe(pid), "run": run}

    def uninstall(self, pid: str) -> None:
        manifest = self._require_manifest(pid)
        lock = self._plugin_lock(pid)
        if not lock.acquire(blocking=False):
            raise PluginBusy("插件正在运行中，请稍后再卸载")
        try:
            plugin_dir = self.paths.plugin_dir(pid)
            if plugin_dir.exists():
                shutil.rmtree(plugin_dir)
            data_dir = self.paths.plugin_data_dir(pid)
            if data_dir.exists():
                shutil.rmtree(data_dir)
            with self._lock:
                self._manifests.pop(pid, None)
                self._run_locks.pop(pid, None)

                def fn_meta(data):
                    data.pop(pid, None)
                    return data, None

                def fn_runs(data):
                    data.pop(pid, None)
                    return data, None

                self._meta_store.mutate(fn_meta)
                self._runs_store.mutate(fn_runs)
            self.log.info("plugins", f"插件已卸载：{manifest['name']} ({pid})")
        finally:
            lock.release()

    # ------------------------------------------------------------------
    # 配置 / 启停
    # ------------------------------------------------------------------
    def update_config(self, pid: str, values: dict[str, Any]) -> dict[str, Any]:
        manifest = self._require_manifest(pid)
        with self._lock:
            meta = self._meta(pid)
            existing = self._effective_config(manifest, meta)
            new_config = validate_config_values(
                manifest["config_schema"], values, existing, require_required=False
            )
            meta["config"] = new_config
            self._save_meta(pid, meta)
        self.log.info("plugins", f"插件配置已更新：{manifest['name']} ({pid})")
        return self.describe(pid)

    def set_enabled(self, pid: str, enabled: bool) -> dict[str, Any]:
        manifest = self._require_manifest(pid)
        with self._lock:
            meta = self._meta(pid)
            meta["enabled"] = bool(enabled)
            self._save_meta(pid, meta)
        self.log.info("plugins", f"插件已{'启用' if enabled else '停用'}：{manifest['name']} ({pid})")
        return self.describe(pid)

    # ------------------------------------------------------------------
    # 事件分发 / 运行
    # ------------------------------------------------------------------
    def dispatch_event(self, event: str, context: dict[str, Any]) -> list[str]:
        with self._lock:
            targets = []
            for pid, manifest in self._manifests.items():
                meta = self._meta(pid)
                if not meta.get("enabled", True):
                    continue
                if event in manifest.get("events", []):
                    targets.append(pid)
        for pid in targets:
            ctx = dict(context)
            ctx.setdefault("trigger", "monitor")
            if self._closed:
                break
            try:
                self._executor.submit(self._dispatch_worker, pid, event, ctx)
            except RuntimeError:
                break
        if targets:
            self.log.info(
                "plugins",
                f"事件 {event} 已分发给 {len(targets)} 个插件：{', '.join(targets)}",
            )
        return targets

    def _dispatch_worker(self, pid: str, event: str, context: dict[str, Any]) -> None:
        try:
            meta = self._meta(pid)
            if not meta.get("enabled", True):
                return
            self.run_plugin(pid, trigger=context.get("trigger", "monitor"), event=event, context=context)
        except PluginBusy:
            self.log.info("plugins", f"插件 {pid} 正在运行中，跳过本次事件 {event}")
        except PluginNotFound:
            pass
        except Exception as exc:  # noqa: BLE001
            self.log.error("plugins", f"插件 {pid} 异步执行异常：{type(exc).__name__}: {exc}")

    def _default_context(self, trigger: str, ip_info: dict[str, Any] | None) -> dict[str, Any]:
        info = dict(ip_info or {})
        return {
            "ip": info.get("ip"),
            "old_ip": info.get("old_ip"),
            "changed": bool(info.get("changed")),
            "provider": info.get("provider"),
            "trigger": trigger,
            "source": trigger,
            "timestamp": now_iso(),
        }

    def _get_ip_info(self, trigger: str, ip_info: dict[str, Any] | None) -> dict[str, Any]:
        if ip_info is not None:
            return ip_info
        if self.ip_provider is not None:
            try:
                info = self.ip_provider(trigger)
                return info if isinstance(info, dict) else {}
            except Exception as exc:  # noqa: BLE001
                self.log.error("plugins", f"获取当前公网 IP 失败：{type(exc).__name__}: {exc}")
        return {"ip": None, "old_ip": None, "changed": False, "error": "尚未获取到公网 IP"}

    @staticmethod
    def _redact(text: str, secrets: list[str]) -> str:
        if not text:
            return text
        for secret in secrets:
            if secret and len(secret) >= 4:
                text = text.replace(secret, "******")
        return text

    def _failure_record(
        self,
        pid: str,
        manifest: dict[str, Any],
        trigger: str,
        event: str,
        context: dict[str, Any],
        error: str,
        duration_ms: int = 0,
    ) -> dict[str, Any]:
        record = {
            "id": uuid.uuid4().hex[:12],
            "plugin_id": pid,
            "trigger": trigger,
            "event": event,
            "ip": context.get("ip"),
            "old_ip": context.get("old_ip"),
            "changed": bool(context.get("changed")),
            "ok": False,
            "message": error,
            "error": error,
            "logs": [],
            "output": "",
            "duration_ms": duration_ms,
            "ts": self._clock(),
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._append_run(pid, record)
        label = TRIGGER_LABELS.get(trigger, trigger)
        self.log.error("plugin", f"[{manifest['name']}] 执行失败（{label}）：{error}")
        return record

    def run_plugin(
        self,
        pid: str,
        trigger: str = "manual",
        event: str | None = None,
        context: dict[str, Any] | None = None,
        ip_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        manifest = self._require_manifest(pid)
        meta = self._meta(pid)
        lock = self._plugin_lock(pid)
        if not lock.acquire(blocking=False):
            raise PluginBusy("插件正在运行中，请稍后再试")
        try:
            config = self._effective_config(manifest, meta)
            secrets = secret_values(manifest["config_schema"], config)
            if context is None:
                info = self._get_ip_info(trigger, ip_info)
                context = self._default_context(trigger, info)
                context.setdefault("source", trigger)
            ctx = {
                "ip": context.get("ip"),
                "old_ip": context.get("old_ip"),
                "changed": bool(context.get("changed")),
                "provider": context.get("provider"),
                "trigger": trigger,
                "source": trigger,
                "timestamp": context.get("timestamp") or now_iso(),
            }
            event_name = event or ("ip.changed" if ctx["changed"] else "ip.checked")
            ctx["event"] = event_name
            if not ctx.get("ip"):
                err = context.get("error") or "无法获取当前公网 IP，插件未执行"
                return self._failure_record(pid, manifest, trigger, event_name, ctx, err)

            data_dir = self.paths.plugin_data_dir(pid)
            data_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(data_dir, 0o700)
            except OSError:
                pass
            result_path = self.paths.run_results_dir / f"{pid}-{uuid.uuid4().hex}.json"
            fd = os.open(result_path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            os.close(fd)

            payload = {
                "plugin_dir": str(self.paths.plugin_dir(pid)),
                "data_dir": str(data_dir),
                "entry": manifest["entry"],
                "permissions": manifest["permissions"],
                "config": config,
                "context": ctx,
                "state": self._plugin_state(pid),
                "result_path": str(result_path),
            }
            timeout = float(manifest.get("timeout_seconds", 30)) + 2.0
            started = time.monotonic()
            timed_out = False
            stdout_text = stderr_text = ""
            try:
                stdout_b, stderr_b, timed_out = self._spawn(payload, data_dir, timeout)
                stdout_text = stdout_b.decode("utf-8", errors="replace")
                stderr_text = stderr_b.decode("utf-8", errors="replace")
            except Exception as exc:  # noqa: BLE001
                duration_ms = int((time.monotonic() - started) * 1000)
                try:
                    result_path.unlink()
                except OSError:
                    pass
                return self._failure_record(
                    pid, manifest, trigger, event_name, ctx, f"启动沙箱子进程失败：{exc}", duration_ms
                )

            duration_ms = int((time.monotonic() - started) * 1000)
            result_raw = read_json(result_path, None)
            try:
                result_path.unlink()
            except OSError:
                pass

            if timed_out:
                err = f"插件执行超时（{int(timeout)} 秒），子进程已终止"
                return self._failure_record(pid, manifest, trigger, event_name, ctx, err, duration_ms)

            ok = False
            message = ""
            error = None
            logs: list[str] = []
            output = ""
            data = None
            if isinstance(result_raw, dict):
                ok = bool(result_raw.get("ok"))
                message = str(result_raw.get("message") or "")
                error = result_raw.get("error")
                if isinstance(error, str):
                    error = self._redact(error, secrets)[:MAX_RECORD_OUTPUT]
                raw_logs = result_raw.get("logs")
                if isinstance(raw_logs, list):
                    logs = [self._redact(str(item), secrets)[:2000] for item in raw_logs[:100]]
                output = self._redact(str(result_raw.get("output") or ""), secrets)[-MAX_RECORD_OUTPUT:]
                if isinstance(result_raw.get("data"), dict):
                    data = result_raw["data"]
            else:
                tail = (stderr_text or stdout_text or "").strip()[-800:]
                error = "沙箱子进程未返回有效结果" + (f"：{tail}" if tail else "")
                message = error

            if not ok and not error:
                error = message or "插件执行失败"

            record: dict[str, Any] = {
                "id": uuid.uuid4().hex[:12],
                "plugin_id": pid,
                "trigger": trigger,
                "event": event_name,
                "ip": ctx.get("ip"),
                "old_ip": ctx.get("old_ip"),
                "changed": bool(ctx.get("changed")),
                "ok": ok,
                "message": self._redact(message, secrets)[:MAX_RECORD_OUTPUT],
                "error": error,
                "logs": logs,
                "output": output,
                "data": data,
                "duration_ms": duration_ms,
                "ts": self._clock(),
                "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            self._append_run(pid, record)
            label = TRIGGER_LABELS.get(trigger, trigger)
            if ok:
                self.log.info(
                    "plugin",
                    f"[{manifest['name']}] 执行成功（{label}，IP: {ctx.get('ip')}，耗时 {duration_ms} ms）：{record['message']}",
                )
            else:
                self.log.error(
                    "plugin",
                    f"[{manifest['name']}] 执行失败（{label}，IP: {ctx.get('ip')}，耗时 {duration_ms} ms）：{error}",
                )
            return record
        finally:
            lock.release()

    def _spawn(self, payload: dict[str, Any], cwd: Path, timeout: float) -> tuple[bytes, bytes, bool]:
        env = {
            "PATH": r"C:\Windows\System32;C:\Windows" if os.name == "nt" else "/usr/bin:/bin",
            "HOME": str(cwd),
            "TMPDIR": str(cwd),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            # 强制直连，避免系统代理导致插件借代理绕过域名白名单
            "NO_PROXY": "*",
            "no_proxy": "*",
        }
        if os.name == "nt":
            env["SystemRoot"] = os.environ.get("SystemRoot", r"C:\Windows")
            env["USERPROFILE"] = str(cwd)
            env["TEMP"] = str(cwd)
            env["TMP"] = str(cwd)
            env["ComSpec"] = os.environ.get("ComSpec", r"C:\Windows\System32\cmd.exe")
        if is_frozen():
            # PyInstaller onefile：复用父进程已解压目录，避免每个插件重复解压；
            # 沙箱执行器通过 `--runner` 在同一个 exe 内分流。
            for key in ("_PYI_APPLICATION_HOME_DIR", "_MEIPASS2", "_PYI_ARCHIVE_FILE", "_PYI_PARENT_PROCESS_LEVEL"):
                if key in os.environ:
                    env[key] = os.environ[key]
            cmd = [sys.executable, "--runner"]
        else:
            cmd = [sys.executable, "-I", "-S", str(self.paths.runner_path)]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd),
            env=env,
            start_new_session=True,
        )
        timed_out = False
        try:
            stdout_b, stderr_b = proc.communicate(
                input=json.dumps(payload, ensure_ascii=False).encode("utf-8"), timeout=timeout
            )
        except subprocess.TimeoutExpired:
            timed_out = True
            killed = False
            if hasattr(os, "killpg"):
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                    killed = True
                except OSError:
                    pass
            if not killed:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                stdout_b, stderr_b = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                stdout_b, stderr_b = b"", b""
        return stdout_b or b"", stderr_b or b"", timed_out
