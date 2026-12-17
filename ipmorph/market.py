"""插件市场自动同步：从官方 GitHub 仓库拉取本地缺少的插件。

- 下载仓库归档 ZIP，只解析 plugin_store/ 下的插件包
- 已存在于项目内置 plugin_store 的插件不会覆盖
- 新插件下载到数据目录 market/ 缓存，与内置插件合并展示，安装时复用同一套校验
- 后台启动时同步一次，之后按间隔重试；失败只记录日志，不影响主程序运行
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import stat
import tempfile
import threading
import time
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any, Callable

from .logbus import LogBus
from .sandbox import MAX_PACKAGE_BYTES, PluginValidationError, validate_package_dir, validate_plugin_id
from .store import Paths

DEFAULT_ARCHIVE_URL = "https://github.com/samdan0809/IPMorph/archive/refs/heads/main.zip"
DEFAULT_INTERVAL_SECONDS = 6 * 3600
REQUEST_TIMEOUT_SECONDS = 15
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024


def _fingerprint(directory: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(directory).as_posix()
        if any(part.startswith(".") or part == "__pycache__" for part in rel.split("/")):
            continue
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


class MarketSync:
    def __init__(
        self,
        paths: Paths,
        log: LogBus,
        fetcher: Callable[[str, float], bytes] | None = None,
        enabled: bool = True,
        interval: float = DEFAULT_INTERVAL_SECONDS,
        archive_url: str = DEFAULT_ARCHIVE_URL,
        timeout: float = REQUEST_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.time,
    ):
        self.paths = paths
        self.log = log
        self._fetch = fetcher or self._default_fetch
        self.enabled = bool(enabled)
        self.interval = float(interval)
        self.archive_url = archive_url
        self.timeout = float(timeout)
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sync_lock = threading.Lock()
        self._status_lock = threading.Lock()
        self._syncing = False
        self._last_sync_at: float | None = None
        self._last_result: dict[str, Any] | None = None
        self._last_error: str | None = None

    @staticmethod
    def _default_fetch(url: str, timeout: float) -> bytes:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "IPMorph-MarketSync",
                "Accept": "application/zip, application/octet-stream, */*",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(MAX_ARCHIVE_BYTES + 1)
        if len(data) > MAX_ARCHIVE_BYTES:
            raise ValueError("插件市场压缩包超过大小限制")
        return data

    # ------------------------------------------------------------------
    # 后台调度 / 状态
    # ------------------------------------------------------------------
    def start(self) -> "MarketSync":
        if not self.enabled:
            return self
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="ipmorph-market", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2)
        self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            self.sync()
            if self._stop.wait(max(1.0, self.interval)):
                break

    def status(self) -> dict[str, Any]:
        with self._status_lock:
            return {
                "enabled": self.enabled,
                "interval_seconds": int(self.interval),
                "syncing": self._syncing,
                "last_sync_at": self._last_sync_at,
                "last_result": dict(self._last_result) if isinstance(self._last_result, dict) else None,
                "last_error": self._last_error,
            }

    def _set_sync_state(
        self,
        syncing: bool,
        *,
        synced_at: float | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        with self._status_lock:
            self._syncing = syncing
            if synced_at is not None:
                self._last_sync_at = synced_at
                self._last_result = result
                self._last_error = error

    # ------------------------------------------------------------------
    # 同步
    # ------------------------------------------------------------------
    def sync(self) -> dict[str, Any]:
        if not self.enabled:
            return {"ok": False, "error": "插件市场自动同步已禁用"}
        with self._sync_lock:
            self._set_sync_state(True)
            try:
                archive = self._fetch(self.archive_url, self.timeout)
                remote_plugins = _extract_remote_plugins(archive)
                builtin_ids = _scan_store_ids(self.paths.store_dir)
                market_dir = self.paths.market_dir
                market_dir.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(market_dir, 0o700)
                except OSError:
                    pass

                added: list[str] = []
                updated: list[str] = []
                skipped: list[str] = []
                rejected: list[str] = []

                for pid in sorted(remote_plugins):
                    bucket = remote_plugins[pid]
                    if bucket.get("error"):
                        rejected.append(pid)
                        self.log.warning("market", f"跳过无效插件 {pid}：{bucket['error']}")
                        continue
                    if pid in builtin_ids:
                        skipped.append(pid)
                        continue
                    files = bucket.get("files") or {}
                    if not files:
                        continue
                    tmp = Path(tempfile.mkdtemp(prefix=".tmp-market-", dir=str(self.paths.data_dir)))
                    try:
                        for rel, raw in files.items():
                            target = tmp / rel
                            target.parent.mkdir(parents=True, exist_ok=True)
                            target.write_bytes(raw)
                            try:
                                os.chmod(target, 0o600)
                            except OSError:
                                pass
                        manifest, _file_list = validate_package_dir(tmp)
                        if manifest["id"] != pid:
                            raise PluginValidationError(f"插件目录 {pid} 与 manifest id {manifest['id']} 不一致")
                        dest = market_dir / pid
                        new_fp = _fingerprint(tmp)
                        if dest.is_dir() and not dest.is_symlink() and _fingerprint(dest) == new_fp:
                            skipped.append(pid)
                            continue
                        if dest.exists() or dest.is_symlink():
                            backup = market_dir / f".old-{pid}-{uuid.uuid4().hex[:8]}"
                            os.replace(dest, backup)
                            try:
                                os.replace(tmp, dest)
                            except BaseException:
                                os.replace(backup, dest)
                                raise
                            shutil.rmtree(backup, ignore_errors=True)
                            updated.append(pid)
                        else:
                            os.replace(tmp, dest)
                            added.append(pid)
                    except (PluginValidationError, OSError, ValueError) as exc:
                        rejected.append(pid)
                        self.log.warning("market", f"跳过无效插件 {pid}：{exc}")
                    finally:
                        if tmp.exists():
                            shutil.rmtree(tmp, ignore_errors=True)

                result = {
                    "added": added,
                    "updated": updated,
                    "skipped_count": len(skipped),
                    "rejected": rejected,
                }
                self._set_sync_state(False, synced_at=self._clock(), result=result, error=None)
                if added or updated:
                    parts = []
                    if added:
                        parts.append("新增 " + str(len(added)) + " 个（" + ", ".join(added) + "）")
                    if updated:
                        parts.append("更新 " + str(len(updated)) + " 个（" + ", ".join(updated) + "）")
                    self.log.info("market", "插件市场已从 GitHub 同步：" + "；".join(parts))
                else:
                    self.log.debug("market", "插件市场已是最新")
                return {"ok": True, **result}
            except Exception as exc:  # noqa: BLE001
                message = str(exc) or exc.__class__.__name__
                self._set_sync_state(False, synced_at=self._clock(), result=None, error=message)
                self.log.warning("market", f"插件市场同步失败（稍后自动重试）：{message[:300]}")
                return {"ok": False, "error": message}


def _scan_store_ids(store_dir: Path) -> set[str]:
    ids: set[str] = set()
    try:
        if not store_dir.is_dir():
            return ids
        entries = list(store_dir.iterdir())
    except OSError:
        return ids
    for entry in entries:
        if not entry.is_dir() or entry.is_symlink() or entry.name.startswith("."):
            continue
        try:
            manifest, _files = validate_package_dir(entry)
        except (PluginValidationError, OSError):
            continue
        ids.add(manifest["id"])
    return ids


def _extract_remote_plugins(archive: bytes) -> dict[str, dict[str, Any]]:
    if not archive or len(archive) > MAX_ARCHIVE_BYTES:
        raise ValueError("插件市场压缩包为空或超过大小限制")
    try:
        zf = zipfile.ZipFile(io.BytesIO(archive))
    except zipfile.BadZipFile as exc:
        raise ValueError("插件市场压缩包不是有效的 ZIP") from exc

    plugins: dict[str, dict[str, Any]] = {}
    total = 0
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            if stat.S_ISLNK(info.external_attr >> 16):
                continue
            name = info.filename.replace("\\", "/")
            parts = [p for p in name.split("/") if p not in ("", ".")]
            if not parts or any(p == ".." for p in parts):
                continue
            try:
                idx = parts.index("plugin_store")
            except ValueError:
                continue
            if idx not in (0, 1):
                continue
            rest = parts[idx + 1 :]
            if len(rest) < 2:
                continue
            pid = rest[0]
            try:
                validate_plugin_id(pid)
            except PluginValidationError:
                continue
            rel_parts = rest[1:]
            if any(p.startswith(".") or p == "__pycache__" for p in rel_parts):
                continue
            bucket = plugins.setdefault(pid, {"files": {}, "error": None})
            if bucket.get("error"):
                continue
            if info.file_size > MAX_PACKAGE_BYTES:
                bucket["error"] = "文件过大"
                continue
            try:
                with zf.open(info) as fh:
                    raw = fh.read(MAX_PACKAGE_BYTES + 1)
            except Exception as exc:  # noqa: BLE001
                bucket["error"] = f"解压失败: {name}"
                continue
            if len(raw) > MAX_PACKAGE_BYTES:
                bucket["error"] = "文件过大"
                continue
            total += len(raw)
            if total > MAX_ARCHIVE_BYTES:
                raise ValueError("插件市场压缩包解压后超过大小限制")
            rel = "/".join(rel_parts)
            bucket["files"][rel] = raw
    return plugins
