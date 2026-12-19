"""路径管理与 JSON 持久化工具。"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any


def is_frozen() -> bool:
    """是否运行在 PyInstaller 打包后的可执行文件中。"""
    return bool(getattr(sys, "frozen", False))


def resource_root() -> Path:
    """只读资源根目录：源码模式为项目目录，打包模式为 PyInstaller 解压目录。"""
    if is_frozen():
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent.parent


def data_root() -> Path:
    """可写数据根目录：打包模式默认放在 exe 同级，避免落在临时解压目录。"""
    return Path(sys.executable).resolve().parent if is_frozen() else resource_root()


class Paths:
    """统一管理项目目录与运行数据目录。"""

    def __init__(self, project_root: str | os.PathLike[str], data_dir: str | os.PathLike[str] | None = None):
        self.project_root = Path(project_root).resolve()
        if data_dir:
            self.data_dir = Path(data_dir).resolve()
        elif is_frozen():
            self.data_dir = data_root() / "data"
        else:
            self.data_dir = self.project_root / "data"
        self.web_dir = self.project_root / "web"
        self.store_dir = self.project_root / "plugin_store"
        self.runner_path = Path(__file__).resolve().parent / "runner.py"

    @property
    def market_dir(self) -> Path:
        """从 GitHub 自动同步的插件市场缓存目录。"""
        return self.data_dir / "market"

    # 运行数据
    @property
    def config_file(self) -> Path:
        return self.data_dir / "config.json"

    @property
    def state_file(self) -> Path:
        return self.data_dir / "state.json"

    @property
    def plugins_dir(self) -> Path:
        return self.data_dir / "plugins"

    @property
    def plugin_data_root(self) -> Path:
        return self.data_dir / "plugin_data"

    @property
    def plugins_meta_file(self) -> Path:
        return self.data_dir / "plugins.json"

    @property
    def runs_file(self) -> Path:
        return self.data_dir / "runs.json"

    @property
    def run_results_dir(self) -> Path:
        return self.data_dir / "run_results"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def admin_password_file(self) -> Path:
        return self.data_dir / "admin_password.txt"

    def plugin_dir(self, plugin_id: str) -> Path:
        return self.plugins_dir / plugin_id

    def plugin_data_dir(self, plugin_id: str) -> Path:
        return self.plugin_data_root / plugin_id

    def ensure(self) -> None:
        for path in (
            self.data_dir,
            self.plugins_dir,
            self.plugin_data_root,
            self.run_results_dir,
            self.log_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass


def atomic_write_json(path: Path, data: Any, mode: int = 0o600) -> None:
    """原子写入 JSON 文件，默认仅属主可读写。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        try:
            os.chmod(tmp_name, mode)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_json(path: Path, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, NotADirectoryError):
        return default
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return default


class JsonStore:
    """带锁的 JSON 文件存储。"""

    def __init__(self, path: Path, default: Any, mode: int = 0o600):
        self.path = Path(path)
        self.default = default
        self.mode = mode
        self._lock = threading.RLock()
        self._data = self._load()

    def _load(self) -> Any:
        data = read_json(self.path, None)
        if data is None or not isinstance(data, type(self.default)):
            return json.loads(json.dumps(self.default))
        return data

    def snapshot(self) -> Any:
        with self._lock:
            return json.loads(json.dumps(self._data))

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            if isinstance(self._data, dict):
                return self._data.get(key, default)
            return default

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            if not isinstance(self._data, dict):
                self._data = {}
            self._data[key] = value
            atomic_write_json(self.path, self._data, self.mode)

    def update(self, **fields: Any) -> None:
        with self._lock:
            if not isinstance(self._data, dict):
                self._data = {}
            self._data.update(fields)
            atomic_write_json(self.path, self._data, self.mode)

    def replace(self, data: Any) -> None:
        with self._lock:
            self._data = data
            atomic_write_json(self.path, self._data, self.mode)

    def mutate(self, fn):
        """在锁内修改数据并持久化，fn 接收当前数据副本并返回 (新数据, 返回值)。"""
        with self._lock:
            new_data, result = fn(json.loads(json.dumps(self._data)))
            self._data = new_data
            atomic_write_json(self.path, self._data, self.mode)
            return result
