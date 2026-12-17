"""内存环形日志 + 文件日志。"""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any


LEVEL_ORDER = {"debug": 10, "info": 20, "warning": 30, "warning ": 30, "warn": 30, "error": 40}


class LogBus:
    """线程安全的日志总线：保留最近 N 条供 Web 查询，并追加写入文件。"""

    def __init__(self, log_dir: Path, max_entries: int = 1200, max_file_bytes: int = 2 * 1024 * 1024):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.log_dir / "app.log"
        self.max_entries = max_entries
        self.max_file_bytes = max_file_bytes
        self._entries: deque[dict[str, Any]] = deque(maxlen=max_entries)
        self._lock = threading.Lock()
        self._seq = 0

    def log(self, level: str, source: str, message: str) -> dict[str, Any]:
        level = (level or "info").lower()
        ts = time.time()
        with self._lock:
            self._seq += 1
            entry = {
                "id": self._seq,
                "ts": ts,
                "time": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                "level": "warning" if level == "warn" else level,
                "source": source,
                "message": str(message),
            }
            self._entries.append(entry)
            try:
                self._rotate_if_needed()
                with open(self.log_file, "a", encoding="utf-8") as fh:
                    fh.write(f"[{entry['time']}] [{entry['level'].upper()}] [{source}] {entry['message']}\n")
            except OSError:
                pass
            return entry

    def debug(self, source: str, message: str) -> dict[str, Any]:
        return self.log("debug", source, message)

    def info(self, source: str, message: str) -> dict[str, Any]:
        return self.log("info", source, message)

    def warning(self, source: str, message: str) -> dict[str, Any]:
        return self.log("warning", source, message)

    def error(self, source: str, message: str) -> dict[str, Any]:
        return self.log("error", source, message)

    def _rotate_if_needed(self) -> None:
        try:
            if self.log_file.exists() and self.log_file.stat().st_size > self.max_file_bytes:
                backup = self.log_file.with_suffix(".log.1")
                if backup.exists():
                    backup.unlink()
                self.log_file.rename(backup)
        except OSError:
            pass

    def recent(self, limit: int = 200, source: str | None = None, level: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 200), self.max_entries))
        with self._lock:
            items = list(self._entries)
        if source:
            items = [e for e in items if source in e["source"]]
        if level:
            min_level = LEVEL_ORDER.get(level.lower(), 0)
            items = [e for e in items if LEVEL_ORDER.get(e["level"], 0) >= min_level]
        return list(reversed(items[-limit:]))
