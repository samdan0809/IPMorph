"""Web 管理端鉴权：本地管理员密码、会话 Cookie、CSRF Token、登录限速。"""

from __future__ import annotations

import hmac
import os
import secrets
import threading
import time
from pathlib import Path

SESSION_TTL = 12 * 3600
MAX_FAILURES = 8
FAILURE_WINDOW = 60.0
LOCK_SECONDS = 60.0


class AuthManager:
    def __init__(
        self,
        password_file: Path,
        env_password: str | None = None,
        session_ttl: int = SESSION_TTL,
        clock=time.time,
    ):
        self.password_file = Path(password_file)
        self.session_ttl = session_ttl
        self._clock = clock
        self._lock = threading.RLock()
        self._sessions: dict[str, dict] = {}
        self._failures: dict[str, list[float]] = {}
        self._env_password = (env_password or "").strip() or None
        self.created = False
        self._password = self._load_or_create()

    @property
    def password(self) -> str:
        return self._password

    @property
    def password_source(self) -> str:
        if self._env_password:
            return "环境变量/启动参数"
        return str(self.password_file)

    def _load_or_create(self) -> str:
        if self._env_password:
            return self._env_password
        try:
            if self.password_file.is_file():
                existing = self.password_file.read_text(encoding="utf-8").strip()
                if existing:
                    return existing
        except OSError:
            pass
        password = secrets.token_urlsafe(9)
        self.password_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.password_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(password + "\n")
        try:
            os.chmod(self.password_file, 0o600)
        except OSError:
            pass
        self.created = True
        return password

    # ------------------------------------------------------------------
    # 登录限速
    # ------------------------------------------------------------------
    def lock_remaining(self, client_key: str) -> float:
        now = self._clock()
        with self._lock:
            attempts = [t for t in self._failures.get(client_key, []) if now - t < FAILURE_WINDOW]
            if attempts:
                self._failures[client_key] = attempts
            else:
                self._failures.pop(client_key, None)
                return 0.0
            if len(attempts) >= MAX_FAILURES:
                remaining = LOCK_SECONDS - (now - attempts[-1])
                return max(0.0, remaining)
            return 0.0

    def record_failure(self, client_key: str) -> None:
        now = self._clock()
        with self._lock:
            attempts = [t for t in self._failures.get(client_key, []) if now - t < FAILURE_WINDOW]
            attempts.append(now)
            self._failures[client_key] = attempts

    def clear_failures(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)

    # ------------------------------------------------------------------
    # 密码与会话
    # ------------------------------------------------------------------
    def verify(self, candidate: str) -> bool:
        if not isinstance(candidate, str):
            return False
        return hmac.compare_digest(candidate.encode("utf-8"), self._password.encode("utf-8"))

    def create_session(self) -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = self._clock()
        with self._lock:
            self._purge_expired(now)
            self._sessions[token] = {"csrf": csrf, "expires": now + self.session_ttl}
        return token, csrf

    def get_session(self, token: str | None) -> dict | None:
        if not token:
            return None
        now = self._clock()
        with self._lock:
            session = self._sessions.get(token)
            if not session:
                return None
            if session["expires"] <= now:
                self._sessions.pop(token, None)
                return None
            session["expires"] = now + self.session_ttl
            return {"csrf": session["csrf"], "expires": session["expires"]}

    def destroy_session(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def _purge_expired(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if v["expires"] <= now]
        for k in expired:
            self._sessions.pop(k, None)
