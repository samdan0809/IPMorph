#!/usr/bin/env python3
"""IPMorph 启动入口：运行公网 IP 定时监听底层 + 插件管理 Web GUI。"""

from __future__ import annotations

import argparse
import os
import signal
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ipmorph.app import Application

_ROOT_FROM_FILE = Path(__file__).resolve().parent
if str(_ROOT_FROM_FILE) not in sys.path:
    sys.path.insert(0, str(_ROOT_FROM_FILE))

from ipmorph import __version__  # noqa: E402
from ipmorph.store import resource_root  # noqa: E402

PROJECT_ROOT = resource_root()


def print_banner(app: Application) -> None:
    cfg = app.config.monitor()
    auth = app.auth
    print("", flush=True)
    print("  IPMorph v" + __version__ + "  ·  公网 IP 定时监听 + 插件化联动", flush=True)
    print("  " + "=" * 58, flush=True)
    print("  Web 管理界面 : " + app.url, flush=True)
    if auth.password_source.startswith("环境变量") or auth.password_source == "启动参数":
        print("  管理员密码   : 由环境变量 / 启动参数提供", flush=True)
    else:
        print("  管理员密码   : " + auth.password + ("  （首次启动自动生成）" if auth.created else ""), flush=True)
        print("  密码文件     : " + auth.password_source, flush=True)
    print("  数据目录     : " + str(app.paths.data_dir), flush=True)
    print(
        "  IP 监听      : "
        + ("运行中" if cfg.get("enabled") else "已暂停")
        + "，每 "
        + str(cfg.get("interval_seconds"))
        + " 秒检测一次（"
        + str(len(cfg.get("providers") or []))
        + " 个探测接口）",
        flush=True,
    )
    print("  提示         : 插件在独立沙箱子进程中运行；按 Ctrl+C 或发送 SIGTERM 退出", flush=True)
    print("  " + "=" * 58, flush=True)
    print("", flush=True)


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if "--runner" in args_list:
        # 打包后插件沙箱使用同一个 exe 启动内部执行器，不再装配 Web 服务。
        from ipmorph.runner import main as runner_main

        runner_main()
        return 0

    from ipmorph.app import Application  # noqa: E402 - runner 模式无需加载 Web 服务

    env_host = (os.environ.get("IPMORPH_HOST") or "").strip() or None
    env_data = (os.environ.get("IPMORPH_DATA_DIR") or "").strip() or None
    env_port_raw = (os.environ.get("IPMORPH_PORT") or "").strip()
    env_port = None
    if env_port_raw:
        try:
            env_port = int(env_port_raw)
            if not (1 <= env_port <= 65535):
                raise ValueError
        except ValueError:
            print(f"启动失败：环境变量 IPMORPH_PORT 不是有效端口: {env_port_raw}", file=sys.stderr, flush=True)
            return 2

    parser = argparse.ArgumentParser(description="IPMorph：公网 IP 定时监听底层 + 安全插件化 Web GUI")
    parser.add_argument("--host", default=env_host, help="Web 监听地址（优先级：--host > IPMORPH_HOST > 配置文件 > 127.0.0.1）")
    parser.add_argument("--port", type=int, default=env_port, help="Web 监听端口（优先级：--port > IPMORPH_PORT > 配置文件 > 8585）")
    parser.add_argument("--data-dir", default=env_data, help="运行数据目录（优先级：--data-dir > IPMORPH_DATA_DIR > 项目下 data/）")
    parser.add_argument("--password", help="本次启动使用的管理端密码（等价于环境变量 IPMORPH_ADMIN_PASSWORD）")
    parser.add_argument("--version", action="version", version="IPMorph " + __version__)
    args = parser.parse_args(args_list)

    app = Application(
        project_root=PROJECT_ROOT,
        data_dir=args.data_dir,
        host=args.host,
        port=args.port,
        password=args.password,
    )

    if app.host not in ("127.0.0.1", "localhost", "::1"):
        app.log.warning("web", f"Web 服务监听在非本机地址 {app.host}，请确保已做好访问控制（建议仅监听 127.0.0.1）")

    def handle_term(signum, frame):  # noqa: ARG001
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, handle_term)
    except (ValueError, OSError):
        pass

    try:
        # 先绑定端口，捕获地址占用等错误后再打印横幅
        from ipmorph.web import create_http_server

        app.httpd = create_http_server(app.host, app.port, app)
        print_banner(app)
        app.serve_forever(start_monitor=True)
    except KeyboardInterrupt:
        print("\n正在停止 IPMorph ...", flush=True)
        app.stop()
    except OSError as exc:
        print(f"启动失败：{exc}（端口 {app.port} 可能已被占用）", file=sys.stderr, flush=True)
        app.stop()
        return 1
    print("IPMorph 已退出。", flush=True)
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    raise SystemExit(main())
