#!/usr/bin/env python3
"""IPMorph 插件沙箱执行器（由核心以 `python -I -S runner.py` 启动，禁止直接运行插件）。

安全机制：
- 独立子进程 + 最小环境变量 + 独立工作目录（插件数据目录）
- PEP 578 audit hook：拦截子进程/ctypes、限制文件读写范围、目录列举范围、网络域名白名单、禁止访问内网地址
- 限制 builtins，插件源码不能直接 eval/exec/open/__import__ 等
- 结果通过预先打开的结果文件句柄返回，与插件 stdout 隔离；超时由父进程强制终止进程组
"""

from __future__ import annotations

import builtins as _builtins
import ipaddress
import json
import os
import sys
import time

# 在加载任何插件代码之前捕获关键函数引用，防止插件篡改模块属性影响沙箱
_realpath = os.path.realpath
_fspath = os.fspath
_isinstance = isinstance
_str = str
_bytes = bytes
_bytearray = bytearray
_tuple = tuple
_int = int
_bool = bool
_len = len
_any = any
_json_dumps = json.dumps
_os_exit = os._exit
_os_replace = os.replace
_os_unlink = os.unlink
_os_chmod = os.chmod
_pid = os.getpid()
_ip_address = ipaddress.ip_address

_O_WRONLY = os.O_WRONLY
_O_RDWR = os.O_RDWR
_O_CREAT = os.O_CREAT
_O_TRUNC = os.O_TRUNC
_O_APPEND = os.O_APPEND
_SEP = os.sep

RUNTIME_BANNED_IMPORTS = frozenset(
    {
        "ctypes",
        "_ctypes",
        "cffi",
        "_cffi_backend",
        "multiprocessing",
        "_multiprocessing",
        "pty",
    }
)

# 与 sandbox.py 中 BANNED_IMPORTS 保持一致（runner 独立运行，不能 import 项目模块）
STATIC_BANNED_IMPORTS = frozenset(
    {
        "os",
        "sys",
        "subprocess",
        "ctypes",
        "_ctypes",
        "cffi",
        "_cffi_backend",
        "multiprocessing",
        "concurrent",
        "pty",
        "fcntl",
        "termios",
        "resource",
        "signal",
        "importlib",
        "runpy",
        "code",
        "codeop",
        "builtins",
        "gc",
        "inspect",
        "marshal",
        "pickle",
        "shelve",
        "dbm",
        "socket",
        "ssl",
        "asyncio",
        "webbrowser",
        "pathlib",
        "tempfile",
        "shutil",
        "glob",
        "linecache",
        "traceback",
        "threading",
        "_thread",
        "posix",
        "nt",
    }
)

MAX_OUTPUT_CHARS = 16000
MAX_LOGS = 200
MAX_STATE_BYTES = 64 * 1024

# 读取白名单中的系统路径（TLS 证书、时区等只读资源）
SYSTEM_READ_EXACT = frozenset(
    {
        "/etc/hosts",
        "/private/etc/hosts",
        "/etc/resolv.conf",
        "/private/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/private/etc/nsswitch.conf",
        "/etc/services",
        "/private/etc/services",
        "/etc/protocols",
        "/private/etc/protocols",
        "/etc/localtime",
        "/private/etc/localtime",
        "/dev/urandom",
        "/dev/random",
        "/dev/null",
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    }
)
SYSTEM_READ_DIRS = (
    "/etc/ssl",
    "/private/etc/ssl",
    "/opt/homebrew/etc/openssl@3",
    "/usr/local/etc/openssl",
    "/usr/local/etc/openssl@1.1",
    "/usr/share/zoneinfo",
    "/usr/share/ca-certificates",
    "/etc/ca-certificates",
    "/etc/pki",
    "/usr/lib/ssl",
    "/System/Library/OpenSSL",
)

ALLOWED_NET_PORTS = frozenset({80, 443})

SAFE_BUILTIN_NAMES = (
    "abs", "all", "any", "ascii", "bin", "bool", "bytearray", "bytes", "callable", "chr",
    "classmethod", "complex", "dict", "divmod", "enumerate", "filter", "float", "format",
    "frozenset", "hash", "hex", "id", "int", "isinstance", "issubclass", "iter", "len",
    "list", "map", "max", "min", "next", "object", "oct", "ord", "pow", "print", "property",
    "range", "repr", "reversed", "round", "set", "slice", "sorted", "staticmethod", "str",
    "sum", "super", "tuple", "type", "zip",
    "ArithmeticError", "AssertionError", "AttributeError", "BaseException", "BufferError",
    "BytesWarning", "DeprecationWarning", "EOFError", "EnvironmentError", "Exception",
    "FloatingPointError", "FutureWarning", "GeneratorExit", "IOError", "ImportError",
    "ImportWarning", "IndentationError", "IndexError", "KeyError", "KeyboardInterrupt",
    "LookupError", "MemoryError", "NameError", "NotImplementedError", "OSError",
    "OverflowError", "PendingDeprecationWarning", "PermissionError", "ReferenceError",
    "RuntimeError", "RuntimeWarning", "StopIteration", "SyntaxError", "SyntaxWarning",
    "SystemError", "SystemExit", "TabError", "TypeError", "UnboundLocalError",
    "UnicodeDecodeError", "UnicodeEncodeError", "UnicodeError", "UnicodeTranslateError",
    "UnicodeWarning", "UserWarning", "ValueError", "Warning", "ZeroDivisionError",
    "Ellipsis", "NotImplemented", "True", "False", "None", "__build_class__",
)


class SandboxViolation(PermissionError):
    """沙箱权限拦截。"""


def _decode_path(p):
    if _isinstance(p, _bytes):
        return p.decode("utf-8", "surrogateescape")
    if _isinstance(p, _str):
        return p
    if _isinstance(p, _bytearray):
        return _str(p, "utf-8", "surrogateescape")
    return None


def _is_under(path, base):
    try:
        ap = _realpath(path)
    except Exception:
        return False
    return ap == base or ap.startswith(base + _SEP)


def _ip_is_public(host):
    try:
        addr = _ip_address(host)
    except ValueError:
        return False
    try:
        return _bool(
            addr.is_global
            and not addr.is_multicast
            and not addr.is_private
            and not addr.is_loopback
            and not addr.is_link_local
            and not addr.is_reserved
            and not addr.is_unspecified
        )
    except Exception:
        return False


def _is_ip(host):
    try:
        _ip_address(host)
        return True
    except ValueError:
        return False


def make_audit_hook(plugin_dir: str, data_dir: str, permissions: dict):
    plugin_dir = _realpath(plugin_dir)
    data_dir = _realpath(data_dir)
    net_allowed = tuple(
        _str(d).lower().strip(".") for d in (permissions.get("network") or []) if _isinstance(d, _str)
    )
    storage = _bool(permissions.get("storage", False))

    read_roots = [plugin_dir, data_dir]
    for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix):
        if p:
            rp = _realpath(p)
            if rp not in read_roots:
                read_roots.append(rp)
    # PyInstaller 打包后，导入内置模块时归档加载器会按需读取 exe 自身；
    # 只把 exe 文件（而非其所在目录）加入只读白名单。
    if getattr(sys, "frozen", False):
        exe_path = _realpath(sys.executable)
        if exe_path not in read_roots:
            read_roots.append(exe_path)
    read_roots_t = _tuple(read_roots)
    system_dirs = _tuple(_realpath(d) if os.path.exists(d) else d for d in SYSTEM_READ_DIRS)

    resolved = [False]
    checking = [False]

    def can_read(path):
        try:
            ap = _realpath(path)
        except Exception:
            return False
        for root in read_roots_t:
            if ap == root or ap.startswith(root + _SEP):
                return True
        if ap in SYSTEM_READ_EXACT:
            return True
        for d in system_dirs:
            if ap == d or ap.startswith(d + _SEP):
                return True
        return False

    def host_allowed(host):
        if not net_allowed:
            return False
        for suffix in net_allowed:
            if suffix == "*":
                return True
            if host == suffix or host.endswith("." + suffix):
                return True
        return False

    def port_ok_for_resolve(port):
        if port is None:
            return True
        if _isinstance(port, _bytes):
            port = port.decode("ascii", "ignore")
        if _isinstance(port, _str):
            p = port.lower()
            if p in ("http", "https"):
                return True
            if p.isdigit():
                return _int(p) in ALLOWED_NET_PORTS
            return False
        if _isinstance(port, _bool):
            return False
        return _isinstance(port, _int) and port in ALLOWED_NET_PORTS

    def hook(event, args):
        if checking[0]:
            return
        if event == "sys.addaudithook":
            raise SandboxViolation("禁止安装审计钩子")
        if event == "import":
            mod = args[0] if args else ""
            top = (_str(mod) if mod is not None else "").split(".")[0]
            if top in RUNTIME_BANNED_IMPORTS:
                raise SandboxViolation(f"禁止导入模块: {mod}")
            return
        if event in (
            "subprocess.Popen",
            "os.system",
            "os.exec",
            "os.posix_spawn",
            "os.spawn",
            "os.fork",
            "os.forkpty",
            "os.kill",
            "os.killpg",
            "os.startfile",
            "pty.spawn",
            "webbrowser.open",
        ):
            raise SandboxViolation(f"禁止执行外部命令或进程操作: {event}")
        if event.startswith("ctypes."):
            raise SandboxViolation(f"禁止调用 ctypes: {event}")
        if event == "open":
            path = args[0] if args else None
            mode = args[1] if _len(args) > 1 and args[1] else ""
            flags = args[2] if _len(args) > 2 else 0
            if _isinstance(path, _int):
                raise SandboxViolation("禁止通过文件描述符打开文件")
            p = _decode_path(path)
            if p is None:
                try:
                    p = _decode_path(_fspath(path))
                except Exception:
                    p = None
            if p is None:
                raise SandboxViolation("非法文件路径")
            is_write = False
            if _isinstance(mode, _str):
                for ch in "wax+":
                    if ch in mode:
                        is_write = True
                        break
            if _isinstance(flags, _int) and not _isinstance(flags, _bool):
                if flags & (_O_WRONLY | _O_RDWR | _O_CREAT | _O_TRUNC | _O_APPEND):
                    is_write = True
            checking[0] = True
            try:
                if is_write:
                    if not storage:
                        raise SandboxViolation("插件未申请 storage 权限，禁止写入文件")
                    if not _is_under(p, data_dir):
                        raise SandboxViolation(f"禁止写入插件数据目录之外的路径: {p}")
                else:
                    if not can_read(p):
                        raise SandboxViolation(f"禁止读取该路径: {p}")
            finally:
                checking[0] = False
            return
        if event in ("os.listdir", "os.scandir"):
            p = args[0] if args else None
            if _isinstance(p, _int):
                return
            decoded = _decode_path(p)
            if decoded is None:
                raise SandboxViolation("禁止列出该目录")
            checking[0] = True
            try:
                if not can_read(decoded):
                    raise SandboxViolation(f"禁止列出目录: {decoded}")
            finally:
                checking[0] = False
            return
        if event in (
            "os.remove",
            "os.unlink",
            "os.rmdir",
            "os.mkdir",
            "os.chmod",
            "os.chown",
            "os.chflags",
            "os.utime",
            "os.truncate",
            "os.chdir",
        ):
            p = args[0] if args else None
            if not _isinstance(p, (_str, _bytes)):
                raise SandboxViolation(f"禁止通过文件描述符执行目录操作: {event}")
            if event == "os.chdir":
                if not (_is_under(p, data_dir) or _is_under(p, plugin_dir)):
                    raise SandboxViolation("禁止切换工作目录到插件目录之外")
                return
            if not storage:
                raise SandboxViolation("插件未申请 storage 权限，禁止修改文件")
            if not _is_under(p, data_dir):
                raise SandboxViolation(f"禁止修改插件数据目录之外的路径: {p}")
            return
        if event in ("os.rename", "os.replace"):
            if not storage:
                raise SandboxViolation("插件未申请 storage 权限，禁止修改文件")
            for p in args[:2]:
                if not _isinstance(p, (_str, _bytes)):
                    raise SandboxViolation("禁止通过文件描述符重命名文件")
                if not _is_under(p, data_dir):
                    raise SandboxViolation(f"禁止重命名插件数据目录之外的路径: {p}")
            return
        if event in ("os.symlink", "os.link", "os.mkfifo", "os.mknod", "os.chroot"):
            raise SandboxViolation(f"禁止执行系统敏感操作: {event}")
        if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex"):
            host = args[0] if args else None
            if _isinstance(host, _bytes):
                host = host.decode("ascii", "ignore")
            if not _isinstance(host, _str) or not host:
                raise SandboxViolation("禁止的网络解析请求")
            host_norm = host.lower().rstrip(".")
            port = args[1] if event == "socket.getaddrinfo" and _len(args) > 1 else 443
            if _is_ip(host_norm):
                raise SandboxViolation("禁止直接解析 IP 地址，请使用已授权的域名")
            if not host_allowed(host_norm) or not port_ok_for_resolve(port):
                raise SandboxViolation(f"网络权限不足：禁止解析或访问 {host_norm}")
            resolved[0] = True
            return
        if event == "socket.gethostbyaddr":
            raise SandboxViolation("禁止反向 DNS 查询")
        if event in ("socket.connect", "socket.connect_ex"):
            addr = args[1] if _len(args) > 1 else None
            if not _isinstance(addr, _tuple) or _len(addr) < 2:
                raise SandboxViolation("禁止访问本地 Unix Socket 或非法网络地址")
            host = addr[0]
            port = addr[1]
            if _isinstance(host, _bytes):
                host = host.decode("ascii", "ignore")
            if not _isinstance(port, _int) or _isinstance(port, _bool) or port not in ALLOWED_NET_PORTS:
                raise SandboxViolation("网络权限不足：仅允许访问 80/443 端口")
            if not _isinstance(host, _str) or not host:
                raise SandboxViolation("非法连接地址")
            if _is_ip(host):
                if not _ip_is_public(host):
                    raise SandboxViolation(f"禁止访问内网或保留地址: {host}")
                if not resolved[0]:
                    raise SandboxViolation("禁止直接连接 IP 地址")
                if not net_allowed:
                    raise SandboxViolation("插件未申请网络权限")
            else:
                host_norm = host.lower().rstrip(".")
                if not host_allowed(host_norm):
                    raise SandboxViolation(f"网络权限不足：禁止连接 {host_norm}")
                resolved[0] = True
            return
        if event in ("socket.bind", "socket.sendto", "socket.sendmsg", "socket.sethostname"):
            raise SandboxViolation(f"禁止的网络操作: {event}")
        return

    return hook


def make_builtins():
    safe = {}
    for name in SAFE_BUILTIN_NAMES:
        if hasattr(_builtins, name):
            safe[name] = getattr(_builtins, name)
    real_import = _builtins.__import__

    def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):  # noqa: A002
        if level != 0:
            raise ImportError("禁止相对导入")
        top = _str(name).split(".")[0]
        if top in STATIC_BANNED_IMPORTS:
            raise ImportError(f"禁止导入模块: {name}")
        return real_import(name, globals, locals, fromlist, level)

    safe["__import__"] = guarded_import
    return safe


def _load_existing_state(data_dir):
    # 由核心通过 payload 传入即可，此处不需要读文件
    return {}


def _write_state(data_dir, state, log):
    if not _isinstance(state, dict):
        raise RuntimeError("插件返回的 state 必须是 dict")
    try:
        raw = _json_dumps(state, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("插件 state 无法序列化为 JSON") from exc
    if _len(raw.encode("utf-8")) > MAX_STATE_BYTES:
        raise RuntimeError("插件 state 超过 64KB 限制")
    tmp = os.path.join(data_dir, f".state.{_pid}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(raw)
        _os_chmod(tmp, 0o600)
        _os_replace(tmp, os.path.join(data_dir, "state.json"))
    finally:
        try:
            if os.path.exists(tmp):
                _os_unlink(tmp)
        except Exception:
            pass


def main() -> None:
    payload = json.loads(sys.stdin.read())
    plugin_dir = payload["plugin_dir"]
    data_dir = payload["data_dir"]
    entry = payload["entry"]
    permissions = payload.get("permissions") or {}
    context = payload.get("context") or {}
    config = payload.get("config") or {}
    state = payload.get("state") or {}
    result_path = payload["result_path"]

    # 审计钩子安装前打开结果文件
    result_fh = open(result_path, "w", encoding="utf-8")
    real_stdout, real_stderr = sys.stdout, sys.stderr
    output_buffer = io_buffer = None
    try:
        import io as _io

        output_buffer = _io.StringIO()
    except Exception:
        output_buffer = None
    if output_buffer is not None:
        sys.stdout = output_buffer
        sys.stderr = output_buffer

    os.chdir(data_dir)

    result = {
        "ok": False,
        "message": "",
        "error": None,
        "data": None,
        "output": "",
        "duration_ms": 0,
        "logs": [],
    }
    started = time.monotonic()

    try:
        sys.addaudithook(make_audit_hook(plugin_dir, data_dir, permissions))
        entry_path = os.path.join(plugin_dir, entry)
        with open(entry_path, "r", encoding="utf-8") as fh:
            source = fh.read()
        code = compile(source, entry_path, "exec")
        ns = {
            "__name__": "ipmorph_plugin",
            "__file__": entry_path,
            "__package__": None,
            "__builtins__": make_builtins(),
        }
        exec(code, ns)
        run_fn = ns.get("run")
        if not callable(run_fn):
            raise RuntimeError("插件入口缺少 run(ctx) 函数")

        logs = []

        def log(message, level="info"):
            text = _str(message)[:2000]
            if _len(logs) < MAX_LOGS:
                logs.append(text)
                print(f"[{level}] {text}")

        ctx = {
            "event": context.get("event"),
            "trigger": context.get("trigger"),
            "changed": _bool(context.get("changed")),
            "ip": context.get("ip"),
            "old_ip": context.get("old_ip"),
            "provider": context.get("provider"),
            "timestamp": context.get("timestamp"),
            "config": config,
            "state": state if _isinstance(state, dict) else {},
            "log": log,
        }
        ret = run_fn(ctx)
        if ret is None:
            ret = {"ok": True, "message": "执行完成"}
        if not _isinstance(ret, dict):
            raise RuntimeError("插件 run() 返回值必须是 dict")
        ok = _bool(ret.get("ok", True))
        message = ret.get("message")
        message = _str(message) if message is not None else ("执行成功" if ok else "执行失败")
        result["ok"] = ok
        result["message"] = message[:4000]
        if not ok:
            err = ret.get("error") or message or "插件返回失败"
            result["error"] = _str(err)[:4000]
        data = ret.get("data")
        if _isinstance(data, dict):
            try:
                result["data"] = json.loads(_json_dumps(data, ensure_ascii=False))
            except Exception:
                result["data"] = None
        if permissions.get("storage") and "state" in ret and ret.get("state") is not None:
            _write_state(data_dir, ret.get("state"), log)
        result["logs"] = logs
    except BaseException as exc:  # noqa: BLE001 - 需要把一切异常回传给核心
        name = type(exc).__name__
        text = _str(exc)
        result["ok"] = False
        result["message"] = f"{name}: {text}"[:4000]
        result["error"] = f"{name}: {text}"[:4000]
    finally:
        sys.stdout, sys.stderr = real_stdout, real_stderr
        try:
            output = output_buffer.getvalue() if output_buffer is not None else ""
        except Exception:
            output = ""
        result["output"] = output[-MAX_OUTPUT_CHARS:]
        result["duration_ms"] = _int((time.monotonic() - started) * 1000)
        try:
            result_fh.write(_json_dumps(result, ensure_ascii=False))
            result_fh.flush()
            result_fh.close()
        except Exception:
            pass
        _os_exit(0)


if __name__ == "__main__":
    main()
