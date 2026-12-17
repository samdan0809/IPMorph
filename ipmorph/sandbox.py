"""插件包校验、静态安全审计与配置校验。

插件安全模型分三层：
1. 安装期校验：manifest 白名单字段校验、ZIP 防穿越/防符号链接/大小限制、AST 静态审计。
2. 运行期隔离：每个插件在独立子进程（python -I -S）中运行，stdout/stderr 捕获，
   通过 audit hook 限制文件访问、网络域名白名单、禁止子进程/ctypes/内网访问。
3. 权限最小化：网络与存储权限必须在 manifest 中显式声明；密钥配置脱敏返回、不写入日志。
"""

from __future__ import annotations

import ast
import io
import os
import re
import shutil
import stat
import zipfile
from pathlib import Path
from typing import Any

SECRET_SENTINEL = "__IPMORPH_KEEP__"

ALLOWED_EVENTS = {"ip.changed", "ip.checked"}
ALLOWED_FIELD_TYPES = {"string", "secret", "number", "select", "bool"}
ALLOWED_PACKAGE_EXTS = {".py", ".json", ".md", ".txt"}
ALLOWED_PERMISSION_KEYS = {"network", "storage"}

MAX_PACKAGE_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 40
MAX_ZIP_BYTES = 3 * 1024 * 1024
MAX_SCAN_SOURCE_BYTES = 256 * 1024

PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,19}$")
FIELD_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

# 插件源码不得直接导入的高危模块
BANNED_IMPORTS = {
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

# 插件源码不得直接调用的危险内置函数
BANNED_NAMES = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "input",
    "breakpoint",
    "globals",
    "locals",
    "vars",
    "getattr",
    "setattr",
    "delattr",
    "__builtins__",
    "__loader__",
    "__spec__",
    "__loader__",
}

# 禁止访问的反射属性
BANNED_ATTRS = {
    "f_globals",
    "f_builtins",
    "f_locals",
    "f_back",
    "f_code",
    "gi_frame",
    "cr_frame",
    "ag_frame",
    "tb_frame",
    "func_globals",
    "func_code",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__code__",
    "__reduce__",
    "__reduce_ex__",
    "__getattribute__",
    "__dict__",
    "__mro__",
    "__bases__",
    "__class__",
    "__base__",
}


class PluginError(Exception):
    """插件相关错误的基类。"""


class PluginValidationError(PluginError):
    """插件包/配置校验失败。"""


class PluginNotFound(PluginError):
    """插件不存在。"""


class PluginBusy(PluginError):
    """插件正在运行。"""


# ---------------------------------------------------------------------------
# Manifest 校验
# ---------------------------------------------------------------------------
def validate_plugin_id(plugin_id: str) -> str:
    if not isinstance(plugin_id, str) or not PLUGIN_ID_RE.match(plugin_id):
        raise PluginValidationError("插件 ID 只能包含小写字母、数字、- 和 _，长度 2~48")
    return plugin_id


def _validate_schema(schema: Any) -> list[dict[str, Any]]:
    if schema is None:
        return []
    if not isinstance(schema, list):
        raise PluginValidationError("config_schema 必须是数组")
    if len(schema) > 30:
        raise PluginValidationError("config_schema 配置项过多（最多 30 项）")
    result: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, raw in enumerate(schema):
        if not isinstance(raw, dict):
            raise PluginValidationError(f"config_schema[{idx}] 必须是对象")
        key = raw.get("key")
        if not isinstance(key, str) or not FIELD_KEY_RE.match(key):
            raise PluginValidationError(f"config_schema[{idx}].key 非法")
        if key in seen:
            raise PluginValidationError(f"配置项 key 重复: {key}")
        seen.add(key)
        typ = raw.get("type", "string")
        if typ not in ALLOWED_FIELD_TYPES:
            raise PluginValidationError(f"配置项 {key} 的类型不支持: {typ}")
        label = raw.get("label") or key
        if not isinstance(label, str) or len(label) > 60:
            raise PluginValidationError(f"配置项 {key} 的 label 非法")
        field: dict[str, Any] = {
            "key": key,
            "label": label[:60],
            "type": typ,
            "required": bool(raw.get("required", False)),
        }
        if isinstance(raw.get("placeholder"), str):
            field["placeholder"] = raw["placeholder"][:120]
        if isinstance(raw.get("help"), str):
            field["help"] = raw["help"][:300]
        if raw.get("default") is not None:
            default = raw["default"]
            if typ in ("string", "secret"):
                if not isinstance(default, (str, int, float)) or len(str(default)) > 4096:
                    raise PluginValidationError(f"配置项 {key} 的默认值非法")
                field["default"] = str(default)
            elif typ == "number":
                if isinstance(default, bool) or not isinstance(default, (int, float)):
                    raise PluginValidationError(f"配置项 {key} 的默认值必须是数字")
                field["default"] = default
            elif typ == "select":
                if not isinstance(default, str):
                    raise PluginValidationError(f"配置项 {key} 的默认值非法")
                field["default"] = default
            elif typ == "bool":
                if not isinstance(default, bool):
                    raise PluginValidationError(f"配置项 {key} 的默认值必须是布尔值")
                field["default"] = default
        if typ == "select":
            options = raw.get("options")
            if not isinstance(options, list) or not options or not all(isinstance(o, str) and 0 < len(o) <= 40 for o in options):
                raise PluginValidationError(f"配置项 {key} 的 options 非法")
            if len(options) > 30:
                raise PluginValidationError(f"配置项 {key} 的 options 过多")
            field["options"] = list(options)
            if "default" in field and field["default"] not in field["options"]:
                raise PluginValidationError(f"配置项 {key} 的默认值不在 options 中")
        if typ == "number":
            for bound in ("min", "max"):
                if bound in raw:
                    if isinstance(raw[bound], bool) or not isinstance(raw[bound], (int, float)):
                        raise PluginValidationError(f"配置项 {key} 的 {bound} 必须是数字")
                    field[bound] = raw[bound]
        result.append(field)
    return result


def _validate_permissions(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {"network": [], "storage": False}
    if not isinstance(raw, dict):
        raise PluginValidationError("permissions 必须是对象")
    unknown = set(raw.keys()) - ALLOWED_PERMISSION_KEYS
    if unknown:
        raise PluginValidationError(f"permissions 包含不支持的权限: {', '.join(sorted(unknown))}")
    network = raw.get("network", [])
    if network is None:
        network = []
    if not isinstance(network, list) or len(network) > 10:
        raise PluginValidationError("permissions.network 必须是最多 10 个域名的数组")
    domains: list[str] = []
    for item in network:
        if not isinstance(item, str):
            raise PluginValidationError("permissions.network 域名必须是字符串")
        domain = item.strip().lower().rstrip(".")
        if domain != "*" and (not domain or len(domain) > 100 or not DOMAIN_RE.match(domain)):
            raise PluginValidationError(f"permissions.network 域名非法: {item}")
        if domain not in domains:
            domains.append(domain)
    storage = raw.get("storage", False)
    if not isinstance(storage, bool):
        raise PluginValidationError("permissions.storage 必须是布尔值")
    return {"network": domains, "storage": storage}


def validate_manifest(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise PluginValidationError("plugin.json 必须是 JSON 对象")
    plugin_id = validate_plugin_id(manifest.get("id"))
    name = manifest.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 60:
        raise PluginValidationError("插件 name 非法")
    version = manifest.get("version")
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise PluginValidationError("插件 version 非法（仅允许字母数字 . _ -，最长 20）")
    entry = manifest.get("entry", "plugin.py")
    if (
        not isinstance(entry, str)
        or len(entry) > 120
        or not entry.endswith(".py")
        or entry.startswith("/")
        or "\\" in entry
        or ".." in entry.split("/")
    ):
        raise PluginValidationError("插件 entry 非法")
    api_version = manifest.get("api_version", 1)
    if api_version != 1:
        raise PluginValidationError(f"不支持的插件 API 版本: {api_version}")
    events_raw = manifest.get("events", [])
    if not isinstance(events_raw, list):
        raise PluginValidationError("events 必须是数组")
    events: list[str] = []
    for ev in events_raw:
        if ev not in ALLOWED_EVENTS:
            raise PluginValidationError(f"不支持的事件: {ev}")
        if ev not in events:
            events.append(ev)
    timeout_raw = manifest.get("timeout_seconds", 30)
    if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
        raise PluginValidationError("timeout_seconds 必须是数字")
    timeout = int(timeout_raw)
    if timeout < 1 or timeout > 120:
        raise PluginValidationError("timeout_seconds 需在 1 ~ 120 秒之间")
    description = manifest.get("description", "")
    if not isinstance(description, str):
        raise PluginValidationError("description 必须是字符串")
    author = manifest.get("author", "")
    if not isinstance(author, str):
        author = ""
    return {
        "id": plugin_id,
        "name": name.strip(),
        "version": version,
        "author": author[:60],
        "description": description[:500],
        "entry": entry,
        "api_version": 1,
        "events": events,
        "timeout_seconds": timeout,
        "permissions": _validate_permissions(manifest.get("permissions")),
        "config_schema": _validate_schema(manifest.get("config_schema")),
    }


# ---------------------------------------------------------------------------
# AST 静态安全审计
# ---------------------------------------------------------------------------
def scan_source(source: str, filename: str = "plugin.py") -> None:
    """静态审计插件源码，违规直接抛 PluginValidationError。"""
    if len(source.encode("utf-8", errors="replace")) > MAX_SCAN_SOURCE_BYTES:
        raise PluginValidationError(f"{filename}: 源码过大")
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        raise PluginValidationError(f"{filename}: 语法错误（第 {exc.lineno} 行）: {exc.msg}") from exc

    def fail(node: ast.AST, reason: str) -> None:
        line = getattr(node, "lineno", "?")
        raise PluginValidationError(f"{filename}:{line} 安全审计未通过：{reason}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in BANNED_IMPORTS:
                    fail(node, f"禁止导入模块 {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                fail(node, "禁止使用相对导入")
            module = node.module or ""
            top = module.split(".")[0]
            if top in BANNED_IMPORTS:
                fail(node, f"禁止从模块 {module} 导入")
        elif isinstance(node, ast.Name):
            if node.id in BANNED_NAMES or (node.id.startswith("__") and node.id.endswith("__") and node.id != "__name__"):
                fail(node, f"禁止使用名称 {node.id}")
        elif isinstance(node, ast.Attribute):
            attr = node.attr
            if attr == "__name__":
                continue
            if attr.startswith("_") or attr in BANNED_ATTRS:
                fail(node, f"禁止访问属性 {attr}")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in BANNED_NAMES:
                fail(node, f"禁止调用 {func.id}()")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            fail(node, "禁止使用 global/nonlocal")


def scan_package_sources(pkg_dir: Path, files: list[str]) -> None:
    for rel in files:
        if rel.endswith(".py"):
            path = pkg_dir / rel
            try:
                source = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise PluginValidationError(f"{rel}: 无法读取源码（需 UTF-8 编码）") from exc
            scan_source(source, rel)


# ---------------------------------------------------------------------------
# 包目录 / ZIP 校验
# ---------------------------------------------------------------------------
def _list_package_files(pkg_dir: Path) -> list[str]:
    pkg_dir = pkg_dir.resolve()
    files: list[str] = []
    total_bytes = 0
    for root, dirs, names in os.walk(pkg_dir, followlinks=False):
        root_path = Path(root)
        for d in dirs:
            dpath = root_path / d
            if dpath.is_symlink():
                raise PluginValidationError(f"插件包不允许包含符号链接目录: {d}")
        for name in names:
            fpath = root_path / name
            if fpath.is_symlink():
                raise PluginValidationError(f"插件包不允许包含符号链接: {name}")
            if name.startswith("."):
                continue
            rel = fpath.relative_to(pkg_dir).as_posix()
            if "__pycache__" in rel.split("/"):
                continue
            ext = fpath.suffix.lower()
            if ext not in ALLOWED_PACKAGE_EXTS:
                raise PluginValidationError(f"插件包包含不允许的文件类型: {rel}")
            size = fpath.stat().st_size
            if size > MAX_FILE_BYTES:
                raise PluginValidationError(f"文件过大: {rel}")
            total_bytes += size
            if total_bytes > MAX_PACKAGE_BYTES:
                raise PluginValidationError("插件包总大小超出限制（2MB）")
            files.append(rel)
            if len(files) > MAX_FILES:
                raise PluginValidationError("插件包文件数量超出限制（40 个）")
    if not files:
        raise PluginValidationError("插件包为空")
    return sorted(files)


def validate_package_dir(pkg_dir: Path) -> tuple[dict[str, Any], list[str]]:
    pkg_dir = Path(pkg_dir).resolve()
    manifest_path = pkg_dir / "plugin.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise PluginValidationError("插件包根目录缺少 plugin.json")
    if manifest_path.stat().st_size > MAX_FILE_BYTES:
        raise PluginValidationError("plugin.json 过大")
    try:
        import json

        manifest_raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise PluginValidationError("plugin.json 不是合法的 UTF-8 JSON") from exc
    manifest = validate_manifest(manifest_raw)
    files = _list_package_files(pkg_dir)
    if "plugin.json" not in files:
        raise PluginValidationError("插件包根目录缺少 plugin.json")
    entry_rel = manifest["entry"]
    entry_path = (pkg_dir / entry_rel).resolve()
    try:
        entry_path.relative_to(pkg_dir)
    except ValueError as exc:
        raise PluginValidationError("entry 路径越界") from exc
    if not entry_path.is_file():
        raise PluginValidationError(f"插件入口文件不存在: {entry_rel}")
    scan_package_sources(pkg_dir, files)
    return manifest, files


def copy_package_dir(src_dir: Path, dest_dir: Path) -> None:
    """校验并复制目录型插件包（用于从内置商店安装）。"""
    src_dir = Path(src_dir).resolve()
    manifest, files = validate_package_dir(src_dir)
    dest_dir = Path(dest_dir)
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    for rel in files:
        src = src_dir / rel
        target = dest_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        os.chmod(target, 0o600)
    return manifest


def extract_zip_package(data: bytes, dest_dir: Path) -> None:
    """安全解压插件 ZIP 到 dest_dir（防 Zip Slip / 符号链接 / Zip Bomb）。"""
    if not data or len(data) > MAX_ZIP_BYTES:
        raise PluginValidationError("ZIP 文件为空或超过 3MB 限制")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise PluginValidationError("上传的文件不是有效的 ZIP 包") from exc

    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES * 2:
            raise PluginValidationError("ZIP 内条目过多")
        file_names: list[str] = []
        for info in infos:
            if info.is_dir():
                continue
            raw_name = info.filename
            if "\\" in raw_name:
                raise PluginValidationError("ZIP 内文件名非法")
            if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
                raise PluginValidationError("ZIP 包含绝对路径")
            parts = [p for p in raw_name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts:
                raise PluginValidationError("ZIP 包含越界路径（Zip Slip）")
            if parts[0] == "__MACOSX" or parts[-1].startswith("."):
                continue
            file_names.append("/".join(parts))

        if "plugin.json" not in file_names:
            roots = {n.split("/", 1)[0] for n in file_names if "/" in n}
            if len(roots) == 1:
                root = next(iter(roots)) + "/"
                if all(n.startswith(root) for n in file_names) and f"{root}plugin.json" in file_names:
                    pass
                else:
                    raise PluginValidationError("ZIP 根目录缺少 plugin.json")
            else:
                raise PluginValidationError("ZIP 根目录缺少 plugin.json")
        else:
            root = ""

        total = 0
        written = 0
        count = 0
        for info in infos:
            if info.is_dir():
                continue
            raw_name = info.filename
            if "\\" in raw_name or raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
                continue
            parts = [p for p in raw_name.split("/") if p not in ("", ".")]
            if not parts or ".." in parts:
                continue
            if parts[0] == "__MACOSX" or parts[-1].startswith("."):
                continue
            name = "/".join(parts)
            if root:
                if not name.startswith(root):
                    raise PluginValidationError("ZIP 包含根目录之外的条目")
                name = name[len(root):]
            if not name:
                continue
            # 符号链接 / 加密条目检查
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise PluginValidationError("ZIP 不允许包含符号链接")
            if info.flag_bits & 0x1:
                raise PluginValidationError("ZIP 不允许包含加密条目")
            ext = Path(name).suffix.lower()
            if ext not in ALLOWED_PACKAGE_EXTS:
                raise PluginValidationError(f"ZIP 包含不允许的文件类型: {name}")
            if info.file_size > MAX_FILE_BYTES:
                raise PluginValidationError(f"ZIP 内文件过大: {name}")
            count += 1
            if count > MAX_FILES:
                raise PluginValidationError("ZIP 内文件数量超过限制")
            total += info.file_size
            if total > MAX_PACKAGE_BYTES:
                raise PluginValidationError("解压后总大小超过限制（2MB）")
            target = dest_dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with zf.open(info) as src, open(target, "wb") as out:
                    while True:
                        chunk = src.read(64 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > MAX_PACKAGE_BYTES:
                            raise PluginValidationError("解压后总大小超过限制（2MB）")
                        out.write(chunk)
            except PluginValidationError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise PluginValidationError(f"解压失败: {name}") from exc
            os.chmod(target, 0o600)


# ---------------------------------------------------------------------------
# 插件配置校验与脱敏
# ---------------------------------------------------------------------------
def default_config(schema: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for field in schema:
        if "default" in field:
            result[field["key"]] = field["default"]
        elif field["type"] == "select":
            result[field["key"]] = field["options"][0]
        elif field["type"] == "bool":
            result[field["key"]] = False
        else:
            result[field["key"]] = ""
    return result


def validate_config_values(
    schema: list[dict[str, Any]],
    values: Any,
    existing: dict[str, Any] | None = None,
    require_required: bool = False,
) -> dict[str, Any]:
    if values is None:
        values = {}
    if not isinstance(values, dict):
        raise PluginValidationError("配置必须是 JSON 对象")
    existing = existing or {}
    known = {f["key"]: f for f in schema}
    merged: dict[str, Any] = {k: existing[k] for k in known if k in existing}
    for key in values:
        if key not in known:
            raise PluginValidationError(f"未知配置项: {key}")
    for field in schema:
        key = field["key"]
        typ = field["type"]
        if key not in values:
            if key not in merged and "default" in field:
                merged[key] = field["default"]
            continue
        val = values[key]
        if typ in ("string", "secret"):
            if val is None:
                val = ""
            if not isinstance(val, str):
                raise PluginValidationError(f"配置项 {key} 必须是字符串")
            if len(val) > 4096:
                raise PluginValidationError(f"配置项 {key} 过长")
            if typ == "string":
                val = val.strip()
            elif val == SECRET_SENTINEL:
                continue
            merged[key] = val
        elif typ == "number":
            if isinstance(val, bool) or val is None or val == "":
                raise PluginValidationError(f"配置项 {key} 必须是数字")
            try:
                num: int | float = int(val) if not isinstance(val, float) and "." not in str(val) else float(val)
            except (TypeError, ValueError) as exc:
                raise PluginValidationError(f"配置项 {key} 必须是数字") from exc
            if "min" in field and num < field["min"]:
                raise PluginValidationError(f"配置项 {key} 不能小于 {field['min']}")
            if "max" in field and num > field["max"]:
                raise PluginValidationError(f"配置项 {key} 不能大于 {field['max']}")
            merged[key] = num
        elif typ == "select":
            if not isinstance(val, str) or val not in field["options"]:
                raise PluginValidationError(f"配置项 {key} 不在可选范围内")
            merged[key] = val
        elif typ == "bool":
            if not isinstance(val, bool):
                raise PluginValidationError(f"配置项 {key} 必须是布尔值")
            merged[key] = val

    for field in schema:
        key = field["key"]
        if key not in merged:
            continue
        if field["type"] == "number" and isinstance(merged[key], (int, float)) and not isinstance(merged[key], bool):
            if "min" in field and merged[key] < field["min"]:
                raise PluginValidationError(f"配置项 {key} 不能小于 {field['min']}")
            if "max" in field and merged[key] > field["max"]:
                raise PluginValidationError(f"配置项 {key} 不能大于 {field['max']}")
        if field["type"] == "select" and merged[key] not in field["options"]:
            raise PluginValidationError(f"配置项 {key} 不在可选范围内")

    if require_required:
        missing = []
        for field in schema:
            if not field.get("required"):
                continue
            val = merged.get(field["key"])
            if val is None or (isinstance(val, str) and not val.strip()):
                missing.append(field["label"])
        if missing:
            raise PluginValidationError("缺少必填配置: " + "、".join(missing))

    # 仅保留 schema 中定义的字段，并补齐默认值
    result = default_config(schema)
    for key in known:
        if key in merged:
            result[key] = merged[key]
    return result


def mask_config(schema: list[dict[str, Any]], config: dict[str, Any]) -> dict[str, Any]:
    masked = dict(config)
    for field in schema:
        if field["type"] == "secret" and masked.get(field["key"]):
            masked[field["key"]] = SECRET_SENTINEL
    return masked


def secret_values(schema: list[dict[str, Any]], config: dict[str, Any]) -> list[str]:
    secrets: list[str] = []
    for field in schema:
        if field["type"] == "secret":
            val = config.get(field["key"])
            if isinstance(val, str) and len(val) >= 4:
                secrets.append(val)
    return secrets
