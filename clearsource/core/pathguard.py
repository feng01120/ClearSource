"""Path safety helpers against junctions / symlinks / traversal (TOCTOU-aware basics)."""
from __future__ import annotations

import os
import stat
from pathlib import Path

from . import policy
from .util import long_path


class PathSecurityError(RuntimeError):
    pass


_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_reparse(path: str) -> bool:
    try:
        st = os.lstat(long_path(path))
        attrs = getattr(st, "st_file_attributes", 0) or 0
        return bool(attrs & _REPARSE) or stat.S_ISLNK(st.st_mode)
    except FileNotFoundError:
        return False
    except OSError as exc:
        # Fail closed: an existing component we cannot inspect must not be
        # silently treated as safe.
        raise PathSecurityError(f"无法检查路径组件（权限/占用）: {path} ({exc})") from exc


def strip_long_prefix(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def assert_no_reparse_components(path: str) -> None:
    """Reject any existing path component that is a symlink/junction/reparse point."""
    p = os.path.abspath(strip_long_prefix(path))
    drive, rest = os.path.splitdrive(p)
    cur = drive + os.sep if drive else os.sep
    parts = [x for x in rest.strip("\\/").split("\\") if x]
    for part in parts:
        cur = os.path.join(cur, part)
        if os.path.lexists(long_path(cur)):
            if _is_reparse(cur):
                raise PathSecurityError(f"路径包含重解析点（junction/symlink），拒绝操作: {cur}")
        else:
            break


def assert_safe_path(path: str | os.PathLike, *, must_exist: bool = False,
                     allowed_roots: list[str] | None = None,
                     enforce_policy: bool = True) -> str:
    """Canonicalize and validate a path before destructive operations.

    Raises PathSecurityError on: empty path, NUL byte, traversal components,
    reparse point in any existing component, protected policy path, or outside
    allowed roots (when given). Returns the normalized absolute path.
    """
    raw = str(path or "")
    if not raw.strip() or "\x00" in raw:
        raise PathSecurityError("路径为空或包含非法字符")
    raw = strip_long_prefix(raw)
    if any(part == ".." for part in raw.replace("/", "\\").split("\\")):
        raise PathSecurityError(f"路径包含 .. 遍历: {raw}")
    abs_path = os.path.abspath(raw)
    assert_no_reparse_components(abs_path)
    if enforce_policy:
        prot, reason = policy.is_protected_path(abs_path)
        if prot:
            raise PathSecurityError(f"受保护路径，拒绝操作: {abs_path} ({reason})")
    if allowed_roots:
        if not any(policy.path_within(abs_path, r) for r in allowed_roots):
            raise PathSecurityError(f"路径越界（不在允许根内）: {abs_path}")
    if must_exist and not os.path.lexists(long_path(abs_path)):
        raise PathSecurityError(f"路径不存在: {abs_path}")
    # Re-check final canonical path (resolves links) stays inside allowed roots.
    if allowed_roots and os.path.lexists(long_path(abs_path)):
        real = strip_long_prefix(os.path.realpath(long_path(abs_path)))
        if not any(policy.path_within(real, r) for r in allowed_roots):
            raise PathSecurityError(f"规范路径越界: {real}")
    return abs_path
