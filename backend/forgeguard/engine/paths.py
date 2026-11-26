"""Cross-platform path normalisation (POSIX + Windows) relative to the agent's cwd."""

from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass

_DRIVE = re.compile(r"^[A-Za-z]:/")


@dataclass
class PathInfo:
    path: str  # normalised, forward slashes, absolute when cwd is known
    rel: str | None  # workspace-relative when inside the workspace
    inside: bool


def _clean(p: str) -> str:
    return p.strip().strip('"').strip("'").replace("\\", "/")


def _is_abs(p: str) -> bool:
    return p.startswith("/") or bool(_DRIVE.match(p))


def _norm(p: str) -> str:
    drive = ""
    if _DRIVE.match(p):
        drive, p = p[:2], p[2:]
    n = posixpath.normpath(p) if p else "/"
    if n.startswith("//"):
        n = "/" + n.lstrip("/")
    return drive + n


def resolve(path: str, cwd: str | None) -> PathInfo:
    raw = _clean(path)
    if not raw:
        return PathInfo("", "", True)
    if raw.startswith("~"):
        raw = _clean(os.path.expanduser(raw))
    for var in ("$HOME", "${HOME}", "%USERPROFILE%"):
        if raw.startswith(var):
            raw = _clean(os.path.expanduser("~")) + raw[len(var):]
    base = _clean(cwd) if cwd else ""
    if _is_abs(raw):
        full = _norm(raw)
    elif base:
        full = _norm(base.rstrip("/") + "/" + raw)
    else:
        rel = posixpath.normpath(raw)
        inside = not (rel == ".." or rel.startswith("../"))
        return PathInfo(rel, rel if inside else None, inside)
    if not base:
        return PathInfo(full, None, False)
    root = _norm(base).rstrip("/")
    case_insensitive = bool(_DRIVE.match(root))
    f, r = (full.lower(), root.lower()) if case_insensitive else (full, root)
    if f == r:
        return PathInfo(full, ".", True)
    if f.startswith(r + "/"):
        return PathInfo(full, full[len(root) + 1:], True)
    return PathInfo(full, None, False)
